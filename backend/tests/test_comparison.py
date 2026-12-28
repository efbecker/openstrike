"""Comparação com a verificação anterior do mesmo alvo."""

import importlib.util
from pathlib import Path

import httpx
import pytest
from sqlalchemy import text

from openstrike.cdn import Cdn
from openstrike.db import session_factory
from openstrike.scanners.base import Detected, ModuleResult, Sign

from .test_api import add_target
from .test_worker import CLEAN, fake_modules, hsts, run

pytestmark = pytest.mark.usefixtures("loopback_allowed")

CSP = Detected("http.csp_missing", "low", "sem CSP", [])


def old_version(version: str = "9.0.0") -> Detected:
    return Detected("software.known_cves", "low", "versão", [], discriminator=f"grafana:{version}")


def titles(comparison: dict) -> dict[str, int]:
    return {k: len(comparison[k]) for k in ("new", "worse", "resolved", "unconfirmed", "same") if comparison[k]}


async def test_first_scan_has_no_comparison(admin: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_modules(monkeypatch, hsts())
    assert (await run(admin, await add_target(admin)))["comparison"] is None


async def test_what_was_fixed_and_what_got_worse(admin: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch) -> None:
    target_id = await add_target(admin)
    both = {"http.hsts", "http.csp_missing"}
    fake_modules(monkeypatch, ModuleResult("http", findings=[*hsts().findings, CSP], evaluated=both))
    first = await run(admin, target_id)

    fake_modules(monkeypatch, ModuleResult("http", findings=[CSP], evaluated=both))
    second = await run(admin, target_id)
    found = second["comparison"]
    assert (found["previous_id"], found["previous_at"]) == (first["id"], first["finished_at"])
    assert (found["previous_score"], second["score"]) == (89, 97)
    assert titles(found) == {"resolved": 1, "same": 1}
    assert found["same"][0]["occurrence_id"] == second["findings"][0]["occurrence_id"]

    port = Detected("ports.unexpected", "medium", "porta", [], discriminator="99")
    fake_modules(
        monkeypatch,
        ModuleResult("http", findings=[Detected("http.csp_missing", "high", "sem CSP", [])], evaluated=both),
        ModuleResult("tls", findings=[port]),
    )
    third = await run(admin, target_id)
    assert third["score"] < third["comparison"]["previous_score"]
    assert titles(third["comparison"]) == {"new": 1, "worse": 1}
    assert third["comparison"]["worse"][0]["previous_severity"] == "low"
    # Um relatório antigo continua comparado com o que veio antes dele.
    assert (await admin.get(f"/scans/{second['id']}")).json()["comparison"] == found


async def test_disappearing_is_not_enough(admin: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch) -> None:
    target_id = await add_target(admin)
    fake_modules(monkeypatch, CLEAN, ModuleResult("tls", findings=[old_version()]))
    await run(admin, target_id)
    fake_modules(monkeypatch, CLEAN, ModuleResult("tls"))
    assert titles((await run(admin, target_id))["comparison"]) == {"unconfirmed": 1}


async def test_cleared_finding_is_resolved_even_if_closed_by_hand(
    admin: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    target_id = await add_target(admin)
    fake_modules(monkeypatch, CLEAN, ModuleResult("tls", findings=[old_version()]))
    finding = (await run(admin, target_id))["findings"][0]
    await admin.patch(f"/findings/{finding['id']}", json={"status": "resolved"})
    fake_modules(monkeypatch, CLEAN, ModuleResult("tls", cleared={"software.known_cves:grafana:9.0.0"}))
    assert titles((await run(admin, target_id))["comparison"]) == {"resolved": 1}


async def test_check_that_did_not_run_before(admin: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch) -> None:
    target_id = await add_target(admin)
    fake_modules(monkeypatch, ModuleResult("http"))
    await run(admin, target_id)
    fake_modules(monkeypatch, hsts())
    assert (await run(admin, target_id))["comparison"]["new"][0]["untested_before"] is True


async def test_only_the_same_profile_counts(admin: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch) -> None:
    target_id = await add_target(admin)
    fake_modules(monkeypatch, hsts())
    quick = await run(admin, target_id)
    fake_modules(monkeypatch, CLEAN)
    other = (await run(admin, target_id, profile="infra"))["comparison"]
    assert (other["previous_profile"], len(other["reasons"]), titles(other)) == ("quick", 1, {})
    # A de outro perfil no meio não atrapalha.
    again = (await run(admin, target_id))["comparison"]
    assert (again["previous_id"], again["reasons"], titles(again)) == (quick["id"], [], {"resolved": 1})


@pytest.mark.parametrize(
    "doubtful",
    [
        ModuleResult("tls", signs=[Sign("cortou")]),
        ModuleResult("tls", "skipped", cdn=Cdn("GoCache", "cabeçalho")),
        ModuleResult("tls", "partial", ["parou no meio"]),
        ModuleResult("tls", "failed", ["erro"]),
    ],
    ids=["firewall", "cdn", "parcial", "falhou"],
)
async def test_unreliable_scans_are_not_compared(
    admin: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch, doubtful: ModuleResult
) -> None:
    target_id = await add_target(admin)
    fake_modules(monkeypatch, hsts())
    await run(admin, target_id)
    fake_modules(monkeypatch, CLEAN, doubtful)
    current = (await run(admin, target_id))["comparison"]
    assert ("atual" in current["reasons"][0], len(current["reasons"]), titles(current)) == (True, 1, {})
    fake_modules(monkeypatch, CLEAN)
    after = (await run(admin, target_id))["comparison"]
    assert ("anterior" in after["reasons"][0], len(after["reasons"]), titles(after)) == (True, 1, {})


async def test_migration_recovers_what_old_scans_resolved(
    admin: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    target_id = await add_target(admin)
    fake_modules(monkeypatch, CLEAN, ModuleResult("tls", findings=[old_version()]))
    await run(admin, target_id)
    key = "software.known_cves:grafana:9.0.0"
    fake_modules(monkeypatch, CLEAN, ModuleResult("tls", cleared={key}))
    scan_id = (await run(admin, target_id))["id"]

    path = Path(__file__).parents[1] / "migrations/versions/0007_comparacao.py"
    spec = importlib.util.spec_from_file_location("migration", path)
    assert spec and spec.loader
    migration = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)
    async with session_factory()() as db, db.begin():
        await db.execute(text("UPDATE scan_modules SET findings_cleared = '[]'"))
        await db.execute(text(migration.FROM_HISTORY))
        rows = (await db.execute(text("SELECT scan_id, module FROM scan_modules WHERE findings_cleared <> '[]'"))).all()
    assert [(str(r.scan_id), r.module) for r in rows] == [(scan_id, "cves")]
    assert titles((await admin.get(f"/scans/{scan_id}")).json()["comparison"]) == {"resolved": 1}
