"""Chave de API, envio ao Claude e análise no relatório, com o SDK de verdade contra um servidor local."""

import asyncio
import json
import logging
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from cryptography.fernet import Fernet
from pydantic import SecretStr
from sqlalchemy import select, update

from openstrike import analysis
from openstrike.config import get_settings
from openstrike.db import session_factory
from openstrike.models import AiAnalysis, AiProvider
from openstrike.redact import redact
from openstrike.scanners.base import Detected, ModuleResult

from .fake_claude import KEY, FakeClaude
from .test_api import add_target
from .test_worker import fake_modules, hsts, run

pytestmark = pytest.mark.usefixtures("loopback_allowed")


@pytest.fixture
def claude(monkeypatch: pytest.MonkeyPatch) -> Iterator[FakeClaude]:
    fake = FakeClaude()
    monkeypatch.setenv("ANTHROPIC_BASE_URL", fake.url)
    monkeypatch.setattr(get_settings(), "encryption_key", SecretStr(Fernet.generate_key().decode()))
    yield fake
    fake.close()


async def configure(admin: httpx.AsyncClient) -> None:
    saved = await admin.put("/ai/settings", json={"api_key": KEY, "model": "claude-sonnet-5-6"})
    assert saved.status_code == 200, saved.text


async def analyzed(client: httpx.AsyncClient, scan_id: str) -> dict:
    claimed = await analysis.claim()
    assert claimed
    await analysis.run(*claimed)
    return (await client.get(f"/scans/{scan_id}")).json()


async def scan_with_ai(client: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch, *results: ModuleResult) -> dict:
    fake_modules(monkeypatch, *(results or (hsts(),)))
    report = await run(client, await add_target(client), use_ai=True)
    assert report["analysis"]["status"] == "queued"
    return await analyzed(client, report["id"])


async def test_key_is_tested_encrypted_and_never_returned(
    admin: httpx.AsyncClient, claude: FakeClaude, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    assert (await admin.get("/ai/settings")).json() is None
    tested = (await admin.post("/ai/test", json={"api_key": f" {KEY}\n"})).json()
    assert tested["model"] == "claude-sonnet-5-6"
    assert [m["id"] for m in tested["models"]] == ["claude-opus-5-6", "claude-sonnet-5-6", "claude-haiku-5-5"]
    await configure(admin)
    settings = await admin.get("/ai/settings")
    assert settings.json()["key_last4"] == "9f2a"
    audit = await admin.get("/audit")
    async with session_factory()() as db:
        stored = await db.scalar(select(AiProvider.api_key_encrypted))
    for place in (settings.text, audit.text, stored, caplog.text):
        assert KEY not in place
    # Com a chave salva, dá para testar e trocar o modelo sem digitá-la de novo.
    assert (await admin.post("/ai/test", json={})).status_code == 200
    changed = await admin.put("/ai/settings", json={"model": "claude-opus-5-6", "is_active": False})
    assert (changed.json()["model"], changed.json()["is_active"]) == ("claude-opus-5-6", False)
    assert (await admin.get("/ai")).json() == {"available": False}
    assert (await admin.delete("/ai/settings")).status_code == 204
    assert (await admin.get("/ai/settings")).json() is None


async def test_bad_key_or_no_credit_is_explained_and_not_saved(admin: httpx.AsyncClient, claude: FakeClaude) -> None:
    wrong = "sk-ant-api03-outra-chave-errada-0000"
    refused = await admin.put("/ai/settings", json={"api_key": wrong, "model": "claude-sonnet-5-6"})
    assert refused.status_code == 422
    assert "recusou a chave" in refused.json()["detail"]
    claude.error = (400, "invalid_request_error", "Your credit balance is too low to access the Anthropic API.")
    broke = await admin.post("/ai/test", json={"api_key": KEY})
    assert "sem créditos" in broke.json()["detail"]
    malformed = await admin.post("/ai/test", json={"api_key": "chave com espaço"})
    assert malformed.json() == {"detail": "Confira o campo Chave de API."}
    assert (await admin.get("/ai/settings")).json() is None


async def test_only_admin_configures(analyst: httpx.AsyncClient) -> None:
    assert (await analyst.get("/ai/settings")).status_code == 403
    assert (await analyst.post("/ai/test", json={"api_key": KEY})).status_code == 403
    assert (await analyst.put("/ai/settings", json={"api_key": KEY, "model": "x"})).status_code == 403
    assert (await analyst.delete("/ai/settings")).status_code == 403
    assert (await analyst.get("/ai")).json() == {"available": False}


async def test_server_without_encryption_key(admin: httpx.AsyncClient, claude: FakeClaude, monkeypatch) -> None:
    monkeypatch.setattr(get_settings(), "encryption_key", None)
    refused = await admin.put("/ai/settings", json={"api_key": KEY, "model": "claude-sonnet-5-6"})
    assert refused.status_code == 422
    assert "Rode o instalador" in refused.json()["detail"]


async def test_analysis_reaches_the_report(admin: httpx.AsyncClient, claude: FakeClaude, monkeypatch) -> None:
    await configure(admin)
    report = await scan_with_ai(admin, monkeypatch)
    result = report["analysis"]["result"]
    occurrence = report["findings"][0]["occurrence_id"]
    assert (report["analysis"]["status"], report["analysis"]["error"]) == ("completed", None)
    assert result["priorities"][0]["occurrence_ids"] == [occurrence]
    assert list(result["findings"]) == [occurrence]
    assert result["risk_chains"] == []
    assert (report["analysis"]["input_tokens"], report["analysis"]["output_tokens"]) == (1200, 800)
    # A IA não mexe no que veio dos scanners.
    assert (report["score"], report["findings"][0]["severity"], report["findings"][0]["status"]) == (
        92,
        "medium",
        "open",
    )
    _, headers, body = claude.requests[-1]
    assert body["output_config"]["format"]["type"] == "json_schema"
    assert body["fallbacks"] == "default"
    assert "server-side-fallback-2026-07-01" in headers["anthropic-beta"]


async def test_model_without_fallback_does_not_send_it(
    admin: httpx.AsyncClient, claude: FakeClaude, monkeypatch
) -> None:
    await admin.put("/ai/settings", json={"api_key": KEY, "model": "claude-haiku-5-5"})
    assert (await scan_with_ai(admin, monkeypatch))["analysis"]["status"] == "completed"
    assert "fallbacks" not in claude.requests[-1][2]


async def test_sends_team_feedback_and_hides_secrets(admin: httpx.AsyncClient, claude: FakeClaude, monkeypatch) -> None:
    await configure(admin)
    leak = Detected(
        "http.hsts", "medium", "sem HSTS", [("Location", "/login?token=abc123segredo"), ("Senha", "hunter2")]
    )
    report = await scan_with_ai(admin, monkeypatch, ModuleResult("http", findings=[leak], evaluated={"http.hsts"}))
    finding = report["findings"][0]
    await admin.put(
        f"/occurrences/{finding['occurrence_id']}/feedback", json={"verdict": "wrong_fix", "comment": "Usamos Nginx"}
    )
    await admin.patch(f"/findings/{finding['id']}", json={"status": "accepted", "note": "Sistema legado"})
    assert (await admin.post(f"/scans/{report['id']}/analysis")).status_code == 202
    assert (await admin.post(f"/scans/{report['id']}/analysis")).status_code == 409
    await analyzed(admin, report["id"])
    sent = json.loads(claude.requests[-1][2]["messages"][0]["content"])
    assert sent["team_feedback"][0]["comment"] == "Usamos Nginx"
    assert (sent["findings"][0]["status"], sent["findings"][0]["team_note"]) == ("accepted", "Sistema legado")
    everything = json.dumps(sent, ensure_ascii=False)
    assert "abc123segredo" not in everything and "hunter2" not in everything
    # Quem pediu e a justificativa da autorização ficam no servidor.
    assert "admin@noc.example" not in everything and "Servidor do próprio NOC" not in everything


@pytest.mark.parametrize(
    ("setup", "message"),
    [
        ({"error": (529, "overloaded_error", "Overloaded")}, "instável"),
        ({"stop_reason": "refusal"}, "recusaram"),
        ({"stop_reason": "max_tokens"}, "não conseguiu terminar"),
        ({"answer": lambda _: '{"summary": "cortado'}, "formato"),
    ],
)
async def test_failure_keeps_the_report(admin, claude: FakeClaude, monkeypatch, setup: dict, message: str) -> None:
    await configure(admin)
    for name, value in setup.items():
        setattr(claude, name, value)
    report = await scan_with_ai(admin, monkeypatch)
    assert (report["status"], report["score"], len(report["findings"])) == ("completed", 92, 1)
    assert report["analysis"]["status"] == "failed"
    assert message in report["analysis"]["error"]


async def test_changed_encryption_key_is_explained(admin: httpx.AsyncClient, claude: FakeClaude, monkeypatch) -> None:
    await configure(admin)
    monkeypatch.setattr(get_settings(), "encryption_key", SecretStr(Fernet.generate_key().decode()))
    assert "Cadastre a chave de API de novo" in (await scan_with_ai(admin, monkeypatch))["analysis"]["error"]


async def test_analysis_is_optional(admin: httpx.AsyncClient, claude: FakeClaude, monkeypatch) -> None:
    fake_modules(monkeypatch, hsts())
    target_id = await add_target(admin)
    body = {"target_id": target_id, "profile": "quick", "authorization_confirmed": True, "use_ai": True}
    assert (await admin.post("/scans", json=body)).status_code == 409
    report = await run(admin, target_id)
    assert (report["analysis"], report["ai_available"]) == (None, False)
    assert (await admin.post(f"/scans/{report['id']}/analysis")).status_code == 409
    await configure(admin)
    assert (await admin.post(f"/scans/{report['id']}/analysis")).status_code == 202


async def test_interrupted_analysis(admin: httpx.AsyncClient, claude: FakeClaude, monkeypatch) -> None:
    await configure(admin)
    fake_modules(monkeypatch, hsts())
    report = await run(admin, await add_target(admin), use_ai=True)

    async def row() -> tuple[str, int]:
        async with session_factory()() as db:
            return tuple((await db.execute(select(AiAnalysis.status, AiAnalysis.attempts))).one())

    # O serviço parou no meio: volta à fila sem gastar a tentativa.
    async def slow(*_: object) -> None:
        await asyncio.sleep(60)

    with monkeypatch.context() as patch:
        patch.setattr(analysis, "analyze", slow)
        claimed = await analysis.claim()
        task = asyncio.create_task(analysis.run(*claimed))
        await asyncio.sleep(0.2)
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
    assert await row() == ("queued", 0)

    # O worker morreu: tenta mais uma vez e depois desiste. A execução antiga não grava nada.
    for expected in ("queued", "failed"):
        old = await analysis.claim()
        async with session_factory()() as db, db.begin():
            await db.execute(update(AiAnalysis).values(started_at=datetime.now(UTC) - timedelta(hours=1)))
        await analysis.recover_stale()
        await analysis.run(*old)
        assert (await row())[0] == expected
    assert (await analyzed_again(admin, report["id"]))["analysis"]["status"] == "completed"


async def analyzed_again(admin: httpx.AsyncClient, scan_id: str) -> dict:
    assert (await admin.post(f"/scans/{scan_id}/analysis")).status_code == 202
    return await analyzed(admin, scan_id)


@pytest.mark.parametrize(
    "secret",
    [
        "Authorization: Bearer abcdefgh12345678",
        "postgres://app:abcdefgh12345678@db/x",
        'DB_PASSWORD="abcdefgh12345678"',
        '{"api_key": "abcdefgh12345678"}',
        "-----BEGIN RSA PRIVATE KEY-----\nabcdefgh12345678",
        "sk-ant-abcdefgh12345678",
        "eyJhbGciOi.abcdefgh12345678.assinatura",
    ],
)
def test_redact(secret: str) -> None:
    assert "abcdefgh12345678" not in redact(f"antes {secret} depois")


def test_redact_keeps_ordinary_evidence() -> None:
    for value in ("default-src 'self'; script-src https://cdn.example", "O cookie token não tem Secure", "max-age=300"):
        assert redact(value) == value
