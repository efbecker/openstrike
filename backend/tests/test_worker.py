"""Do pedido ao relatório: API, fila, worker, scanners e banco de verdade contra um servidor local."""

import asyncio
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from sqlalchemy import update

from openstrike import worker
from openstrike.db import session_factory
from openstrike.models import Scan
from openstrike.scanners.base import Detected, ModuleResult

from .conftest import Site
from .test_api import add_target

pytestmark = pytest.mark.usefixtures("loopback_allowed")


async def request_scan(client: httpx.AsyncClient, target_id: str, **extra: object) -> str:
    body = {"target_id": target_id, "profile": "quick", "authorization_confirmed": True, **extra}
    response = await client.post("/scans", json=body)
    assert response.status_code == 201, response.text
    return response.json()["id"]


async def run(client: httpx.AsyncClient, target_id: str, **extra: object) -> dict:
    scan_id = await request_scan(client, target_id, **extra)
    claimed = await worker.claim()
    assert claimed
    await worker.run_scan(*claimed)
    return (await client.get(f"/scans/{scan_id}")).json()


def fake_modules(monkeypatch: pytest.MonkeyPatch, *results: ModuleResult) -> None:
    def fixed(result: ModuleResult):  # noqa: ANN202
        async def scan(*_: object) -> ModuleResult:
            return result

        return scan

    monkeypatch.setattr(worker, "MODULES", tuple((r.module, fixed(r), 50) for r in results))


def hsts(severity: str = "medium") -> ModuleResult:
    found = Detected("http.hsts", severity, "sem HSTS", [("Cabeçalho", "ausente\x00")])  # type: ignore[arg-type]
    return ModuleResult("http", findings=[found], evaluated={"http.hsts"})


CLEAN = ModuleResult("http", evaluated={"http.hsts"})


async def test_real_scan(admin: httpx.AsyncClient, site: Callable[..., Site]) -> None:
    server = site(lambda *_: (200, [("Server", "Apache/2.4.1")], b"oi"))
    target_id = await add_target(admin, address=f"http://127.0.0.1:{server.port}")
    report = await run(admin, target_id)
    assert (report["status"], report["progress"]) == ("completed", 100)
    assert report["findings"][0]["check_id"] == "http.https_missing"
    assert report["score"] < 70
    assert [m["status"] for m in report["modules"]] == ["completed", "skipped", "partial"]  # a NVD está fora do ar aqui
    assert server.requests[0][2]["host"] == f"127.0.0.1:{server.port}"
    dashboard = (await admin.get("/dashboard")).json()
    assert dashboard["score"] == report["score"]
    assert dashboard["severities"]["high"] == 1


async def test_finding_keeps_identity_and_status(admin: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch) -> None:
    target_id = await add_target(admin)
    fake_modules(monkeypatch, hsts())
    first = (await run(admin, target_id))["findings"][0]

    refused = await admin.patch(f"/findings/{first['id']}", json={"status": "accepted"})
    assert refused.status_code == 422
    await admin.patch(f"/findings/{first['id']}", json={"status": "accepted", "note": "Sistema legado"})
    second = (await run(admin, target_id))["findings"][0]
    assert (second["id"], second["status"], second["is_new"]) == (first["id"], "accepted", False)

    fake_modules(monkeypatch, hsts("high"))
    assert (await run(admin, target_id))["findings"][0]["status"] == "open"


async def test_resolves_only_what_was_really_checked(admin: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch) -> None:
    target_id = await add_target(admin)
    fake_modules(monkeypatch, hsts())
    finding_id = (await run(admin, target_id))["findings"][0]["id"]

    async def history() -> list[tuple[str, str]]:
        events = (await admin.get(f"/findings/{finding_id}/events")).json()
        return [(e["from_status"], e["to_status"]) for e in events]

    fake_modules(monkeypatch, ModuleResult("http", "partial", ["sem resposta"]))
    await run(admin, target_id)
    assert await history() == []
    fake_modules(monkeypatch, CLEAN)
    await run(admin, target_id)
    assert await history() == [("open", "resolved")]
    fake_modules(monkeypatch, hsts())
    await run(admin, target_id)
    assert (await history())[0] == ("resolved", "open")


async def test_failed_modules_give_no_score(admin: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_modules(monkeypatch, ModuleResult("http", "failed", ["Sem DNS."]), ModuleResult("tls", "failed", ["Sem DNS."]))
    report = await run(admin, await add_target(admin))
    assert (report["status"], report["score"], report["error"]) == ("failed", None, "Sem DNS.")


async def test_crash_in_one_module_keeps_the_other(admin: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch) -> None:
    async def broken(*_: object) -> ModuleResult:
        raise RuntimeError("defeito")

    fake_modules(monkeypatch, hsts())
    monkeypatch.setattr(worker, "MODULES", (*worker.MODULES, ("tls", broken, 50)))
    report = await run(admin, await add_target(admin))
    assert report["status"] == "completed"
    assert [m["status"] for m in report["modules"]] == ["completed", "failed", "skipped"]


async def test_feedback(admin: httpx.AsyncClient, analyst: httpx.AsyncClient, monkeypatch) -> None:
    fake_modules(monkeypatch, hsts())
    report = await run(admin, await add_target(admin))
    path = f"/occurrences/{report['findings'][0]['occurrence_id']}/feedback"
    await admin.put(path, json={"verdict": "useful"})
    await analyst.put(path, json={"verdict": "useful"})
    await analyst.put(path, json={"verdict": "wrong_fix", "comment": "Usamos Nginx"})
    finding = (await analyst.get(f"/scans/{report['id']}")).json()["findings"][0]
    assert finding["my_feedback"] == {"verdict": "wrong_fix", "comment": "Usamos Nginx"}
    assert finding["feedback_counts"] == {"useful": 1, "wrong_fix": 1}
    assert (await analyst.delete(path)).status_code == 204


async def test_cancel_stops_a_running_scan(admin: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch) -> None:
    stopped = asyncio.Event()

    async def slow(*_: object) -> ModuleResult:
        try:
            await asyncio.sleep(60)
        finally:
            stopped.set()
        return CLEAN

    monkeypatch.setattr(worker, "MODULES", (("http", slow, 50),))
    monkeypatch.setattr(worker, "HEARTBEAT_SECONDS", 0.05)
    scan_id = await request_scan(admin, await add_target(admin))
    claimed = await worker.claim()
    assert claimed
    task = asyncio.create_task(worker.run_scan(*claimed))
    await asyncio.sleep(0.1)
    await admin.post(f"/scans/{scan_id}/cancel")
    await asyncio.wait_for(task, 5)
    assert stopped.is_set()
    assert (await admin.get(f"/scans/{scan_id}")).json()["status"] == "cancelled"


async def test_stale_scan_is_retried_once_and_old_worker_cannot_write(admin: httpx.AsyncClient, monkeypatch) -> None:
    fake_modules(monkeypatch, hsts())
    scan_id = await request_scan(admin, await add_target(admin))

    async def crash() -> tuple:
        claimed = await worker.claim()
        assert claimed
        async with session_factory()() as db, db.begin():
            await db.execute(update(Scan).values(heartbeat_at=datetime.now(UTC) - timedelta(minutes=5)))
        await worker.recover_stale()
        return claimed

    old = await crash()
    assert (await admin.get(f"/scans/{scan_id}")).json()["status"] == "queued"
    await worker.run_scan(*old)
    assert (await admin.get(f"/scans/{scan_id}")).json()["status"] == "queued"
    await crash()
    assert (await admin.get(f"/scans/{scan_id}")).json()["status"] == "failed"


async def test_shutdown_returns_scan_to_queue(admin: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch) -> None:
    async def slow(*_: object) -> ModuleResult:
        await asyncio.sleep(60)
        return CLEAN

    monkeypatch.setattr(worker, "MODULES", (("http", slow, 50),))
    scan_id = await request_scan(admin, await add_target(admin))
    stop = asyncio.Event()
    task = asyncio.create_task(worker.run_forever(stop))
    await asyncio.sleep(0.5)
    assert (await admin.get(f"/scans/{scan_id}")).json()["status"] == "running"
    stop.set()
    await asyncio.wait_for(task, 5)
    assert (await admin.get(f"/scans/{scan_id}")).json()["status"] == "queued"
