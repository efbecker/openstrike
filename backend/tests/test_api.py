import httpx
from sqlalchemy import select

from openstrike.db import session_factory
from openstrike.models import AuditLog, Scan

from .conftest import PASSWORD, make_user, new_client

TARGET = {
    "address": "http://127.0.0.1:8080",
    "authorization_note": "Servidor do próprio NOC",
    "authorization_confirmed": True,
}


async def add_target(admin: httpx.AsyncClient, **extra: object) -> str:
    response = await admin.post("/targets", json={**TARGET, **extra})
    assert response.status_code == 201, response.text
    return response.json()["id"]


async def test_login_is_rate_limited_and_does_not_reveal_users(db: None) -> None:
    await make_user("ana@noc.example", "analyst")
    async with new_client() as client:
        unknown = await client.post("/auth/login", json={"email": "x@noc.example", "password": "errada"})
        for _ in range(5):
            wrong = await client.post("/auth/login", json={"email": "ANA@noc.example", "password": "errada"})
        assert (wrong.status_code, wrong.json()) == (unknown.status_code, unknown.json()) == (401, unknown.json())
        blocked = await client.post("/auth/login", json={"email": "ana@noc.example", "password": PASSWORD})
        assert blocked.status_code == 429


async def test_everything_requires_login(db: None) -> None:
    async with new_client() as client:
        for path in ("/auth/me", "/targets", "/scans", "/dashboard", "/users", "/networks", "/audit"):
            assert (await client.get(path)).status_code == 401, path


async def test_unsafe_request_without_header_is_refused(admin: httpx.AsyncClient) -> None:
    del admin.headers["X-OpenStrike"]
    assert (await admin.post("/auth/logout")).status_code == 403


async def test_logout_ends_the_session_on_the_server(analyst: httpx.AsyncClient) -> None:
    cookies = dict(analyst.cookies)
    assert (await analyst.post("/auth/logout")).status_code == 204
    async with new_client() as other:
        other.cookies.update(cookies)
        assert (await other.get("/auth/me")).status_code == 401


async def test_new_user_must_change_password(admin: httpx.AsyncClient) -> None:
    user = {"email": "Bia@noc.example", "name": "Bia", "role": "analyst", "password": "provisoria-123"}
    assert (await admin.post("/users", json=user)).status_code == 201
    async with new_client() as bia:
        await bia.post("/auth/login", json={"email": "bia@noc.example", "password": "provisoria-123"})
        assert (await bia.get("/targets")).status_code == 403
        change = {"current_password": "provisoria-123", "new_password": "definitiva-456"}
        assert (await bia.post("/auth/password", json=change)).status_code == 200
        assert (await bia.get("/targets")).status_code == 200


async def test_deactivated_user_loses_access(admin: httpx.AsyncClient, analyst: httpx.AsyncClient) -> None:
    users = (await admin.get("/users")).json()
    ana = next(u for u in users if u["role"] == "analyst")
    me = next(u for u in users if u["role"] == "admin")
    assert (await admin.patch(f"/users/{ana['id']}", json={"is_active": False})).status_code == 200
    assert (await analyst.get("/auth/me")).status_code == 401
    assert (await admin.patch(f"/users/{me['id']}", json={"role": "analyst"})).status_code == 400


async def test_analyst_cannot_change_scope(analyst: httpx.AsyncClient) -> None:
    assert (await analyst.post("/targets", json=TARGET)).status_code == 403
    network = {"cidr": "10.0.0.0/8", "description": "x"}
    assert (await analyst.post("/networks", json=network)).status_code == 403
    assert (await analyst.get("/audit")).status_code == 403


async def test_internal_target_needs_released_network(admin: httpx.AsyncClient) -> None:
    refused = await admin.post("/targets", json={**TARGET, "address": "10.20.0.5"})
    assert refused.status_code == 422
    assert "10.20.0.5" in refused.json()["detail"]
    wide = await admin.post("/networks", json={"cidr": "0.0.0.0/0", "description": "tudo"})
    assert wide.status_code == 422
    assert (
        await admin.post("/networks", json={"cidr": "10.20.0.0/16", "description": "Servidores"})
    ).status_code == 201
    await add_target(admin, address="10.20.0.5")


async def test_target_requires_confirmation_and_is_unique(admin: httpx.AsyncClient, loopback_allowed: None) -> None:
    assert (await admin.post("/targets", json={**TARGET, "authorization_confirmed": False})).status_code == 422
    await add_target(admin)
    assert (await admin.post("/targets", json=TARGET)).status_code == 409


async def test_one_active_scan_per_target_and_cancel(
    admin: httpx.AsyncClient, analyst: httpx.AsyncClient, loopback_allowed: None
) -> None:
    body = {"target_id": await add_target(admin), "profile": "quick", "authorization_confirmed": True}
    scan = await admin.post("/scans", json=body)
    assert scan.status_code == 201
    assert (await admin.post("/scans", json=body)).status_code == 409
    scan_id = scan.json()["id"]
    assert (await analyst.post(f"/scans/{scan_id}/cancel")).status_code == 403
    assert (await admin.post(f"/scans/{scan_id}/cancel")).json()["status"] == "cancelled"
    events = await analyst.get(f"/scans/{scan_id}/events")
    assert events.headers["content-type"].startswith("text/event-stream")
    assert '"status": "cancelled"' in events.text


async def test_disabled_target_cannot_be_scanned(admin: httpx.AsyncClient, loopback_allowed: None) -> None:
    target_id = await add_target(admin)
    await admin.patch(f"/targets/{target_id}", json={"is_active": False})
    body = {"target_id": target_id, "profile": "quick", "authorization_confirmed": True}
    assert (await admin.post("/scans", json=body)).status_code == 404


async def test_audit_trail(admin: httpx.AsyncClient, loopback_allowed: None) -> None:
    await add_target(admin)
    entries = (await admin.get("/audit")).json()
    assert [e["action"] for e in entries] == ["target.authorized", "auth.login"]
    assert entries[0]["ip"] == "198.51.100.7"


async def test_validation_error_does_not_echo_password(admin: httpx.AsyncClient) -> None:
    user = {"email": "c@noc.example", "name": "C", "role": "analyst", "password": "curta"}
    response = await admin.post("/users", json=user)
    assert response.json() == {"detail": "Senha: use pelo menos 12 caracteres."}


async def test_hourly_limit(admin: httpx.AsyncClient, loopback_allowed: None, monkeypatch) -> None:
    from openstrike.config import get_settings

    monkeypatch.setattr(get_settings(), "max_scans_per_user_hour", 1)
    body = {"target_id": await add_target(admin), "profile": "quick", "authorization_confirmed": True}
    scan_id = (await admin.post("/scans", json=body)).json()["id"]
    await admin.post(f"/scans/{scan_id}/cancel")
    assert (await admin.post("/scans", json=body)).status_code == 429
    async with session_factory()() as session:
        assert len((await session.scalars(select(Scan))).all()) == 1
        assert await session.scalar(select(AuditLog).where(AuditLog.action == "scan.cancelled"))
