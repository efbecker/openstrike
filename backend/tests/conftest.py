"""Testes usam um PostgreSQL de verdade. Aponte OPENSTRIKE_TEST_DATABASE_URL para um banco descartável."""

import http.server
import ipaddress
import os
import ssl
import subprocess
import sys
import threading
from collections.abc import AsyncIterator, Callable, Iterator
from pathlib import Path

import pytest

TEST_URL = os.environ.get(
    "OPENSTRIKE_TEST_DATABASE_URL", "postgresql+asyncpg:///openstrike_test?host=/var/run/postgresql"
)
os.environ["OPENSTRIKE_DATABASE_URL"] = TEST_URL
os.environ["OPENSTRIKE_COOKIE_SECURE"] = "false"

import httpx
import trustme
from sqlalchemy import make_url, text

from openstrike import cves
from openstrike.db import engine, session_factory
from openstrike.main import app
from openstrike.models import AllowedNetwork, Base, User
from openstrike.netguard import NetGuard
from openstrike.security import hash_password

PASSWORD = "uma-senha-bem-longa"


@pytest.fixture(scope="session", autouse=True)
def _migrated() -> None:
    if "test" not in (make_url(TEST_URL).database or ""):
        pytest.exit("O nome do banco de testes precisa conter 'test', porque os dados são apagados.")
    subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"], cwd=Path(__file__).parents[1], check=True)


@pytest.fixture
async def db() -> AsyncIterator[None]:
    yield
    async with engine().begin() as connection:
        tables = ", ".join(Base.metadata.tables)
        await connection.execute(text(f"TRUNCATE {tables} RESTART IDENTITY CASCADE"))


def new_client() -> httpx.AsyncClient:
    transport = httpx.ASGITransport(app=app, client=("198.51.100.7", 1234))
    return httpx.AsyncClient(transport=transport, base_url="http://test/api", headers={"X-OpenStrike": "1"})


async def make_user(email: str, role: str) -> None:
    async with session_factory()() as session, session.begin():
        session.add(User(email=email, name=email.split("@")[0], role=role, password_hash=await hash_password(PASSWORD)))


async def logged_in(email: str, role: str) -> httpx.AsyncClient:
    await make_user(email, role)
    client = new_client()
    response = await client.post("/auth/login", json={"email": email, "password": PASSWORD})
    assert response.status_code == 200, response.text
    return client


@pytest.fixture
async def admin(db: None) -> AsyncIterator[httpx.AsyncClient]:
    client = await logged_in("admin@noc.example", "admin")
    yield client
    await client.aclose()


@pytest.fixture
async def analyst(db: None) -> AsyncIterator[httpx.AsyncClient]:
    client = await logged_in("ana@noc.example", "analyst")
    yield client
    await client.aclose()


@pytest.fixture
async def loopback_allowed(db: None) -> None:
    async with session_factory()() as session, session.begin():
        session.add(AllowedNetwork(cidr="127.0.0.0/8", description="testes"))


@pytest.fixture
def local_guard() -> NetGuard:
    return NetGuard([ipaddress.ip_network("127.0.0.0/8")])


Respond = Callable[[str, str, dict[str, str]], tuple[int, list[tuple[str, str]], bytes]]


class Site:
    def __init__(self, respond: Respond, context: ssl.SSLContext | None) -> None:
        self.requests: list[tuple[str, str, dict[str, str]]] = []
        site = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def handle_one_request(self) -> None:
                try:
                    super().handle_one_request()
                except (OSError, ssl.SSLError):
                    self.close_connection = True

            def _any(self) -> None:
                headers = {k.lower(): v for k, v in self.headers.items()}
                site.requests.append((self.command, self.path, headers))
                status, extra, body = respond(self.command, self.path, headers)
                self.send_response_only(status)
                for name, value in extra:
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_OPTIONS = do_TRACE = _any

            def log_message(self, *_: object) -> None: ...

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.handle_error = lambda *_: None  # type: ignore[method-assign]
        if context:
            self.server.socket = context.wrap_socket(
                self.server.socket, server_side=True, do_handshake_on_connect=False
            )
        self.port: int = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()


@pytest.fixture
def site() -> Iterator[Callable[..., Site]]:
    running: list[Site] = []

    def start(respond: Respond, context: ssl.SSLContext | None = None) -> Site:
        running.append(Site(respond, context))
        return running[-1]

    yield start
    for item in running:
        item.server.shutdown()
        item.server.server_close()


@pytest.fixture(scope="session")
def ca() -> trustme.CA:
    return trustme.CA()


@pytest.fixture
def server_tls(ca: trustme.CA) -> Callable[..., ssl.SSLContext]:
    def build(*names: str, legacy: bool = False) -> ssl.SSLContext:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        if legacy:
            context.minimum_version = ssl.TLSVersion.TLSv1
            context.set_ciphers("ALL:@SECLEVEL=0")
        ca.issue_cert(*names).configure_cert(context)
        return context

    return build


@pytest.fixture(autouse=True)
def cve_sources(monkeypatch: pytest.MonkeyPatch) -> dict[str, list]:
    """Troca a NVD e a CISA por listas fixas, no formato que fica em cache. Nenhum teste sai para a internet."""
    lists: dict[str, list] = {}

    async def cached(key: str, _: object) -> list:
        if key not in lists:
            raise cves.SourceError("fora do ar")
        return lists[key]

    monkeypatch.setattr(cves, "_cached", cached)
    return lists
