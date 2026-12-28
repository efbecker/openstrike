"""Perfil Discreto e sinais de firewall, contra portas locais de verdade."""

import contextlib
import socket
import struct
import threading
from collections.abc import Callable, Iterator

import httpx
import pytest

from openstrike.netguard import NetGuard
from openstrike.results import interference
from openstrike.scanners import http, ports, tls
from openstrike.scanners.base import Detected, ModuleResult, Sign
from openstrike.scanners.ports import SILENT, Service

from .conftest import Site
from .test_api import add_target
from .test_scanners import context, quiet
from .test_worker import CLEAN, fake_modules, hsts, run

SURE, WEAK, OTHER = Sign("cortou"), Sign("estranho", sure=False), Sign("outro", sure=False)


@pytest.fixture
def cutter() -> Iterator[int]:
    """Aceita a conexão TCP e a derruba, como um firewall que não gostou do que viu."""
    with socket.create_server(("127.0.0.1", 0)) as server:

        def serve() -> None:
            while True:
                try:
                    client, _ = server.accept()
                except OSError:
                    return
                client.settimeout(1)
                with contextlib.suppress(OSError):
                    client.recv(4096)  # espera o início do TLS
                client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                client.close()

        threading.Thread(target=serve, daemon=True).start()
        yield server.getsockname()[1]
        server.shutdown(socket.SHUT_RDWR)


@pytest.fixture
def light(monkeypatch: pytest.MonkeyPatch) -> Callable[..., None]:
    monkeypatch.setattr(ports, "LIGHT_PAUSE", 0)
    return lambda *chosen: monkeypatch.setattr(ports, "LIGHT_PORTS", chosen)


@pytest.mark.parametrize(
    ("signs", "warned"), [([], False), ([WEAK], False), ([WEAK, WEAK], False), ([WEAK, OTHER], True), ([SURE], True)]
)
def test_one_strong_or_two_weak_signs_warn(signs: list[Sign], warned: bool) -> None:
    assert bool(interference([ModuleResult("http", signs=[s]) for s in signs])) is warned


async def test_cut_tls_is_a_sign_and_other_protocols_are_not(
    cutter: int, site: Callable[..., Site], local_guard: NetGuard
) -> None:
    plain = site(lambda *_: (200, [("Server", "Apache/2.4.1")], b"oi"))
    cut = context(local_guard, plain.port, cutter, profile="quick")
    web, crypto = await http.scan(cut, quiet), await tls.scan(cut, quiet)
    assert web.findings and all(f.tentative for f in web.findings)
    assert web.software == []
    assert crypto.status == "failed"
    assert web.signs == crypto.signs != []

    other = context(local_guard, plain.port, plain.port, profile="quick")
    assert (await http.scan(other, quiet)).signs == []
    assert (await tls.scan(other, quiet)).signs == []


async def test_site_that_starts_refusing(site: Callable[..., Site], local_guard: NetGuard) -> None:
    answers = iter([200])
    server = site(lambda *_: (next(answers, 403), [], b"oi"))
    result = await http.scan(context(local_guard, server.port, None), quiet)
    assert result.status == "partial"
    assert [s.sure for s in result.signs] == [True]


def test_ports_that_changed_or_do_not_identify_themselves() -> None:
    assert len(ports.changed_ports({80, 443, 9999}, {80: "open", 443: SILENT})) == 1
    ctx = context(NetGuard([]), 80, 443)
    found = {p: Service("tcpwrapped", True) for p in (22, 80, 443)}
    result = ports.analyze(ctx, "8.8.8.8", dict.fromkeys(found, "open"), found)
    assert [s.sure for s in result.signs] == [False]


async def test_light_scan_tells_open_closed_and_filtered(
    site: Callable[..., Site], local_guard: NetGuard, light: Callable[..., None], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ports, "_nmap", None)
    server = site(lambda *_: (200, [], b"oi"))
    with socket.create_server(("127.0.0.1", 0)) as free:
        closed = free.getsockname()[1]
    # Fila cheia: o Linux ignora novas conexões, como um firewall que descarta pacotes.
    with socket.socket() as full:
        full.bind(("127.0.0.1", 0))
        full.listen(0)
        filtered = full.getsockname()[1]
        monkeypatch.setattr(ports, "LIGHT_TIMEOUT", 0.5)
        light(server.port, closed, filtered)
        with socket.create_connection(("127.0.0.1", filtered)):
            result = await ports.scan(context(local_guard, None, None, profile="discreet"), quiet)
    facts = dict(result.facts)
    assert facts[f"{server.port}/tcp"] == "aberta"
    assert facts[f"{closed}/tcp"].startswith("fechada")
    assert facts[f"{filtered}/tcp"].startswith("filtrada")
    assert (result.status, result.signs) == ("completed", [])
    assert result.closed_ports == {closed, filtered}
    assert f"ports.unexpected:{closed}" in result.cleared
    assert not result.evaluated


async def test_light_scan_stops_trusting_silence_when_blocked(
    local_guard: NetGuard, light: Callable[..., None], monkeypatch: pytest.MonkeyPatch
) -> None:
    light(22, 3306)
    answers = iter(["open", SILENT, SILENT])

    async def knock(*_: object) -> str:
        return next(answers)

    monkeypatch.setattr(ports, "_knock", knock)
    result = await ports.scan(context(local_guard, None, None, profile="discreet"), quiet)
    assert (result.status, result.cleared, result.closed_ports) == ("partial", set(), frozenset())
    assert result.signs[0].sure


async def test_light_scan_distrusts_everything_open(monkeypatch: pytest.MonkeyPatch, local_guard: NetGuard) -> None:
    states = dict.fromkeys(ports.LIGHT_PORTS, "open")
    result = ports.analyze(context(local_guard, 80, 443, profile="discreet"), "8.8.8.8", states, {})
    assert (result.status, result.findings, result.signs[0].sure) == ("partial", [], True)


def test_light_ports_have_a_limit(local_guard: NetGuard) -> None:
    expected = frozenset(range(20000, 20100))
    chosen, left_out = ports._light_ports(context(local_guard, 80, 443, expected_ports=expected))
    assert len(chosen) == ports.LIGHT_MAX
    assert set(chosen) | set(left_out) == set(ports.LIGHT_PORTS) | expected


@pytest.mark.usefixtures("loopback_allowed")
async def test_discreet_profile_end_to_end(
    admin: httpx.AsyncClient, site: Callable[..., Site], light: Callable[..., None]
) -> None:
    server = site(lambda *_: (200, [], b"oi"))
    light(server.port, 1, 2)
    target_id = await add_target(admin, address=f"http://127.0.0.1:{server.port}")
    report = await run(admin, target_id, profile="discreet")
    assert [m["module"] for m in report["modules"]] == ["http", "tls", "ports", "cves"]
    assert (report["profile"], report["interference"]) == ("discreet", [])
    assert report["score"] is not None


@pytest.mark.usefixtures("loopback_allowed")
async def test_interference_gives_no_score_and_resolves_nothing(
    admin: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    target_id = await add_target(admin)
    fake_modules(monkeypatch, hsts())
    finding = (await run(admin, target_id))["findings"][0]

    guess = Detected("ports.unexpected", "medium", "porta", [], discriminator="99", tentative=True)
    blocked = ModuleResult("ports", findings=[guess], signs=[SURE])
    fake_modules(monkeypatch, CLEAN, blocked)
    report = await run(admin, target_id, profile="discreet")
    assert (report["status"], report["score"], report["findings"]) == ("completed", None, [])
    assert report["interference"] == ["cortou"]
    assert (await admin.get(f"/findings/{finding['id']}/events")).json() == []
