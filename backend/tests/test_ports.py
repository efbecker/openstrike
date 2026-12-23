"""Portas: regras com o XML do nmap e verificações de verdade contra portas locais."""

import socket
import xml.etree.ElementTree as ET
from collections.abc import Callable

import httpx
import pytest

from openstrike import worker
from openstrike.catalog import CATALOG
from openstrike.netguard import NetGuard
from openstrike.scanners import ports
from openstrike.scanners.base import ModuleResult, ScanContext
from openstrike.scanners.ports import CHECKS, Service

from .conftest import Site
from .test_api import add_target
from .test_scanners import context, ids, quiet
from .test_worker import run

PUBLIC, PRIVATE = "8.8.8.8", "10.0.0.5"
MYSQL = Service("mysql", True, "MySQL", "8.0.36")


def ctx(**extra: object) -> ScanContext:
    return context(NetGuard([]), 80, 443, **extra)


def check(open_ports: dict[int, Service], ip: str = PUBLIC, **extra: object) -> ModuleResult:
    return ports.analyze(ctx(**extra), ip, sorted(open_ports), open_ports, answered=True)


def test_infra_covers_every_port_once() -> None:
    covered = [port for part in ports.ALL_PORTS for port in range(*map(int, part.split("-")))]
    ends = [int(part.split("-")[1]) for part in ports.ALL_PORTS]
    assert sorted(covered + ends) == list(range(1, 65536))


def test_every_check_has_texts() -> None:
    assert {c for c in CATALOG if c.startswith("ports.")} == CHECKS


@pytest.mark.parametrize(
    ("port", "service", "label"),
    [
        (3306, Service(), "MySQL ou MariaDB"),
        (3306, Service("mysql", False), "MySQL ou MariaDB"),
        (3306, Service("ssh", True, "OpenSSH"), None),
        (33060, MYSQL, "MySQL ou MariaDB"),
        (3306, Service("tcpwrapped", True), "MySQL ou MariaDB"),
        (9999, Service("http", True, "Elasticsearch REST API"), "Elasticsearch"),
        (8006, Service("http", True), "Proxmox VE"),
        (8080, Service("http", True, "nginx"), None),
        (22, Service("ssh", True), None),
    ],
)
def test_classification(port: int, service: Service, label: str | None) -> None:
    risky = ports.classify(port, service)
    assert (risky.label if risky else None) == label


def test_severity_depends_on_where_the_server_is() -> None:
    assert ids(check({3306: MYSQL}, expected_ports=frozenset())) == {"ports.database": "high"}
    assert ids(check({3306: MYSQL}, PRIVATE, expected_ports=frozenset())) == {"ports.database": "low"}


def test_expected_ports() -> None:
    services = {22: Service("ssh", True), 443: Service("http", True), 3306: MYSQL, 4444: Service()}
    without_list = check(services)
    assert ids(without_list) == {"ports.database": "high", "ports.not_reviewed": "info"}
    result = check(services, expected_ports=frozenset({22, 25, 3306}))
    # A porta do próprio site é sempre esperada, e um serviço de risco aparece mesmo estando na lista.
    assert [(f.check_id, f.discriminator) for f in result.findings] == [
        ("ports.database", "3306"),
        ("ports.unexpected", "4444"),
    ]
    assert ("Esperadas, mas não abertas", "25") in result.facts
    assert result.evaluated == CHECKS


def test_doubtful_results_never_resolve_findings() -> None:
    silent = ports.analyze(ctx(), PUBLIC, [], {}, answered=False)
    everything_open = ports.analyze(ctx(), PUBLIC, list(range(1, 1001)), {}, answered=True)
    blocked_midway = ports.analyze(ctx(), PUBLIC, [22, 3306], {}, answered=True)
    for result in (silent, everything_open, blocked_midway):
        assert (result.status, result.evaluated) == ("partial", set())
    assert everything_open.findings == []
    assert ports.analyze(ctx(), PUBLIC, [], {}, answered=True).evaluated == CHECKS


def test_only_a_reply_counts_as_answer() -> None:
    def xml(state: str) -> ET.Element:
        return ET.fromstring(f'<r><host><ports><extraports state="{state}" count="9"/></ports></host></r>')

    assert ports._answered(xml("closed"))
    assert not ports._answered(xml("filtered"))


async def test_blocked_address_is_never_scanned(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ports, "_nmap", None)
    result = await ports.scan(context(NetGuard([]), 80, 443, host="127.0.0.1"), quiet)
    assert result.status == "failed"


async def test_missing_nmap_is_explained(monkeypatch: pytest.MonkeyPatch, local_guard: NetGuard) -> None:
    monkeypatch.setattr(ports, "_BASE", ("nmap-que-nao-existe",))
    result = await ports.scan(context(local_guard, 80, 443), quiet)
    assert (result.status, result.notes) == ("failed", [ports._MISSING])


async def test_real_scan_finds_and_later_resolves_a_port(
    admin: httpx.AsyncClient, site: Callable[..., Site], loopback_allowed: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    server = site(lambda *_: (200, [], b"oi"))
    # Uma porta alta, que só o Infra testaria se não houvesse achado anterior.
    monkeypatch.setattr(worker, "MODULES", (("ports", ports.scan, 95),))
    monkeypatch.setattr(ports, "ALL_PORTS", (str(server.port),))
    target_id = await add_target(admin, expected_ports=[22])
    report = await run(admin, target_id, profile="infra")
    title = f"Porta {server.port} aberta fora do esperado"
    assert (report["status"], [f["title"] for f in report["findings"]]) == ("completed", [title])
    assert {"label": "Serviço identificado", "value": "http"} in report["findings"][0]["evidence"]

    again = await run(admin, target_id, profile="web_full")
    assert title in [f["title"] for f in again["findings"]]

    server.server.shutdown()
    server.server.server_close()
    assert title not in [f["title"] for f in (await run(admin, target_id, profile="web_full"))["findings"]]
    events = (await admin.get(f"/findings/{report['findings'][0]['id']}/events")).json()
    assert [e["to_status"] for e in events] == ["resolved"]


async def test_quick_profile_does_not_touch_ports(
    admin: httpx.AsyncClient, site: Callable[..., Site], loopback_allowed: None
) -> None:
    server = site(lambda *_: (200, [], b"oi"))
    report = await run(admin, await add_target(admin, address=f"http://127.0.0.1:{server.port}"))
    assert [m["module"] for m in report["modules"]] == ["http", "tls"]


async def test_infra_accepts_a_server_without_a_site(
    admin: httpx.AsyncClient, loopback_allowed: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    with socket.create_server(("127.0.0.1", 0)) as closed:
        port = closed.getsockname()[1]
    monkeypatch.setattr(ports, "ALL_PORTS", (str(port),))
    report = await run(admin, await add_target(admin, address=f"127.0.0.1:{port}"), profile="infra")
    assert (report["status"], [m["status"] for m in report["modules"]]) == (
        "completed",
        ["skipped", "skipped", "completed"],
    )


async def test_expected_ports_are_validated_and_can_be_cleared(
    admin: httpx.AsyncClient, loopback_allowed: None
) -> None:
    target_id = await add_target(admin, expected_ports=[443, 22, 22])

    async def patch(body: dict) -> httpx.Response:
        return await admin.patch(f"/targets/{target_id}", json=body)

    assert (await patch({"name": "Novo"})).json()["expected_ports"] == [22, 443]
    refused = await patch({"expected_ports": [70000]})
    assert refused.status_code == 422
    assert "Portas esperadas" in refused.json()["detail"]
    assert (await patch({"expected_ports": None})).json()["expected_ports"] is None
