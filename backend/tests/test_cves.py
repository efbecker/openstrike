"""CVEs: o que entra, o que fica de fora por dúvida e quando um achado é dado como resolvido."""

import json
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from openstrike import cves
from openstrike.db import session_factory
from openstrike.models import CveCache
from openstrike.netguard import NetGuard
from openstrike.scanners.base import Cve, Detected, ModuleResult

from .test_api import add_target
from .test_scanners import context
from .test_worker import fake_modules, run

HOST = "127.0.0.1"
real_cached = cves._cached


def match(version: str = "*", update: str = "*", rest: str = "*:*:*:*:*:*", **extra: object) -> dict:
    criteria = f"cpe:2.3:a:apache:http_server:{version}:{update}:{rest}"
    return {"vulnerable": True, "criteria": criteria, **extra}


def nvd(*matches: dict, cve: str = "CVE-2021-41773", operator: str = "OR", **extra: object) -> dict:
    return {
        "id": cve,
        "vulnStatus": "Analyzed",
        "metrics": {
            "cvssMetricV31": [
                {"type": "Secondary", "cvssData": {"baseScore": 5.0, "baseSeverity": "MEDIUM"}},
                {"type": "Primary", "cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH"}},
            ]
        },
        "configurations": [{"nodes": [{"operator": operator, "negate": False, "cpeMatch": list(matches)}]}],
        **extra,
    }


def known(cve: str, end: str, score: float = 7.5) -> dict:
    ranges = [{"start": None, "start_in": False, "end": end, "end_in": False}]
    return {"id": cve, "score": score, "severity": "high", "exploited": False, "ranges": ranges}


def parse(item: dict) -> dict | None:
    return cves.parse_cve(item, "apache:http_server")


def web(banner: str, port: int = 443) -> ModuleResult:
    return ModuleResult("http", software=cves.read_banner(banner, f"{HOST}:{port}"))


async def look(*modules: ModuleResult, **extra: object) -> ModuleResult:
    return await cves.check(context(NetGuard([]), 80, 443, host=HOST, **extra), list(modules))


@pytest.mark.parametrize(
    ("banner", "expected"),
    [
        ("Apache/2.4.49 (Unix) OpenSSL/1.1.1k", {("apache", "2.4.49"), ("openssl", "1.1.1k")}),
        ("nginx/1.18.0", {("nginx", "1.18.0")}),
        ("Apache/2.4", {("apache", "")}),
        ("nginx", {("nginx", "")}),
        ("PHP/8.1.2-1ubuntu2.14", {("php", "")}),
        ("PHP/8.4.0RC1", {("php", "")}),
        ("Microsoft-IIS/10.0", set()),
        ("cloudflare", set()),
    ],
)
def test_banner(banner: str, expected: set) -> None:
    assert {(s.product, s.version) for s in cves.read_banner(banner, "a:1") if s.product} == expected


@pytest.mark.parametrize(
    ("name", "version", "expected"),
    [
        ("OpenSSH", "9.6p1", "9.6p1"),
        ("OpenSSH", "8.2p1 Ubuntu 4ubuntu0.5", ""),
        ("MySQL", "8.0.36", "8.0.36"),
        ("MySQL", "5.5.5-10.3.39-MariaDB", ""),
        ("MongoDB", "4.4.0 or later", ""),
    ],
)
def test_nmap_version(name: str, version: str, expected: str) -> None:
    assert [s.version for s in cves.from_service(name, version, "", "a:1") if s.product] == [expected]


@pytest.mark.parametrize(
    ("version", "item", "expected"),
    [
        ("2.4.49", {"exact": "2.4.49"}, True),
        ("2.4.50", {"exact": "2.4.49"}, False),
        ("2.4.9", {"end": "2.4.10", "end_in": False}, True),
        ("2.4.10", {"end": "2.4.10", "end_in": False}, False),
        ("2.4.10", {"end": "2.4.10", "end_in": True}, True),
        ("2.4.0", {"start": "2.4", "start_in": True, "end": "2.5.0", "end_in": False}, True),
        ("2.4.0", {"start": "2.4.0", "start_in": False, "end": "2.5.0", "end_in": False}, False),
        ("1.1.1k", {"end": "1.1.1l", "end_in": False}, True),
        ("1.1.1k", {"end": "1.1.1", "end_in": True}, False),
        ("1.0.2zg", {"end": "1.0.2u", "end_in": True}, False),
        ("8.2p1", {"end": "8.2", "end_in": True}, True),
        ("9.3p1", {"end": "9.3", "end_in": False}, False),
        ("9.3p1", {"end": "9.3p2", "end_in": False}, True),
        ("9.3p10", {"end": "9.3p2", "end_in": False}, False),
        ("2.4.1", {"end": "2.5.0-beta", "end_in": False}, False),
    ],
)
def test_version_ranges(version: str, item: dict, expected: bool) -> None:
    assert cves.affected(version, [item]) is expected


def test_reads_nvd_records() -> None:
    parsed = parse(nvd(match("2.4.49", "-"), match(versionEndExcluding="2.4.10"), cisaExploitAdd="2021-11-03"))
    assert parsed
    assert (parsed["id"], parsed["score"], parsed["severity"], parsed["exploited"]) == (
        "CVE-2021-41773",
        7.5,
        "high",
        True,
    )
    assert cves.affected("2.4.49", parsed["ranges"])
    assert cves.affected("2.4.3", parsed["ranges"])
    assert not cves.affected("2.4.50", parsed["ranges"])


def test_doubtful_nvd_records_are_ignored() -> None:
    exact = match("2.4.49")
    other = {"vulnerable": False, "criteria": "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"}
    with_windows = nvd(exact)
    with_windows["configurations"] = [
        {"operator": "AND", "nodes": [{"operator": "OR", "cpeMatch": [m]} for m in (exact, other)]}
    ]
    doubtful = [
        nvd(exact, vulnStatus="Rejected"),
        nvd(exact, cveTags=[{"tags": ["disputed"]}]),
        nvd(exact, other, operator="AND"),
        with_windows,
        nvd(match()),  # "todas as versões", sem dizer a corrigida
        nvd(match(versionStartIncluding="2.4.0")),
        nvd(match("-")),
        nvd(match("2.4.49", "rc1")),
        nvd(match("2.4.49", rest="*:*:*:windows:*:*")),
        nvd({**exact, "vulnerable": False}),
        {**nvd(), "configurations": []},
    ]
    assert [parse(item) for item in doubtful] == [None] * len(doubtful)


async def test_version_match_is_always_possible(cve_sources: dict[str, list]) -> None:
    cve_sources["nvd:apache"] = [known("CVE-2024-1", "2.4.60", 9.8), known("CVE-2021-41773", "2.4.51")]
    cve_sources["kev"] = ["CVE-2021-41773"]
    result = await look(web("Apache/2.4.49 (Unix)"), web("Apache/2.4.49 (Unix)", 80))
    [found] = result.findings
    assert (found.severity, found.discriminator) == ("medium", "apache:2.4.49")
    assert [(c.id, c.confirmed, c.exploited) for c in found.cves] == [
        ("CVE-2021-41773", False, True),
        ("CVE-2024-1", False, False),
    ]
    assert (cves.WHERE, f"{HOST}:443, {HOST}:80") in found.evidence
    assert "possíveis" in (found.title or "")

    patched = await look(web("Apache/2.4.66 (Unix)"))
    assert (patched.status, patched.findings) == ("completed", [])


async def test_distribution_packages_show_no_cve(cve_sources: dict[str, list]) -> None:
    cve_sources |= {"nvd:apache": [known("CVE-2024-1", "2.4.60")], "nvd:nginx": [known("CVE-2024-2", "1.29.0")]}
    assert (await look(web("Apache/2.4.41 (Ubuntu)"))).findings == []
    # Quem revela a distribuição pode ser outro serviço do mesmo servidor.
    ssh = ModuleResult("ports", software=cves.from_service("OpenSSH", "9.2p1 Debian 2+deb12u3", "", f"{HOST}:22"))
    result = await look(web("nginx/1.22.1"), ssh)
    assert (result.status, result.findings) == ("skipped", [])
    assert "distribuição (Debian)" in result.notes[0]


async def test_tested_cve_is_confirmed_and_marked_as_exploited(cve_sources: dict[str, list]) -> None:
    cve_sources["kev"] = ["CVE-2014-0160"]
    found = Detected("tls.heartbleed", "critical", "x", [], cves=(Cve("CVE-2014-0160", confirmed=True),))
    tls = ModuleResult("tls", findings=[found])
    await look(tls)
    assert [(c.confirmed, c.exploited) for c in tls.findings[0].cves] == [(True, True)]


async def test_sources_down_is_not_approval() -> None:
    result = await look(web("nginx/1.18.0"))
    assert (result.status, result.findings, result.cleared) == ("partial", [], set())


@pytest.mark.parametrize(
    ("banner", "closed", "cleared"),
    [
        ("nginx/1.30.0", {22}, True),
        ("nginx/1.30.0", set(), False),  # falta saber da porta 22
        ("nginx", {22}, False),  # só escondeu a versão
        ("", {22, 443}, True),
    ],
)
async def test_resolves_only_what_really_changed(
    banner: str, closed: set[int], cleared: bool, cve_sources: dict[str, list]
) -> None:
    cve_sources |= {"nvd:nginx": [known("CVE-1", "1.20.0")], "kev": []}
    key = cves.fingerprint("nginx", "1.18.0")
    ports = ModuleResult("ports", closed_ports=frozenset(closed))
    result = await look(web(banner), ports, known_cves={key: frozenset({f"{HOST}:443", f"{HOST}:22"})})
    assert result.cleared == ({key} if cleared else set())


@pytest.mark.usefixtures("loopback_allowed")
async def test_report_shows_and_resolves_cves(
    admin: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch, cve_sources: dict[str, list]
) -> None:
    cve_sources |= {"nvd:nginx": [known("CVE-2021-23017", "1.20.1")], "kev": []}
    target_id = await add_target(admin)
    fake_modules(monkeypatch, web("nginx/1.18.0"))
    report = await run(admin, target_id)
    [finding] = report["findings"]
    assert finding["cves"] == [
        {"id": "CVE-2021-23017", "confirmed": False, "score": 7.5, "severity": "high", "exploited": False}
    ]
    assert [r["label"] for r in finding["references"]] == ["CWE-1395"]
    assert [m["module"] for m in report["modules"]] == ["http", "cves"]

    async def history() -> list[str]:
        return [e["to_status"] for e in (await admin.get(f"/findings/{finding['id']}/events")).json()]

    fake_modules(monkeypatch, web("nginx"))
    assert (await run(admin, target_id))["findings"] == []
    assert await history() == []
    fake_modules(monkeypatch, web("nginx/1.30.0"))
    await run(admin, target_id)
    assert await history() == ["resolved"]


async def test_nvd_pages_are_joined_and_cached(db: None, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cves, "NVD_PAUSE", 0)
    asked = []

    def answer(request: httpx.Request) -> httpx.Response:
        asked.append(dict(request.url.params))
        if len(asked) == 1:
            return httpx.Response(503)
        start = int(request.url.params["startIndex"])
        item = nvd(match("2.4.49"), cve=f"CVE-2021-{start}")
        return httpx.Response(200, text=json.dumps({"totalResults": 2, "vulnerabilities": [{"cve": item}]}))

    async with httpx.AsyncClient(transport=httpx.MockTransport(answer)) as client:

        async def get() -> list:
            return await real_cached("nvd:apache", lambda: cves._fetch_product(client, cves.PRODUCTS["apache"]))

        assert [c["id"] for c in await get()] == ["CVE-2021-0", "CVE-2021-1"]
        assert len(await get()) == 2
        assert [a["startIndex"] for a in asked] == ["0", "0", "1"]
        assert asked[0]["virtualMatchString"] == "cpe:2.3:a:apache:http_server"


@pytest.mark.parametrize(("days", "usable"), [(2, True), (31, False)])
async def test_old_copy_covers_an_outage(days: int, usable: bool, db: None) -> None:
    async with session_factory()() as session, session.begin():
        session.add(CveCache(key="kev", data=["CVE-1"], fetched_at=datetime.now(UTC) - timedelta(days=days)))

    async def down() -> list:
        raise cves.SourceError("fora do ar")

    if usable:
        assert await real_cached("kev", down) == ["CVE-1"]
    else:
        with pytest.raises(cves.SourceError):
            await real_cached("kev", down)


async def test_unknown_product_name_in_nvd_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cves, "NVD_PAUSE", 0)
    empty = httpx.MockTransport(lambda _: httpx.Response(200, json={"totalResults": 0, "vulnerabilities": []}))
    async with httpx.AsyncClient(transport=empty) as client:
        with pytest.raises(cves.SourceError):
            await cves._fetch_product(client, cves.PRODUCTS["nginx"])
