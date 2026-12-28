"""CDN na borda: reconhecimento, e o que muda na verificação e no relatório."""

import asyncio
import socket
from collections.abc import Callable

import httpx
import pytest

from openstrike import cdn
from openstrike.netguard import NetGuard
from openstrike.scanners import ports

from .conftest import Site
from .test_api import add_target
from .test_worker import run


@pytest.mark.parametrize(
    ("canonical", "name"),
    [
        ("www.armazem.cloud.cdn.gocache.net", "GoCache"),
        ("d111111abcdef8.cloudfront.net.", "Amazon CloudFront"),
        ("E123.a.AkamaiEdge.net", "Akamai"),
        ("www.site.example", None),
        ("naogocache.net", None),
        ("gocache.net.site.example", None),
        ("", None),
    ],
)
def test_names(canonical: str, name: str | None) -> None:
    found = cdn.from_name("site.example", canonical)
    assert (found.name if found else None) == name


@pytest.mark.parametrize(
    ("header", "name"),
    [
        (("server", "gocache"), "GoCache"),
        (("cf-ray", "8c1-GRU"), "Cloudflare"),
        (("via", "1.1 abc.cloudfront.net (CloudFront)"), "Amazon CloudFront"),
        (("x-served-by", "cache-gru-sbsp2090053-GRU"), "Fastly"),
        (("server", "nginx"), None),
        (("via", "1.1 varnish"), None),
        (("x-cache", "HIT"), None),
    ],
)
def test_headers(header: tuple[str, str], name: str | None) -> None:
    found = cdn.from_headers([header])
    assert (found.name if found else None) == name


async def test_dns_uses_the_canonical_name(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake(*_: object, flags: int, **__: object) -> list:
        assert flags == socket.AI_CANONNAME
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "x.cdn.gocache.net", ("170.82.173.30", 0))]

    monkeypatch.setattr(asyncio.get_running_loop(), "getaddrinfo", fake)
    found = await cdn.from_dns(NetGuard([]), "site.example")
    assert found == cdn.Cdn("GoCache", "O DNS de site.example aponta para x.cdn.gocache.net")
    assert await cdn.from_dns(NetGuard([]), "170.82.173.30") is None


@pytest.mark.usefixtures("loopback_allowed")
@pytest.mark.parametrize("profile", ["discreet", "web_full", "infra"])
async def test_ports_of_a_cdn_are_never_touched(
    admin: httpx.AsyncClient, site: Callable[..., Site], monkeypatch: pytest.MonkeyPatch, profile: str
) -> None:
    monkeypatch.setattr(ports, "_nmap", None)
    monkeypatch.setattr(ports, "_knock", None)
    server = site(lambda *_: (200, [("Server", "gocache")], b"oi"))
    report = await run(admin, await add_target(admin, address=f"http://127.0.0.1:{server.port}"), profile=profile)
    assert report["cdn"] == {"name": "GoCache", "evidence": "O site respondeu com o cabeçalho server: gocache"}
    module = next(m for m in report["modules"] if m["module"] == "ports")
    assert (module["status"], module["facts"][0]["value"]) == ("skipped", str(server.port))
    # Os cabeçalhos são do site e continuam valendo.
    assert "http.csp_missing" in [f["check_id"] for f in report["findings"]]
    assert report["score"] is not None


@pytest.mark.usefixtures("loopback_allowed")
async def test_generic_cache_only_gives_a_note(admin: httpx.AsyncClient, site: Callable[..., Site]) -> None:
    server = site(lambda *_: (200, [("X-Cache", "HIT")], b"oi"))
    report = await run(admin, await add_target(admin, address=f"http://127.0.0.1:{server.port}"))
    assert report["cdn"] is None
    assert any("cache ou proxy" in n for n in report["modules"][0]["notes"])
