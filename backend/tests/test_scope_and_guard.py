import asyncio
import ipaddress
import socket

import pytest

from openstrike.netguard import Blocked, NetGuard, Unreachable, is_allowed
from openstrike.scope import InvalidAddress, in_scope, parse_address


@pytest.mark.parametrize(
    ("raw", "canonical", "http_port", "https_port"),
    [
        ("Exemplo.com.br", "exemplo.com.br", 80, 443),
        ("https://exemplo.com.br/", "exemplo.com.br", 80, 443),
        ("exemplo.com.br:443", "exemplo.com.br", 80, 443),
        ("https://exemplo.com.br/painel", "exemplo.com.br/painel", 80, 443),
        ("https://10.0.0.5:8443", "https://10.0.0.5:8443", None, 8443),
        ("painel.interno:8443", "https://painel.interno:8443", None, 8443),
        ("http://painel.interno:8080", "http://painel.interno:8080", 8080, None),
        ("ação.com.br", "xn--ao-siap.com.br".replace("ao-siap", "ao-zia7a"), 80, 443),
        ("2001:db8::1", "[2001:db8::1]", 80, 443),
        ("https://[2001:db8::1]:8443", "https://[2001:db8::1]:8443", None, 8443),
    ],
)
def test_parse_address(raw: str, canonical: str, http_port: int | None, https_port: int | None) -> None:
    if raw == "ação.com.br":
        canonical = "ação.com.br".encode("idna").decode()
    address = parse_address(raw)
    assert (address.canonical, address.http_port, address.https_port) == (canonical, http_port, https_port)


@pytest.mark.parametrize(
    "raw",
    [
        "", "ftp://exemplo.com", "https://user:senha@exemplo.com", "exemplo.com/?a=1", "-oProxy=x",
        "exemplo.com;id", "exemplo.com{127.0.0.1}", "127.1", "0x7f.0x1", "2130706433", "exemplo.com:0",
        "exemplo.com:99999", "exemplo.com/a\r\nHost: x", "fe80::1%eth0",
    ],
)  # fmt: skip
def test_rejects_invalid_address(raw: str) -> None:
    with pytest.raises(InvalidAddress):
        parse_address(raw)


def test_scope() -> None:
    assert in_scope("exemplo.com", "exemplo.com", False)
    assert not in_scope("www.exemplo.com", "exemplo.com", False)
    assert in_scope("www.exemplo.com", "exemplo.com", True)
    assert not in_scope("maliciosoexemplo.com", "exemplo.com", True)


def allowed(ip: str, *networks: str) -> bool:
    return is_allowed(ipaddress.ip_address(ip), [ipaddress.ip_network(n) for n in networks])


@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "100.64.0.1", "169.254.169.254", "0.0.0.0",
        "224.0.0.1", "255.255.255.255", "::1", "::", "fc00::1", "fe80::1", "ff02::1", "100.100.100.200",
        "::ffff:127.0.0.1", "::ffff:10.0.0.1", "2002:7f00:1::", "64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe",
        "168.63.129.16",
    ],
)  # fmt: skip
def test_blocks_non_public_by_default(ip: str) -> None:
    assert not allowed(ip)


def test_allows_public_and_released_networks() -> None:
    assert allowed("8.8.8.8")
    assert allowed("2606:4700::1111")
    assert allowed("10.20.0.5", "10.20.0.0/16")
    assert allowed("::ffff:10.20.0.5", "10.20.0.0/16")
    assert not allowed("10.21.0.5", "10.20.0.0/16")


def test_broad_network_does_not_open_metadata_or_loopback() -> None:
    assert not allowed("169.254.169.254", "0.0.0.0/0", "::/0")
    assert not allowed("127.0.0.1", "0.0.0.0/0")
    assert not allowed("0.0.0.0", "0.0.0.0/0")
    assert allowed("127.0.0.1", "127.0.0.0/8")


async def test_dns_answer_is_filtered(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake(host: str, *_: object, **__: object) -> list:
        ips = {"misto.example": ["10.0.0.1", "93.184.215.14"], "interno.example": ["10.0.0.1"]}[host]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0)) for ip in ips]

    monkeypatch.setattr(asyncio.get_running_loop(), "getaddrinfo", fake)
    guard = NetGuard([])
    assert await guard.resolve("misto.example") == ["93.184.215.14"]
    with pytest.raises(Blocked):
        await guard.connect_ip("interno.example", 80)


@pytest.mark.parametrize(
    ("error", "www", "expected", "suggests"),
    [
        (socket.gaierror(socket.EAI_NONAME, ""), "93.184.215.14", "não encontrou o domínio", True),
        (socket.gaierror(socket.EAI_NODATA, ""), "93.184.215.14", "não aponta para nenhum", True),
        (socket.gaierror(socket.EAI_NONAME, ""), None, "não encontrou o domínio", False),
        (socket.gaierror(socket.EAI_NONAME, ""), "10.0.0.1", "não encontrou o domínio", False),
        (socket.gaierror(socket.EAI_AGAIN, ""), "93.184.215.14", "falhou ou demorou", False),
        (TimeoutError(), "93.184.215.14", "falhou ou demorou", False),
    ],
)
async def test_dns_errors_are_distinct(
    monkeypatch: pytest.MonkeyPatch, error: Exception, www: str | None, expected: str, suggests: bool
) -> None:
    async def fake(host: str, *_: object, **__: object) -> list:
        if host == "www.site.example" and www:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (www, 0))]
        raise error

    monkeypatch.setattr(asyncio.get_running_loop(), "getaddrinfo", fake)
    with pytest.raises(Unreachable) as info:
        await NetGuard([]).resolve("site.example")
    assert expected in str(info.value)
    assert ("www.site.example" in str(info.value)) is suggests


async def test_refused_port_is_distinct(local_guard: NetGuard) -> None:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    with pytest.raises(Unreachable) as info:
        await local_guard.connect_ip("127.0.0.1", port)
    assert info.value.refused
