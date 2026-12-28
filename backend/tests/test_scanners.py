import datetime
import json
import ssl
from collections.abc import Callable

import pytest

from openstrike.catalog import CATALOG
from openstrike.netguard import NetGuard
from openstrike.scanners import http, tls
from openstrike.scanners.base import ModuleResult, ScanContext
from openstrike.scoring import score

from .conftest import Site

SAFE_HEADERS = [
    ("Strict-Transport-Security", "max-age=31536000"),
    ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("Permissions-Policy", "camera=()"),
]


async def quiet(_: float, __: str) -> None: ...


def context(guard: NetGuard, http_port: int | None, https_port: int | None, **extra: object) -> ScanContext:
    values = {"host": "localhost", "path": "/", "include_subdomains": False, "profile": "web_full", **extra}
    return ScanContext(http_port=http_port, https_port=https_port, guard=guard, **values)  # type: ignore[arg-type]


def ids(result: ModuleResult) -> dict[str, str]:
    return {f.check_id: f.severity for f in result.findings}


async def test_well_configured_site_has_no_findings(site: Callable[..., Site], server_tls, local_guard) -> None:
    def respond(method: str, path: str, _: dict) -> tuple:
        # Como muitas SPAs, devolve 200 com HTML para qualquer caminho.
        return (405 if method == "TRACE" else 200), SAFE_HEADERS, b"<html><script>\nAPI_URL = 1\n</script></html>"

    secure = site(respond, server_tls("localhost"))
    plain = site(lambda *_: (301, [("Location", f"https://localhost:{secure.port}/")], b""))
    result = await http.scan(context(local_guard, plain.port, secure.port), quiet)
    assert result.findings == []
    assert result.status == "completed"
    assert result.evaluated == {c for c in CATALOG if c.startswith("http.")}


async def test_badly_configured_site(site: Callable[..., Site], local_guard: NetGuard) -> None:
    def respond(method: str, path: str, headers: dict) -> tuple:
        if method == "TRACE":
            return 200, [], json.dumps(headers).encode()
        if method == "OPTIONS":
            return 200, [("Allow", "GET, PUT, DELETE")], b""
        if path == "/.env":
            return 200, [], b"APP_KEY=segredo-123\nDB_PASSWORD=outro\n"
        if path == "/.git/HEAD":
            return 200, [], b"ref: refs/heads/main\n"
        if path == "/uploads/":
            return 200, [], b"<html><title>Index of /uploads</title>"
        if path != "/":
            return 404, [], b""
        return (
            200,
            [
                ("Server", "Apache/2.4.1"),
                ("Set-Cookie", "PHPSESSID=valor-secreto; Path=/"),
                ("Set-Cookie", "XSRF-TOKEN=abc; Secure; SameSite=Lax"),
                ("Set-Cookie", "antigo=; Max-Age=0"),
                ("Access-Control-Allow-Origin", headers.get("origin", "")),
                ("Access-Control-Allow-Credentials", "true"),
            ],
            b"oi",
        )

    result = await http.scan(context(local_guard, site(respond).port, None), quiet)
    found = ids(result)
    assert found["http.https_missing"] == "high"
    assert found["http.cors_permissive"] == "high"
    assert found["http.exposed_file"] == "critical"
    assert {"http.trace_enabled", "http.risky_methods", "http.directory_listing", "http.csp_missing"} <= set(found)
    assert [f.discriminator for f in result.findings if f.check_id == "http.cookie_flags"] == ["PHPSESSID"]
    # Segredos do alvo não podem ir para o banco nem, depois, para a IA.
    assert not any(s in repr(result) for s in ("segredo-123", "valor-secreto", "outro\\n"))


async def test_does_not_follow_redirect_out_of_scope(site: Callable[..., Site], local_guard: NetGuard) -> None:
    outside = site(lambda *_: (200, [], b"fora"))
    inside = site(lambda *_: (302, [("Location", f"http://127.0.0.1:{outside.port}/roubo")], b""))
    result = await http.scan(context(local_guard, inside.port, None), quiet)
    assert outside.requests == []
    assert any("fora do escopo" in n for n in result.notes)
    assert "http.csp_missing" not in result.evaluated


async def test_redirect_to_internal_address_is_blocked(site: Callable[..., Site], local_guard, monkeypatch) -> None:
    """Mesmo dentro do escopo de nomes, um subdomínio que aponta para a rede interna é recusado."""
    real = NetGuard.resolve

    async def resolve(self: NetGuard, host: str) -> list[str]:
        return await real(self, "10.9.9.9" if host == "intra.localhost" else host)

    monkeypatch.setattr(NetGuard, "resolve", resolve)
    inside = site(lambda *_: (302, [("Location", "http://intra.localhost/")], b""))
    result = await http.scan(context(local_guard, inside.port, None, include_subdomains=True), quiet)
    assert result.status == "partial"
    assert any("10.9.9.9" in n for n in result.notes)


async def test_unreachable_target_fails_instead_of_looking_clean(local_guard: NetGuard) -> None:
    result = await http.scan(context(local_guard, 1, 1), quiet)
    assert (result.status, result.evaluated) == ("failed", set())


async def test_tls_legacy_server(site: Callable[..., Site], server_tls, local_guard: NetGuard) -> None:
    server = site(lambda *_: (200, [], b""), server_tls("outro.example", legacy=True))
    result = await tls.scan(context(local_guard, None, server.port), quiet)
    assert result.status == "completed", result.notes
    protocols = {f.discriminator for f in result.findings if f.check_id == "tls.legacy_protocol"}
    assert protocols == {"TLS 1.0", "TLS 1.1"}
    found = ids(result)
    assert (found["tls.weak_cipher"], found["tls.cert_hostname"], found["tls.cert_untrusted"]) == (
        "high", "high", "medium",
    )  # fmt: skip
    assert result.evaluated == {c for c in CATALOG if c.startswith("tls.")}


async def test_tls_modern_server_by_ip(site: Callable[..., Site], server_tls, local_guard, ca, tmp_path) -> None:
    context_tls: ssl.SSLContext = server_tls("127.0.0.1")
    context_tls.minimum_version = ssl.TLSVersion.TLSv1_2
    server = site(lambda *_: (200, [], b""), context_tls)
    ca.cert_pem.write_to_path(tmp_path / "ca.pem")
    ctx = context(local_guard, None, server.port, host="127.0.0.1", extra_ca_file=str(tmp_path / "ca.pem"))
    result = await tls.scan(ctx, quiet)
    assert result.status == "completed", result.notes
    assert result.findings == []


async def test_wrong_name_is_not_reported_as_untrusted_ca(
    site: Callable[..., Site], server_tls, local_guard, ca, tmp_path
) -> None:
    server = site(lambda *_: (200, [], b""), server_tls("outro.example"))
    ca.cert_pem.write_to_path(tmp_path / "ca.pem")
    ctx = context(local_guard, None, server.port, profile="quick", extra_ca_file=str(tmp_path / "ca.pem"))
    assert set(ids(await tls.scan(ctx, quiet))) == {"tls.cert_hostname"}


async def test_unreadable_internal_ca_makes_result_partial(site: Callable[..., Site], server_tls, local_guard) -> None:
    server = site(lambda *_: (200, [], b""), server_tls("localhost"))
    result = await tls.scan(context(local_guard, None, server.port, extra_ca_file="/nao/existe.pem"), quiet)
    assert result.status == "partial"
    assert "tls.cert_untrusted" not in result.evaluated


@pytest.mark.parametrize(
    ("days", "check_id", "severity"),
    [(-3, "tls.cert_expired", "critical"), (3, "tls.cert_expiring", "high"), (20, "tls.cert_expiring", "low")],
)
def test_certificate_dates(ca, local_guard: NetGuard, days: int, check_id: str, severity: str) -> None:
    now = datetime.datetime.now(datetime.UTC)
    cert = ca.issue_cert("localhost", not_after=now + datetime.timedelta(days=days, hours=1))
    deployment = {
        "received_certificate_chain": [{"as_pem": cert.cert_chain_pems[0].bytes().decode()}],
    }
    result = ModuleResult("tls")
    tls._check_certificate(context(local_guard, None, 443), result, deployment, tls.Trust(True), now)
    assert ids(result) == {check_id: severity}


def test_score() -> None:
    assert score([]) == 100
    assert score(["critical"]) <= 39
    assert score(["high"]) <= 69
    assert score(["low"] * 50) == 88
    assert score(["info"] * 50) == 100
    assert score(["critical"] * 9 + ["high"] * 9) == 0


async def test_cookie_references_match_what_is_missing(site: Callable[..., Site], local_guard: NetGuard) -> None:
    server = site(lambda *_: (200, [("Set-Cookie", "a=1; Secure; SameSite=Lax")], b"oi"))
    result = await http.scan(context(local_guard, server.port, None), quiet)
    [found] = [f for f in result.findings if f.check_id == "http.cookie_flags"]
    assert [r.label for r in found.references] == ["CWE-1004"]


@pytest.mark.parametrize(
    ("status", "location", "flagged", "text"),
    [
        (301, "https://localhost:{secure}/?sid=segredo", False, "Sim: "),
        (302, "https://outro.example/", False, "https://outro.example/, em outro endereço"),
        (302, "http://outro.example/", True, "redireciona para http://outro.example/"),
        (302, "/", True, "laço de redirecionamentos, sempre em HTTP"),
        (302, "https://localhost:{secure}/volta", True, "passa por HTTPS, mas volta para http://outro.example/"),
        (302, "https://localhost:{secure}/laco", None, "laço"),
        (302, "http://[", None, "endereço inválido"),
        (200, None, True, "sem redirecionar"),
        (503, None, None, "erro HTTP 503"),
    ],
)
async def test_http_to_https_redirect(
    site: Callable[..., Site], server_tls, local_guard, status: int, location: str | None, flagged: bool | None, text
) -> None:
    def respond(_: str, path: str, __: dict) -> tuple:
        back = {"/volta": "http://outro.example/", "/laco": f"http://localhost:{plain.port}/"}.get(path)
        return (302, [("Location", back)], b"") if back else (200, [], b"oi")

    secure = site(respond, server_tls("localhost"))
    headers = [("Location", location.format(secure=secure.port))] if location else []
    plain = site(lambda *_: (status, headers, b""))
    result = await http.scan(context(local_guard, plain.port, secure.port, profile="quick"), quiet)

    summary = dict(result.facts)["HTTP leva para HTTPS"]
    assert text in summary
    assert "segredo" not in summary
    assert ("http.redirect_missing" in result.evaluated) == (flagged is not None)
    assert ("http.redirect_missing" in ids(result)) == bool(flagged)
    # O resultado também aparece no achado de HSTS, e a descrição avisa quando os dois problemas se somam.
    [hsts] = [f for f in result.findings if f.check_id == "http.hsts"]
    assert ("HTTP leva para HTTPS", summary) in hsts.evidence
    assert ("também não leva para HTTPS" in hsts.description) == bool(flagged)


async def test_closed_http_port_needs_no_redirect(site: Callable[..., Site], server_tls, local_guard) -> None:
    secure = site(lambda *_: (200, [], b"oi"), server_tls("localhost"))
    result = await http.scan(context(local_guard, 1, secure.port, profile="quick"), quiet)
    assert "está fechada" in dict(result.facts)["HTTP leva para HTTPS"]
    assert "http.redirect_missing" in result.evaluated
    assert "http.redirect_missing" not in ids(result)

    result = await http.scan(context(local_guard, None, secure.port, profile="quick"), quiet)
    assert "Sem teste" in dict(result.facts)["HTTP leva para HTTPS"]
    assert "http.redirect_missing" not in result.evaluated
