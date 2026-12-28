"""Módulo Web e HTTP. Usa só GET, OPTIONS e TRACE, e nunca envia dados que alterem o alvo."""

import asyncio
import re
import secrets
from dataclasses import dataclass, replace
from urllib.parse import urljoin, urlsplit

from ..catalog import cwe
from ..cdn import cache_hint, from_headers
from ..cves import read_banner
from ..netguard import Blocked, Unreachable
from ..scope import InvalidAddress, is_ip, normalize_host, url_host
from .base import TLS_CUT, Detected, ModuleResult, Progress, ScanContext, Severity, Sign
from .client import GuardedClient, Response, build_url

_MAX_REDIRECTS = 5
_REFUSALS = (403, 406, 429, 503)  # como um firewall de aplicação costuma barrar
MANY_SILENT = 5
_PROBE_ORIGIN = "https://openstrike-cors.invalid"
_SESSION_COOKIE = re.compile(r"sess|sid|auth|token|jwt|login|remember", re.I)
_CSRF_COOKIE = re.compile(r"xsrf|csrf", re.I)
_COOKIE_CWE = {"Secure": cwe(614), "HttpOnly": cwe(1004), "SameSite": cwe(1275)}
_PAGE_CHECKS = (
    "http.csp_missing",
    "http.csp_weak",
    "http.content_type_options",
    "http.clickjacking",
    "http.referrer_policy",
    "http.permissions_policy",
)


@dataclass
class Walk:
    """Caminho percorrido a partir de uma URL, sem sair do escopo autorizado."""

    responses: list[Response]
    left_scope: str | None = None  # destino que não foi seguido
    broken: str | None = None
    pending: str | None = None  # último destino válido, quando não foi possível ou permitido abri-lo

    @property
    def last(self) -> Response:
        return self.responses[-1]


async def _walk(client: GuardedClient, ctx: ScanContext, url: str) -> Walk:
    walk = Walk([await client.request("GET", url, {"Origin": _PROBE_ORIGIN})])
    while walk.last.is_redirect:
        try:
            destination = urljoin(walk.last.url, walk.last.get("location") or "")
            parts = urlsplit(destination)
            host = normalize_host(parts.hostname or "")
            _ = parts.port
        except (ValueError, InvalidAddress):
            walk.broken = "O site redireciona para um endereço inválido."
            break
        walk.pending = destination
        if parts.scheme not in ("http", "https") or not ctx.allows(host):
            walk.left_scope = f"{parts.scheme}://{parts.netloc.rpartition('@')[2]}"
            break
        if len(walk.responses) > _MAX_REDIRECTS:
            walk.broken = "O site redireciona vezes demais."
            break
        try:
            walk.responses.append(
                await client.request("GET", parts._replace(fragment="").geturl(), {"Origin": _PROBE_ORIGIN})
            )
        except (Unreachable, Blocked) as exc:
            walk.broken = str(exc)
            break
        walk.pending = None
    return walk


@dataclass(frozen=True)
class HttpsRedirect:
    """O que acontece com quem acessa o site por HTTP, na porta 80 ou na que foi cadastrada."""

    ok: bool | None  # nulo: não deu para concluir
    summary: str


def _bare(url: str) -> str:
    """O endereço sem usuário nem parâmetros, que podem ter dados de sessão."""
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc.rpartition('@')[2]}{parts.path}"[:300]


def _https_redirect(ctx: ScanContext, plain: Walk | None, error: Unreachable | Blocked | None) -> HttpsRedirect:
    if ctx.http_port is None:
        return HttpsRedirect(None, f"Sem teste: o alvo foi cadastrado só com a porta {ctx.https_port}")
    port = f"porta {ctx.http_port}"
    if plain is None:
        if isinstance(error, Unreachable) and error.refused:
            return HttpsRedirect(True, f"Dispensado: a {port} está fechada")
        return HttpsRedirect(None, f"Sem conclusão: a {port} não respondeu como esperado")

    first = plain.responses[0]
    if not first.is_redirect:
        if first.status >= 500:
            return HttpsRedirect(None, f"Sem conclusão: a {port} respondeu com erro HTTP {first.status}")
        return HttpsRedirect(False, f"Não: a {port} responde HTTP {first.status}, sem redirecionar")

    if plain.last.is_redirect and plain.pending is None:
        return HttpsRedirect(None, f"Sem conclusão: a {port} redireciona para um endereço inválido")
    steps = [r.url for r in plain.responses[1:]] + ([plain.pending] if plain.pending else [])
    used_https = any(s.startswith("https:") for s in steps)
    if len(plain.responses) > _MAX_REDIRECTS and plain.last.is_redirect and not plain.left_scope:
        if used_https:
            return HttpsRedirect(None, f"Sem conclusão: a {port} entra em um laço de redirecionamentos")
        return HttpsRedirect(False, f"Não: a {port} entra em um laço de redirecionamentos, sempre em HTTP")
    end = _bare(steps[-1])
    if not end.startswith("https:"):
        how = "passa por HTTPS, mas volta para" if used_https else "redireciona para"
        return HttpsRedirect(False, f"Não: a {port} {how} {end}")
    other = "" if urlsplit(end).hostname == ctx.host else ", em outro endereço"
    return HttpsRedirect(True, f"Sim: a {port} responde HTTP {first.status} e leva para {end}{other}")


async def scan(ctx: ScanContext, progress: Progress) -> ModuleResult:
    result = ModuleResult("http")
    async with GuardedClient(ctx.guard) as client:
        await progress(0.0, "Acessando o site")
        plain, plain_error = await _open(client, ctx, "http", ctx.http_port)
        secure, secure_error = await _open(client, ctx, "https", ctx.https_port)

        if isinstance(plain_error, Blocked) or isinstance(secure_error, Blocked):
            return ModuleResult("http", "failed", [str(plain_error or secure_error)])
        # HTTPS cortado no meio costuma ser um firewall. Aí a resposta por HTTP também pode ser dele.
        cut = isinstance(secure_error, Unreachable) and secure_error.cut
        if cut:
            result.signs.append(Sign(TLS_CUT.format(port=ctx.https_port)))
        main = secure or plain
        if main is None:
            errors = dict.fromkeys(str(e) for e in (secure_error, plain_error) if e)
            status = "skipped" if ctx.web_optional else "failed"
            return ModuleResult("http", status, list(errors), signs=result.signs)

        _check_https(ctx, result, plain, secure, secure_error)
        redirect = _https_redirect(ctx, plain, plain_error)
        await progress(0.25, "Lendo cabeçalhos e cookies")
        _describe(result, main)
        if secure:
            _check_redirect(result, redirect, plain)
            _check_hsts(result, secure.responses[0], redirect)
        elif secure_error and not secure_error.refused:
            result.partial(str(secure_error))
        _check_page(result, main)
        _check_versions(result, main)
        walks = [w for w in (secure, plain) if w]
        _collect_software(ctx, result, walks)
        _detect_cdn(ctx, result, walks)
        _check_cookies(result, walks)
        _check_cors(result, main)

        origin = main.responses[0].url
        await progress(0.45, "Verificando métodos HTTP")
        await _check_methods(client, result, origin)
        await progress(0.6, "Procurando arquivos expostos")
        silent, tried = await _check_exposed(client, ctx, result, origin)
        if ctx.full:
            await progress(0.85, "Verificando listagem de diretórios")
            more_silent, more_tried = await _check_listing(client, result, origin)
            silent, tried = silent + more_silent, tried + more_tried
        if silent > 1 and silent * 2 >= tried:
            text = f"{silent} de {tried} endereços testados no site não responderam, embora a página inicial responda."
            result.signs.append(Sign(text, sure=silent >= MANY_SILENT))
        await _check_still_answers(client, result, main.responses[0])
    if cut:
        result.software = []
        # O conteúdo de um arquivo exposto se prova sozinho. O resto depende de quem respondeu.
        result.findings = [
            f if f.check_id == "http.exposed_file" else replace(f, tentative=True) for f in result.findings
        ]
    return result


async def _check_still_answers(client: GuardedClient, result: ModuleResult, first: Response) -> None:
    """Repete o primeiro acesso no fim. Se a resposta mudou, algo reagiu à verificação."""
    if first.status >= 400:
        return
    try:
        again = await client.request("GET", first.url, {"Origin": _PROBE_ORIGIN})
    except (Unreachable, Blocked):
        change = "no fim não respondeu mais"
    else:
        if again.status not in _REFUSALS:
            return
        change = f"no fim respondeu HTTP {again.status}"
    text = f"O site respondeu HTTP {first.status} no início da verificação e {change}."
    result.partial(text)
    result.signs.append(Sign(text))


async def _open(
    client: GuardedClient, ctx: ScanContext, scheme: str, port: int | None
) -> tuple[Walk | None, Unreachable | Blocked | None]:
    if port is None:
        return None, None
    try:
        return await _walk(client, ctx, build_url(scheme, ctx.host, port, ctx.path)), None
    except (Unreachable, Blocked) as exc:
        return None, exc


def _describe(result: ModuleResult, walk: Walk) -> None:
    result.facts += [("Endereço analisado", walk.last.url), ("Resposta", f"HTTP {walk.last.status}")]
    if len(walk.responses) > 1:
        result.facts.append(("Redirecionamentos", " → ".join(r.url for r in walk.responses)))
    if walk.left_scope:
        result.facts.append(("Destino fora do escopo", walk.left_scope))
        result.notes.append(
            f"O site redireciona para {walk.left_scope}, que está fora do escopo autorizado e não foi analisado."
        )
    if walk.broken:
        result.partial(walk.broken)


def _check_https(
    ctx: ScanContext,
    result: ModuleResult,
    plain: Walk | None,
    secure: Walk | None,
    secure_error: Unreachable | Blocked | None,
) -> None:
    if secure:
        result.check("http.https_missing")
    elif ctx.https_port is None or (isinstance(secure_error, Unreachable) and secure_error.refused):
        assert plain is not None  # noqa: S101 - garantido por quem chama
        first = plain.responses[0]
        tried = f"A porta {ctx.https_port} recusou a conexão" if ctx.https_port else "Alvo cadastrado só com HTTP"
        result.check(
            "http.https_missing",
            Detected(
                "http.https_missing",
                "high",
                "O site respondeu por HTTP, sem criptografia, e não há HTTPS disponível.",
                [("Endereço", first.url), ("Resposta", f"HTTP {first.status}"), ("HTTPS", tried)],
            ),
        )


def _check_redirect(result: ModuleResult, redirect: HttpsRedirect, plain: Walk | None) -> None:
    result.facts.append(("HTTP leva para HTTPS", redirect.summary))
    if redirect.ok is None:
        return
    found = None
    if not redirect.ok and plain:
        first = plain.responses[0]
        found = Detected(
            "http.redirect_missing",
            "medium",
            "Quem acessa o endereço por HTTP não termina em uma conexão HTTPS.",
            [("Endereço", first.url), ("Resposta", f"HTTP {first.status}"), ("HTTP leva para HTTPS", redirect.summary)],
        )
    result.check("http.redirect_missing", found)


def _check_hsts(result: ModuleResult, response: Response, redirect: HttpsRedirect) -> None:
    if is_ip(urlsplit(response.url).hostname or ""):
        return  # navegadores ignoram HSTS em endereços IP
    value = response.get("strict-transport-security")
    evidence = [
        ("Endereço", response.url),
        ("Strict-Transport-Security", value or "ausente"),
        ("HTTP leva para HTTPS", redirect.summary),
    ]
    # Os dois problemas se somam: sem HSTS nem redirecionamento, nada tira o usuário do HTTP.
    exposed = (
        " Como o acesso por HTTP também não leva para HTTPS, quem digita o endereço sem https:// pode ter toda a "
        "navegação interceptada, e não só o primeiro acesso."
        if redirect.ok is False
        else ""
    )
    found = None
    if value is None:
        found = Detected(
            "http.hsts",
            "medium",
            f"O site não envia o cabeçalho Strict-Transport-Security.{exposed}",
            evidence,
            title="HSTS ausente",
        )
    else:
        match = re.search(r"max-age\s*=\s*\"?(\d+)", value, re.I)
        seconds = int(match.group(1)[:12]) if match else 0
        if seconds < 15_552_000:
            found = Detected(
                "http.hsts",
                "low",
                f"O HSTS vale por {seconds // 86_400} dias. O recomendado é pelo menos 180.{exposed}",
                evidence,
                title="HSTS com prazo curto",
            )
    result.check("http.hsts", found)


def _csp_directives(value: str) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for part in value.split(";"):
        words = part.split()
        if words:
            directives.setdefault(words[0].lower(), [w.lower() for w in words[1:]])
    return directives


def _csp_problems(directives: dict[str, list[str]]) -> list[str]:
    sources = directives.get("script-src", directives.get("default-src"))
    if sources is None:
        return ["não limita scripts (falta script-src ou default-src)"]
    problems = []
    # Com nonce ou hash, navegadores atuais ignoram 'unsafe-inline'.
    strict = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in sources)
    if "'unsafe-inline'" in sources and not strict:
        problems.append("permite scripts embutidos na página ('unsafe-inline')")
    if "'unsafe-eval'" in sources:
        problems.append("permite executar texto como código ('unsafe-eval')")
    if "'strict-dynamic'" not in sources and any(s in ("*", "http:", "https:", "data:") for s in sources):
        problems.append("aceita scripts de qualquer origem")
    return problems


def _check_page(result: ModuleResult, walk: Walk) -> None:
    page = walk.last
    if page.is_redirect:
        return  # a página de verdade está em outro lugar; não há o que concluir
    if page.status >= 500:
        result.partial(f"O site respondeu com erro (HTTP {page.status}). Os cabeçalhos da página não foram avaliados.")
        return
    where = ("Endereço", page.url)

    def missing(check_id: str, header: str, severity: Severity) -> Detected | None:
        if page.get(header) is not None:
            return None
        return Detected(check_id, severity, f"A página não envia o cabeçalho {header}.", [where, (header, "ausente")])

    # Várias políticas valem juntas: basta uma delas restringir.
    policies = [_csp_directives(p) for v in page.all("content-security-policy") for p in v.split(",")]
    policies = [p for p in policies if p]
    raw_csp = page.get("content-security-policy") or ""
    if not policies:
        evidence = [where, ("Content-Security-Policy", "ausente")]
        if report_only := page.get("content-security-policy-report-only"):
            evidence.append(("Content-Security-Policy-Report-Only", report_only[:1000]))
        result.check(
            "http.csp_missing",
            Detected("http.csp_missing", "medium", "A página não define uma política de conteúdo.", evidence),
        )
        result.check("http.csp_weak")
    else:
        problems = min((_csp_problems(p) for p in policies), key=len)
        result.check("http.csp_missing")
        result.check(
            "http.csp_weak",
            Detected(
                "http.csp_weak",
                "low",
                f"A política {'; '.join(problems)}.",
                [where, ("Content-Security-Policy", raw_csp[:1000])],
            )
            if problems
            else None,
        )

    nosniff = (page.get("x-content-type-options") or "").split(",")[0].strip().lower()
    result.check(
        "http.content_type_options",
        None
        if nosniff == "nosniff"
        else Detected(
            "http.content_type_options",
            "low",
            "A página não envia X-Content-Type-Options: nosniff.",
            [where, ("X-Content-Type-Options", nosniff or "ausente")],
        ),
    )
    frame_options = (page.get("x-frame-options") or "").strip().lower()
    framed = not any("frame-ancestors" in p for p in policies) and not re.match(r"(deny|sameorigin)\b", frame_options)
    result.check(
        "http.clickjacking",
        Detected(
            "http.clickjacking",
            "medium",
            "A página não limita quem pode exibi-la em uma moldura.",
            [where, ("X-Frame-Options", frame_options or "ausente"), ("CSP frame-ancestors", "ausente")],
        )
        if framed
        else None,
    )
    result.check("http.referrer_policy", missing("http.referrer_policy", "Referrer-Policy", "info"))
    result.check("http.permissions_policy", missing("http.permissions_policy", "Permissions-Policy", "info"))


def _check_versions(result: ModuleResult, walk: Walk) -> None:
    found: dict[str, str] = {}
    for response in walk.responses:
        for name in ("Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator"):
            value = response.get(name)
            if value and re.search(r"\d+\.\d+", value):
                found[name] = value[:200]
    result.check(
        "http.version_disclosure",
        Detected(
            "http.version_disclosure",
            "low",
            "Os cabeçalhos mostram a versão exata do software instalado.",
            list(found.items()),
        )
        if found
        else None,
    )


def _collect_software(ctx: ScanContext, result: ModuleResult, walks: list[Walk]) -> None:
    for response in (r for w in walks for r in w.responses):
        parts = urlsplit(response.url)
        if parts.hostname != ctx.host:
            continue  # um subdomínio pode ser outro servidor
        location = f"{url_host(ctx.host)}:{parts.port or (443 if response.is_https else 80)}"
        for name in ("server", "x-powered-by"):
            result.software += read_banner(response.get(name) or "", location)


def _detect_cdn(ctx: ScanContext, result: ModuleResult, walks: list[Walk]) -> None:
    # Um subdomínio pode passar por outro caminho.
    headers = [h for w in walks for r in w.responses if urlsplit(r.url).hostname == ctx.host for h in r.headers]
    result.cdn = from_headers(headers)
    if not (result.cdn or ctx.cdn) and (hint := cache_hint(headers)):
        result.facts.append(("Sinal de cache ou proxy", hint))
        result.notes.append(
            "A resposta passou por um cache ou proxy que não foi identificado. Se ele não estiver no próprio servidor, "
            "as portas e o TLS deste relatório são dele."
        )


def _check_cookies(result: ModuleResult, walks: list[Walk]) -> None:
    seen: set[str] = set()
    found = []
    for response in (r for w in walks for r in w.responses):
        for raw in response.all("set-cookie"):
            first, *attributes = raw.split(";")
            name, separator, value = first.strip().partition("=")
            if not separator or not name or name in seen:
                continue
            flags = {a.strip().split("=")[0].lower() for a in attributes}
            # Cookie sendo apagado não protege nem expõe nada.
            if not value.strip('"') or any(a.strip().lower() == "max-age=0" for a in attributes):
                continue
            seen.add(name)
            missing = []
            if "secure" not in flags:
                missing.append("Secure")
            if "httponly" not in flags and not _CSRF_COOKIE.search(name):
                missing.append("HttpOnly")
            if "samesite" not in flags:
                missing.append("SameSite")
            if not missing:
                continue
            sensitive = _SESSION_COOKIE.search(name) and not _CSRF_COOKIE.search(name)
            severity: Severity = "medium" if sensitive and set(missing) - {"SameSite"} else "low"
            # O valor do cookie pode dar acesso a uma sessão, então nunca é guardado.
            shown = "; ".join([f"{name}=[oculto]", *(a.strip() for a in attributes)])
            found.append(
                Detected(
                    "http.cookie_flags",
                    severity,
                    f"O cookie {name} foi enviado sem {', '.join(missing)}.",
                    [("Endereço", response.url), ("Set-Cookie", shown[:500])],
                    title=f"Cookie {name[:80]} sem {', '.join(missing)}",
                    discriminator=name,
                    references=tuple(_COOKIE_CWE[flag] for flag in missing),
                )
            )
    result.check("http.cookie_flags", *found[:20])


def _check_cors(result: ModuleResult, walk: Walk) -> None:
    page = walk.last
    if page.status >= 500 or page.is_redirect:
        return
    origin = page.get("access-control-allow-origin")
    credentials = (page.get("access-control-allow-credentials") or "").strip().lower() == "true"
    evidence = [
        ("Endereço", page.url),
        ("Origin enviado no teste", _PROBE_ORIGIN),
        ("Access-Control-Allow-Origin", origin or "ausente"),
        ("Access-Control-Allow-Credentials", "true" if credentials else "ausente"),
    ]
    found = None
    if origin == _PROBE_ORIGIN:
        found = Detected(
            "http.cors_permissive",
            "high" if credentials else "low",
            "O site aceita qualquer origem e ainda permite o envio de cookies."
            if credentials
            else "O site aceita qualquer origem, mas sem cookies. Só dados já públicos ficam acessíveis.",
            evidence,
        )
    elif origin == "*":
        found = Detected(
            "http.cors_permissive",
            "info",
            "Qualquer site pode ler esta página, sem cookies. Em conteúdo público isso é aceitável.",
            evidence,
        )
    result.check("http.cors_permissive", found)


async def _check_methods(client: GuardedClient, result: ModuleResult, url: str) -> None:
    marker = secrets.token_hex(8)
    try:
        trace = await client.request("TRACE", url, {"X-OpenStrike-Trace": marker}, max_body=8192)
        enabled = trace.status == 200 and marker.encode() in trace.body
        result.check(
            "http.trace_enabled",
            Detected(
                "http.trace_enabled",
                "low",
                "O servidor respondeu ao TRACE e devolveu os cabeçalhos enviados.",
                [("Requisição", f"TRACE {url}"), ("Resposta", f"HTTP {trace.status}")],
            )
            if enabled
            else None,
        )
        options = await client.request("OPTIONS", url, max_body=1024)
    except (Unreachable, Blocked) as exc:
        result.partial(f"Não foi possível verificar os métodos HTTP. {exc}")
        return
    allow = options.get("allow") or ""
    risky = [m for m in ("PUT", "DELETE", "PATCH") if m in {a.strip().upper() for a in allow.split(",")}]
    result.check(
        "http.risky_methods",
        Detected(
            "http.risky_methods",
            "info",
            f"O servidor anuncia os métodos {', '.join(risky)}.",
            [("Requisição", f"OPTIONS {url}"), ("Allow", allow[:300])],
        )
        if risky
        else None,
    )


@dataclass(frozen=True)
class Exposure:
    path: str
    what: str
    severity: Severity
    signature: re.Pattern[bytes]
    quick: bool = False


_SQL = re.compile(rb"^\s*(--|/\*|CREATE |INSERT |DROP |SET )[\s\S]*(CREATE TABLE|INSERT INTO|dump)", re.I)
_ZIP = re.compile(rb"^PK\x03\x04")
_GZIP = re.compile(rb"^\x1f\x8b")
_PHP_SECRETS = re.compile(rb"<\?php[\s\S]*(DB_PASSWORD|password)", re.I)

# Cada item exige uma assinatura do conteúdo. Um status 200 sozinho não basta, porque muitos sites
# devolvem a página inicial para qualquer endereço.
_EXPOSURES = (
    Exposure("/.env", "arquivo .env", "critical", re.compile(rb"\A(?!\s*<)[\s\S]*?^\s*(export )?[A-Z][A-Z0-9_]{2,}\s*=", re.M), True),
    Exposure("/.git/HEAD", "repositório Git", "critical", re.compile(rb"^(ref: refs/|[0-9a-f]{40}\s*$)"), True),
    Exposure("/.svn/wc.db", "repositório SVN", "high", re.compile(rb"^SQLite format 3")),
    Exposure("/.htpasswd", "arquivo de senhas do Apache", "critical", re.compile(rb"^[^\s:<]+:(\$|\{SHA\}|[./0-9A-Za-z]{13}\s*$)", re.M)),
    Exposure("/.DS_Store", "índice de pasta do macOS", "low", re.compile(rb"^\x00\x00\x00\x01Bud1")),
    Exposure("/wp-config.php.bak", "cópia da configuração do WordPress", "critical", _PHP_SECRETS),
    Exposure("/config.php.bak", "cópia de configuração", "critical", _PHP_SECRETS),
    Exposure("/docker-compose.yml", "configuração do Docker Compose", "high", re.compile(rb"^services:\s*$", re.M)),
    Exposure("/backup.sql", "backup de banco de dados", "critical", _SQL),
    Exposure("/dump.sql", "backup de banco de dados", "critical", _SQL),
    Exposure("/backup.zip", "arquivo de backup", "high", _ZIP),
    Exposure("/backup.tar.gz", "arquivo de backup", "high", _GZIP),
    Exposure("/phpinfo.php", "página phpinfo", "medium", re.compile(rb"phpinfo\(\)[\s\S]*PHP Version", re.I)),
    Exposure("/server-status", "página de status do Apache", "medium", re.compile(rb"Apache Server Status", re.I)),
)  # fmt: skip


async def _check_exposed(client: GuardedClient, ctx: ScanContext, result: ModuleResult, base: str) -> tuple[int, int]:
    """Devolve quantos endereços não responderam e quantos foram testados."""
    items = [e for e in _EXPOSURES if ctx.full or e.quick]

    async def probe(item: Exposure) -> Detected | None:
        url = urljoin(base, item.path)
        response = await client.request("GET", url, max_body=16_384)
        if response.status != 200 or not item.signature.search(response.body):
            return None
        # Só provamos que o arquivo existe. O conteúdo pode ter senhas e não é guardado.
        return Detected(
            "http.exposed_file",
            item.severity,
            f"O endereço {item.path} entrega um {item.what}."
            if item.what.split()[0] not in ("página", "cópia", "configuração")
            else f"O endereço {item.path} entrega uma {item.what}.",
            [
                ("Endereço", url),
                ("Resposta", f"HTTP {response.status}, {response.get('content-type') or 'sem tipo'}"),
                ("Conteúdo", "Reconhecido pelo formato. Não foi armazenado, porque pode conter senhas."),
            ],
            title=f"Exposto: {item.path}",
            discriminator=item.path,
        )

    outcomes = await asyncio.gather(*(probe(i) for i in items), return_exceptions=True)
    failures = _raise_unexpected(outcomes)
    result.findings += [o for o in outcomes if isinstance(o, Detected)]
    if failures:
        result.partial(f"{failures} de {len(items)} endereços sensíveis não responderam.")
    elif ctx.full:
        # O perfil rápido testa só parte da lista, então não pode concluir que o resto sumiu.
        result.evaluated.add("http.exposed_file")
    return failures, len(items)


async def _check_listing(client: GuardedClient, result: ModuleResult, base: str) -> tuple[int, int]:
    paths = ("/", "/uploads/", "/backup/", "/files/", "/images/", "/assets/")

    async def probe(path: str) -> str | None:
        response = await client.request("GET", urljoin(base, path), max_body=16_384)
        listing = re.search(rb"<title>\s*(Index of /|Directory listing for )", response.body, re.I)
        return urljoin(base, path) if response.status == 200 and listing else None

    outcomes = await asyncio.gather(*(probe(p) for p in paths), return_exceptions=True)
    failures = _raise_unexpected(outcomes)
    found = [o for o in outcomes if isinstance(o, str)]
    if failures:
        result.partial(f"{failures} de {len(paths)} pastas não responderam.")
    if found or not failures:
        result.check(
            "http.directory_listing",
            Detected(
                "http.directory_listing",
                "medium",
                "O servidor mostra a lista de arquivos de uma ou mais pastas.",
                [("Pasta", url) for url in found],
            )
            if found
            else None,
        )
    return failures, len(paths)


def _raise_unexpected(outcomes: list) -> int:
    """Conta falhas de rede. Qualquer outro erro é defeito nosso e deve aparecer."""
    failures = 0
    for outcome in outcomes:
        if isinstance(outcome, (Unreachable, Blocked)):
            failures += 1
        elif isinstance(outcome, BaseException):
            raise outcome
    return failures
