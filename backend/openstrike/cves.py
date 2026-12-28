"""Liga achados a CVEs, com a NVD (NIST) como fonte e a CISA KEV para marcar o que já é usado em ataques.

Errar para menos é de propósito: na dúvida, o CVE não aparece. Uma versão que bate com a faixa afetada é sempre
"possível", porque a correção pode ter sido aplicada sem mudar o número da versão. Só um teste direto confirma.

O que sai daqui é só o nome do produto: a comparação de versão é feita neste servidor, sobre a lista completa.
"""

import asyncio
import itertools
import logging
import re
import time
from collections import defaultdict
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta

import httpx
from sqlalchemy.dialects.postgresql import insert

from .config import get_settings
from .db import session_factory
from .models import CveCache
from .scanners.base import Cve, Detected, ModuleResult, ScanContext, Software
from .scope import url_host

log = logging.getLogger("openstrike.cves")

CHECK = "software.known_cves"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
# O segundo é a cópia oficial da CISA no GitHub, para quando o site dela recusar a consulta.
KEV_URLS = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
)
KEV_KEY = "kev"
NVD_PAUSE = 6.0  # segundos entre consultas, como a NVD pede
ATTEMPTS = 3
PAGE = 2000
TIME_LIMIT = 180
FRESH = timedelta(hours=24)
USABLE = timedelta(days=30)  # com a fonte fora do ar, uma cópia até esta idade ainda serve
MAX_LISTED = 10
SOURCES = (
    "Fontes: NVD (NIST) e CISA KEV. O OpenStrike usa a API da NVD, mas não é endossado nem certificado por ela. "
    "Nem toda falha está na NVD, então a ausência de CVE não garante que o programa esteja seguro."
)
WHERE = "Onde foi visto"


@dataclass(frozen=True)
class Product:
    name: str
    cpes: tuple[str, ...]  # fabricante:produto na NVD
    token: str = ""  # nome no cabeçalho HTTP, em minúsculas
    nmap: str = ""  # nome no nmap, em minúsculas


# Só programas que informam a versão completa. O IIS, por exemplo, só mostra a versão do Windows.
PRODUCTS = {
    "apache": Product("Apache HTTP Server", ("apache:http_server",), "apache", "apache httpd"),
    "nginx": Product("nginx", ("f5:nginx", "f5:nginx_open_source"), "nginx", "nginx"),
    "lighttpd": Product("lighttpd", ("lighttpd:lighttpd",), "lighttpd", "lighttpd"),
    "php": Product("PHP", ("php:php",), "php"),
    "openssl": Product("OpenSSL", ("openssl:openssl",), "openssl"),
    "openssh": Product("OpenSSH", ("openbsd:openssh",), nmap="openssh"),
    "tomcat": Product("Apache Tomcat", ("apache:tomcat",), nmap="apache tomcat"),
    "mysql": Product("MySQL", ("oracle:mysql", "oracle:mysql_server"), nmap="mysql"),
    "mariadb": Product("MariaDB", ("mariadb:mariadb",), nmap="mariadb"),
    "redis": Product("Redis", ("redis:redis",), nmap="redis key-value store"),
    "mongodb": Product("MongoDB", ("mongodb:mongodb",), nmap="mongodb"),
    "memcached": Product("Memcached", ("memcached:memcached",), nmap="memcached"),
    "elasticsearch": Product("Elasticsearch", ("elastic:elasticsearch",), nmap="elasticsearch rest api"),
    "exim": Product("Exim", ("exim:exim",), nmap="exim smtpd"),
    "proftpd": Product("ProFTPD", ("proftpd:proftpd",), nmap="proftpd"),
    "vsftpd": Product("vsftpd", ("vsftpd_project:vsftpd",), nmap="vsftpd"),
}
_BY_TOKEN = {p.token: key for key, p in PRODUCTS.items() if p.token}
_BY_NMAP = {p.nmap: key for key, p in PRODUCTS.items() if p.nmap}
# OpenSSH e Exim são os únicos que publicam versões com duas partes.
_TWO_PARTS = ("openssh", "exim")

_TOKEN = re.compile(r"([A-Za-z][\w-]*)(?:/(\S+))?")
_VERSION = re.compile(r"(\d+(?:\.\d+)+)(p\d+|[a-z]{1,2})?")
# Distribuições corrigem falhas sem mudar a versão, então nelas a versão não diz nada.
_DISTRO = re.compile(
    r"debian|ubuntu|raspbian|red ?hat|rhel|centos|fedora|rocky|alma|oracle linux|amazon|amzn|suse|alpine|freebsd"
    r"|[.~+-](?:el|fc|deb)\d",
    re.I,
)


class SourceError(Exception):
    """A fonte não respondeu ou respondeu algo que não dá para usar."""


# --- O que o alvo informou ---


def _exact(product: str, version: str) -> str:
    """A versão, se for completa e sem nada que indique um pacote modificado ou de teste. Senão, vazio."""
    match = _VERSION.fullmatch(version.removesuffix("-log"))
    if not match or (match[1].count(".") < 2 and product not in _TWO_PARTS):
        return ""
    return match[0]


def read_banner(banner: str, location: str) -> list[Software]:
    """Lê cabeçalhos como `Apache/2.4.49 (Unix) OpenSSL/1.1.1k`."""
    if not banner:
        return []
    banner = banner[:300]
    found = [Software("", "", location, banner)]  # guarda o texto, que pode citar a distribuição
    for name, version in _TOKEN.findall(re.sub(r"\([^)]*\)", " ", banner)):
        if product := _BY_TOKEN.get(name.lower()):
            found.append(Software(product, _exact(product, version), location, banner))
    return found


def from_service(name: str, version: str, extra: str, location: str) -> list[Software]:
    """Lê o que o nmap identificou. `extra` costuma trazer o resto do cabeçalho HTTP."""
    banner = " ".join(p for p in (name, version, extra) if p)
    found = read_banner(extra, location) + [Software("", "", location, banner)]
    if product := _BY_NMAP.get(name.lower()):
        found.append(Software(product, _exact(product, version), location, banner))
    return found


# --- Comparação de versões ---


def _key(version: str) -> tuple[tuple[int, ...], str]:
    match = _VERSION.fullmatch(version)
    if match is None:
        raise ValueError(version)
    numbers = [int(n) for n in match[1].split(".")]
    while numbers and numbers[-1] == 0:  # 2.4 e 2.4.0 são a mesma versão
        numbers.pop()
    suffix = match[2] or ""
    # Completa com zeros para p10 vir depois de p9.
    return tuple(numbers), f"p{int(suffix[1:]):04}" if re.fullmatch(r"p\d+", suffix) else suffix


def _compare(version: str, bound: str) -> int:
    left, right = _key(version), _key(bound)
    if not re.fullmatch(r"p\d+", right[1]) and re.fullmatch(r"p\d+", left[1]):
        left = (left[0], "")  # "8.2" na NVD vale para 8.2p1 e 8.2p2
    return (left > right) - (left < right)


def affected(version: str, ranges: list[dict]) -> bool:
    for item in ranges:
        try:
            if "exact" in item:
                inside = _compare(version, item["exact"]) == 0
            else:
                start, end = item.get("start"), item["end"]
                inside = _compare(version, end) < (1 if item["end_in"] else 0)
                if start and inside:
                    inside = _compare(version, start) > (-1 if item["start_in"] else 0)
        except ValueError:
            continue  # versão da NVD em um formato que não sabemos comparar
        if inside:
            return True
    return False


# --- Leitura das fontes ---


def _range(match: dict, cpe: str) -> dict | None:
    if match.get("vulnerable") is not True:
        return None
    parts = re.split(r"(?<!\\):", match.get("criteria", ""))
    if len(parts) != 13 or parts[2] != "a" or f"{parts[3]}:{parts[4]}" != cpe:
        return None
    version, update = parts[5], parts[6]
    # Vale só para uma edição, idioma ou sistema, e não dá para saber se é o do alvo.
    if any(p not in ("*", "-") for p in parts[7:]):
        return None
    if version not in ("*", "-"):
        if update in ("*", "-"):
            return {"exact": version}
        return {"exact": version + update} if re.fullmatch(r"p\d+", update) else None
    end = match.get("versionEndIncluding") or match.get("versionEndExcluding")
    if version == "-" or update not in ("*", "-") or not end:
        return None  # sem a versão corrigida, "todas" costuma ser só falta de informação
    start = match.get("versionStartIncluding") or match.get("versionStartExcluding")
    return {
        "start": start,
        "start_in": "versionStartIncluding" in match,
        "end": end,
        "end_in": "versionEndIncluding" in match,
    }


def parse_cve(item: dict, cpe: str) -> dict | None:
    """Só o que é preciso para comparar versões. Nulo se o CVE não afeta o produto por si só."""
    if item.get("vulnStatus") == "Rejected" or any(
        "disputed" in tag.get("tags", []) for tag in item.get("cveTags", [])
    ):
        return None
    ranges = []
    for config in item.get("configurations", []):
        nodes = config.get("nodes", [])
        # "AND" pede mais alguma coisa junto, como um sistema operacional, que não dá para ver daqui.
        if config.get("negate") or (config.get("operator") == "AND" and len(nodes) > 1):
            continue
        for node in nodes:
            matches = node.get("cpeMatch", [])
            if not node.get("negate") and (node.get("operator") != "AND" or len(matches) == 1):
                ranges += [r for m in matches if (r := _range(m, cpe))]
    if not ranges:
        return None
    score, severity = _cvss(item.get("metrics", {}))
    return {
        "id": item["id"],
        "score": score,
        "severity": severity,
        "exploited": "cisaExploitAdd" in item,
        "ranges": ranges,
    }


def _cvss(metrics: dict) -> tuple[float | None, str | None]:
    for name in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40"):
        # A nota da própria NVD vem antes da nota de quem publicou o CVE.
        for metric in sorted(metrics.get(name, []), key=lambda m: m.get("type") != "Primary"):
            severity = str(metric["cvssData"].get("baseSeverity", "")).lower()
            if severity in ("critical", "high", "medium", "low"):
                return float(metric["cvssData"]["baseScore"]), severity
    return None, None


class _Nvd:
    """Uma consulta por vez em todo o worker, com a pausa que a NVD pede."""

    def __init__(self) -> None:
        self.lock = asyncio.Lock()
        self.last = float("-inf")

    async def get(self, client: httpx.AsyncClient, params: dict[str, str]) -> dict:
        key = get_settings().nvd_api_key
        headers = {"apiKey": key.get_secret_value()} if key and key.get_secret_value() else {}
        for attempt in itertools.count(1):
            await asyncio.sleep(max(0.0, self.last + NVD_PAUSE - time.monotonic()))
            try:
                response = await client.get(NVD_URL, params=params, headers=headers)
                response.raise_for_status()
                return response.json()
            except (httpx.HTTPError, ValueError) as exc:
                status = exc.response.status_code if isinstance(exc, httpx.HTTPStatusError) else None
                log.warning("Consulta à NVD falhou (%s, HTTP %s)", type(exc).__name__, status)
                if attempt >= ATTEMPTS:
                    raise SourceError("A NVD não respondeu.") from exc
            finally:
                self.last = time.monotonic()
        raise AssertionError


_nvd = _Nvd()


async def _fetch_product(client: httpx.AsyncClient, product: Product) -> list[dict]:
    found: dict[str, dict] = {}
    total = 0
    for cpe in product.cpes:
        start = 0
        while True:
            params = {
                "virtualMatchString": f"cpe:2.3:a:{cpe}",
                "resultsPerPage": str(PAGE),
                "startIndex": str(start),
            }
            page = await _nvd.get(client, params)
            items = page["vulnerabilities"]
            for item in items:
                if parsed := parse_cve(item["cve"], cpe):
                    known = found.setdefault(parsed["id"], parsed)
                    if known is not parsed:
                        known["ranges"] += parsed["ranges"]
            start += len(items)
            if not items or start >= page["totalResults"]:
                break
        total += start
    if total == 0:
        # Todos os produtos da lista têm CVEs. Vazio quer dizer que a NVD mudou o nome, e não que está tudo bem.
        raise SourceError("A NVD não devolveu nenhum CVE deste produto.")
    return list(found.values())


async def _fetch_kev(client: httpx.AsyncClient) -> list[str]:
    for url in KEV_URLS:
        try:
            response = await client.get(url)
            response.raise_for_status()
            if ids := [v["cveID"] for v in response.json()["vulnerabilities"]]:
                return ids
        except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
            log.warning("Consulta à CISA KEV falhou em %s (%s)", url, type(exc).__name__)
    raise SourceError("A CISA KEV não respondeu.")


async def _cached(key: str, fetch: Callable[[], Awaitable[list]]) -> list:
    """Uma busca por vez, para dois scans não baixarem a mesma lista. A conexão do banco não fica presa na espera."""
    async with _nvd.lock:
        async with session_factory()() as db:
            saved = await db.get(CveCache, key)
        now = datetime.now(UTC)
        if saved and now - saved.fetched_at < FRESH:
            return saved.data
        try:
            data = await fetch()
        except (SourceError, KeyError, TypeError, AttributeError, ValueError) as exc:
            log.warning("Não foi possível atualizar %s: %s", key, exc)
            if saved and now - saved.fetched_at < USABLE:
                return saved.data
            raise SourceError(str(exc)) from exc
        async with session_factory()() as db, db.begin():
            values = {"data": data, "fetched_at": now}
            await db.execute(
                insert(CveCache).values(key=key, **values).on_conflict_do_update(index_elements=["key"], set_=values)
            )
        return data


# --- Resultado ---


def locations(evidence: list[dict]) -> frozenset[str]:
    """Endereços gravados na evidência de um achado anterior."""
    return frozenset(p for e in evidence if e["label"] == WHERE for p in e["value"].split(", "))


def fingerprint(product: str, version: str) -> str:
    return f"{CHECK}:{product}:{version}"


async def check(ctx: ScanContext, modules: list[ModuleResult]) -> ModuleResult:
    """Roda depois dos outros módulos, sobre o que eles viram. Não acessa o alvo."""
    result = ModuleResult("cves")
    software = [s for m in modules for s in m.software]
    seen: dict[tuple[str, str], list[Software]] = defaultdict(list)
    for item in software:
        if item.product and item.version:
            seen[item.product, item.version].append(item)
    distro = next((m[0] for s in software if (m := _DISTRO.search(s.banner))), None)
    tested = any(f.cves for m in modules for f in m.findings)

    lists: dict[str, list[dict]] = {}
    exploited: set[str] | None = None
    try:
        async with (
            asyncio.timeout(TIME_LIMIT),
            httpx.AsyncClient(timeout=60, follow_redirects=True, headers={"User-Agent": "OpenStrike"}) as client,
        ):
            if tested or (seen and not distro):
                try:
                    exploited = set(await _cached(KEV_KEY, lambda: _fetch_kev(client)))
                except SourceError:
                    result.partial("A CISA KEV não respondeu. A marca de falha explorada pode estar incompleta.")
            for product in sorted({p for p, _ in seen}) if not distro else ():
                try:
                    lists[product] = await _cached(
                        f"nvd:{product}", lambda product=product: _fetch_product(client, PRODUCTS[product])
                    )
                except SourceError:
                    result.partial(f"Não foi possível consultar os CVEs de {PRODUCTS[product].name} na NVD.")
    except TimeoutError:
        result.partial("A consulta de CVEs demorou demais, então parte dos programas não foi conferida.")

    exploited = exploited or set()
    for module in modules:
        module.findings = [_mark(f, exploited) if f.cves else f for f in module.findings]
    for (product, version), places in sorted(seen.items()):
        result.facts.append((PRODUCTS[product].name, f"{version} em {_places(places)}"))
        if product in lists and (found := _version_finding(product, version, places, lists[product], exploited)):
            result.findings.append(found)
    result.cleared = _cleared(ctx, modules, software, lists, {f.discriminator for f in result.findings})

    if distro:
        result.notes.append(
            f"O servidor usa pacotes de uma distribuição ({distro}). Elas corrigem falhas sem mudar o número da "
            "versão, então a versão não mostra se há CVE e nenhum foi listado por ela. Confira as atualizações "
            "pendentes no próprio servidor."
        )
    elif not seen:
        result.notes.append("Nenhum programa informou a versão completa, então não há como procurar CVEs por ela.")
    if not lists and not result.cleared and result.status == "completed":
        result.status = "skipped"
    result.notes.append(SOURCES)
    return result


def _places(items: Iterable[Software]) -> str:
    return ", ".join(sorted({s.location for s in items}))


def _mark(found: Detected, exploited: set[str]) -> Detected:
    return replace(found, cves=tuple(replace(c, exploited=c.exploited or c.id in exploited) for c in found.cves))


def _version_finding(
    product: str, version: str, places: list[Software], known: list[dict], exploited: set[str]
) -> Detected | None:
    cves = [
        Cve(c["id"], False, c["score"], c["severity"], c["exploited"] or c["id"] in exploited)
        for c in known
        if affected(version, c["ranges"])
    ]
    if not cves:
        return None
    cves.sort(key=lambda c: (c.exploited, c.score or 0, c.id), reverse=True)
    name = PRODUCTS[product].name
    used = sum(c.exploited for c in cves)
    count = "1 falha publicada" if len(cves) == 1 else f"{len(cves)} falhas publicadas"
    description = f"O servidor informa {name} {version}. A NVD registra {count} para esta versão"
    if used:
        description += f", {used} já {'usada' if used == 1 else 'usadas'} em ataques reais"
    description += (
        ". São possibilidades, e não falhas confirmadas: a correção pode ter sido aplicada sem mudar a versão, e "
        "algumas só valem com certos módulos ligados."
    )
    if len(cves) > MAX_LISTED:
        description += f" A lista mostra as {MAX_LISTED} mais importantes."
    return Detected(
        CHECK,
        # Sem confirmação, não passa de médio. Assim uma suspeita não derruba o score.
        "medium" if used else "low",
        description,
        [
            ("Software informado", f"{name} {version}"),
            (WHERE, _places(places)),
            ("Resposta do servidor", places[0].banner),
        ],
        title=f"{name} {version}: possíveis falhas conhecidas",
        discriminator=f"{product}:{version}",
        cves=tuple(cves[:MAX_LISTED]),
    )


def _cleared(
    ctx: ScanContext,
    modules: list[ModuleResult],
    software: list[Software],
    lists: dict[str, list[dict]],
    found: set[str],
) -> set[str]:
    """Achados anteriores que sumiram de verdade. Esconder a versão não corrige nada, então não conta."""
    closed = {f"{url_host(ctx.host)}:{port}" for m in modules for port in m.closed_ports}
    versions: dict[tuple[str, str], set[str]] = defaultdict(set)
    for item in software:
        if item.version:
            versions[item.product, item.location].add(item.version)
    cleared = set()
    for key, places in ctx.known_cves.items():
        product, _, version = key.removeprefix(f"{CHECK}:").partition(":")
        if f"{product}:{version}" in found or not places:
            continue

        def fixed(place: str, product: str = product, version: str = version) -> bool:
            now = versions.get((product, place), set())
            return place in closed or (bool(now) and (version not in now or product in lists))

        if all(fixed(p) for p in places):
            cleared.add(key)
    return cleared
