"""Módulo de portas. Usa o nmap para achar portas TCP abertas e identificar o serviço de cada uma.

No perfil Discreto não há nmap: só uma lista curta de portas, por conexão TCP simples, uma de cada vez.

Só detecta: o nmap roda sem root, por conexão TCP comum, com ritmo limitado, e nunca testa senhas nem falhas.
Ele recebe sempre um IP já validado pelo NetGuard, com argumentos em lista.
"""

import asyncio
import contextlib
import ipaddress
import random
import time
import xml.etree.ElementTree as ET
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass

from ..cdn import Cdn
from ..cves import from_service
from ..netguard import Blocked, Unreachable
from ..scope import url_host
from .base import Detected, ModuleResult, Progress, ScanContext, Severity, Sign

# Em partes, porque o nmap só informa o andamento quando roda em um terminal.
ALL_PORTS = tuple(f"{start}-{min(start + 4095, 65535)}" for start in range(1, 65536, 4096))
DISCOVERY_TIMEOUT = 120  # por parte. Com tudo bloqueado por firewall, uma parte leva cerca de 17 segundos.
VERSION_TIMEOUT = 420
# Acima disto, quase sempre é um firewall ou proteção contra ataques que aceita conexão em qualquer porta.
MAX_OPEN = 200

_BASE = ("nmap", "--unprivileged", "-sT", "-Pn", "-n", "-T3", "-oX", "-")
# O mínimo evita que um firewall que ignora pacotes faça a verificação durar horas.
_PACE = ("--min-rate", "300", "--max-rate", "500", "--max-retries", "1")
# Conferência no fim da varredura, para perceber se um firewall bloqueou ou limitou o OpenStrike.
_RECHECK_PACE = ("--max-rate", "50", "--max-retries", "1")
RECHECK_ANSWERED = 20
RECHECK_SILENT = 200
SILENT = "silent"  # sem resposta, ou recusada por um firewall no caminho
# Perfil Discreto: administração, bancos e infraestrutura que mais importam se estiverem abertos.
LIGHT_PORTS = (
    *(21, 22, 23, 80, 179, 443, 445, 1433, 1521, 2375, 3306, 3389, 5355, 5432, 5900),
    *(5985, 6379, 8080, 8443, 9200, 10000, 11211, 27017),
)
LIGHT_MAX = 40  # contando as portas esperadas do alvo
LIGHT_TIMEOUT = 3.0
LIGHT_PAUSE = 1.0
MANY_UNKNOWN = 3  # portas abertas que não se identificam e já servem de indício

ALLOWLIST = (
    "Atrás de um firewall ou IPS, o resultado só é completo se o cliente liberar o IP do OpenStrike. Qualquer "
    "varredura ampla pode ser detectada, seja qual for a ferramenta, porque toca muitas portas."
)
_MISSING = "O nmap não está instalado no servidor. Rode o instalador do OpenStrike de novo."
_UNKNOWN = ("", "unknown", "tcpwrapped")


@dataclass(frozen=True)
class Risky:
    """Serviço que não deveria estar aberto para qualquer um."""

    check_id: str
    label: str
    public: Severity
    internal: Severity
    ports: tuple[int, ...]
    services: tuple[str, ...] = ()  # nomes que o nmap dá ao serviço, em qualquer porta
    product: str = ""  # para serviços que respondem por HTTP


_RISKY = (
    Risky("ports.database", "MySQL ou MariaDB", "high", "low", (3306,), ("mysql",)),
    Risky("ports.database", "PostgreSQL", "high", "low", (5432,), ("postgresql",)),
    Risky("ports.database", "SQL Server", "high", "low", (1433,), ("ms-sql-s",)),
    Risky("ports.database", "Oracle", "high", "low", (1521,), ("oracle-tns", "oracle")),
    Risky("ports.database", "MongoDB", "high", "medium", (27017,), ("mongodb", "mongod")),
    Risky("ports.database", "Redis", "high", "medium", (6379,), ("redis",)),
    Risky("ports.database", "Memcached", "high", "medium", (11211,), ("memcached", "memcache")),
    Risky("ports.database", "Elasticsearch", "high", "medium", (9200,), ("elasticsearch",), "elasticsearch"),
    Risky("ports.database", "CouchDB", "high", "low", (5984,), ("couchdb",), "couchdb"),
    Risky("ports.database", "Cassandra", "high", "low", (9042,), ("cassandra", "cassandra-native")),
    Risky("ports.remote_access", "Área de trabalho remota (RDP)", "high", "low", (3389,), ("ms-wbt-server",)),
    Risky("ports.remote_access", "VNC", "high", "medium", (5900, 5901), ("vnc",)),
    Risky("ports.remote_access", "Gerenciamento do Windows (WinRM)", "high", "low", (5985, 5986), ("wsman", "wsmans")),
    Risky("ports.remote_access", "X11", "high", "medium", (6000,), ("x11",)),
    Risky("ports.remote_access", "MikroTik Winbox", "high", "low", (8291,), ("winbox", "mikrotik-winbox")),
    Risky("ports.file_sharing", "Compartilhamento do Windows (SMB)", "high", "low", (445,), ("microsoft-ds",)),
    Risky("ports.file_sharing", "NetBIOS", "high", "low", (139,), ("netbios-ssn",)),
    Risky("ports.file_sharing", "RPC do Windows", "medium", "info", (135,), ("msrpc",)),
    Risky("ports.file_sharing", "NFS", "high", "low", (2049,), ("nfs", "nfs_acl")),
    Risky("ports.file_sharing", "rpcbind", "medium", "info", (111,), ("rpcbind",)),
    Risky("ports.file_sharing", "rsync", "medium", "low", (873,), ("rsync",)),
    Risky("ports.cleartext", "Telnet", "high", "medium", (23,), ("telnet",)),
    Risky("ports.cleartext", "rexec, rlogin ou rsh", "high", "medium", (512, 513, 514), ("exec", "login", "shell")),
    Risky("ports.cleartext", "FTP", "medium", "low", (21,), ("ftp",)),
    Risky("ports.admin", "API do Docker", "critical", "high", (2375,), ("docker",), "docker"),
    Risky("ports.admin", "etcd", "high", "medium", (2379,), ("etcd-client",), "etcd"),
    Risky("ports.admin", "ZooKeeper", "high", "medium", (2181,), ("zookeeper",)),
    Risky("ports.admin", "Conector AJP do Tomcat", "high", "medium", (8009,), ("ajp13",)),
    Risky("ports.admin", "LDAP", "medium", "info", (389,), ("ldap",)),
    Risky("ports.admin", "Painel cPanel ou WHM", "medium", "low", (2082, 2083, 2086, 2087)),
    Risky("ports.admin", "Webmin", "medium", "low", (10000,), (), "miniserv"),
    Risky("ports.admin", "Proxmox VE", "medium", "low", (8006,), (), "proxmox"),
    Risky("ports.admin", "Kibana", "medium", "low", (5601,), (), "kibana"),
    Risky("ports.admin", "Painel do RabbitMQ", "medium", "low", (15672,), (), "rabbitmq"),
)
CHECKS = frozenset({*(r.check_id for r in _RISKY), "ports.unexpected", "ports.not_reviewed"})


class NmapError(Exception):
    """A mensagem é mostrada ao usuário."""


@dataclass(frozen=True)
class Service:
    name: str = ""
    probed: bool = False  # o serviço respondeu; se falso, o nome vem só do número da porta
    product: str = ""
    version: str = ""
    extra: str = ""
    asked: bool = True  # falso no perfil Discreto, que não tenta identificar o serviço

    @property
    def known(self) -> bool:
        return self.probed and self.name not in _UNKNOWN

    @property
    def software(self) -> str:
        return f"{self.product} {self.version}".strip()


def classify(port: int, service: Service) -> Risky | None:
    """O que o serviço respondeu vale mais que o número da porta: um SSH na 3306 não é um MySQL."""
    if not service.known:
        return next((r for r in _RISKY if port in r.ports), None)
    name, product = service.name.lower(), service.product.lower()
    for risky in _RISKY:
        if name in risky.services or (risky.product and risky.product in product):
            return risky
    if name.startswith(("http", "ssl")):
        # Muitos painéis só dizem que falam HTTP. Nesses, a porta conhecida é a melhor pista.
        return next((r for r in _RISKY if port in r.ports), None)
    return None


async def scan(ctx: ScanContext, progress: Progress) -> ModuleResult:
    if ctx.cdn:
        return _behind_cdn(ctx, ctx.cdn)
    await progress(0.0, "Preparando a verificação de portas")
    try:
        addresses = await ctx.guard.resolve(ctx.host)
    except (Unreachable, Blocked) as exc:
        return ModuleResult("ports", "failed", [str(exc)])
    ip = addresses[0]
    result = await (_light_scan if ctx.light else _nmap_scan)(ctx, ip, progress)
    if len(addresses) > 1 and result.status != "failed":
        result.notes.append(f"{ctx.host} tem {len(addresses)} endereços IP. Só as portas de {ip} foram verificadas.")
    return result


def _behind_cdn(ctx: ScanContext, cdn: Cdn) -> ModuleResult:
    """Os IPs de um CDN são de terceiros e compartilhados com outros clientes, então nenhuma porta é testada."""
    result = ModuleResult("ports", "skipped")
    result.notes = [
        f"As portas não foram testadas, porque {ctx.host} passa pelo {cdn.name}. Os IPs são do CDN, que os divide com "
        "outros clientes: testá-los sairia do escopo autorizado e não diria nada sobre o servidor do cliente.",
        "Para verificar portas e serviços, cadastre como alvo o IP de origem, informado pelo cliente.",
    ]
    if used := sorted(ctx.guard.ports_used(ctx.host)):
        result.facts.append((f"Portas do site abertas no {cdn.name}", ", ".join(map(str, used))))
    return result


async def _light_scan(ctx: ScanContext, ip: str, progress: Progress) -> ModuleResult:
    started = time.monotonic()
    ports, left_out = _light_ports(ctx)
    states: dict[int, str] = {}
    for done, port in enumerate(ports):
        await progress(0.95 * done / len(ports), "Testando portas sensíveis, uma de cada vez")
        states[port] = await _knock(ip, port)
        await asyncio.sleep(LIGHT_PAUSE)
    blocked = []
    # Uma porta que já respondeu serve de controle: se ela se calou, o silêncio das outras não quer dizer nada.
    control = next((port for port, state in states.items() if state != SILENT), None)
    if control is not None and await _knock(ip, control) == SILENT:
        blocked.append(Sign(f"Sinal de bloqueio: a porta {control} respondeu no início e se calou no fim."))
    blocked += changed_ports(ctx.guard.accepted_ports(ip), states)
    services = {port: Service(asked=False) for port in _open(states)}
    result = analyze(ctx, ip, states, services, [s.text for s in blocked])
    result.signs += blocked
    labels = {"closed": "fechada (recusou a conexão)", SILENT: "filtrada (sem resposta)"}
    result.facts += [(f"{port}/tcp", labels[state]) for port, state in sorted(states.items()) if state in labels]
    result.notes.insert(0, summary(states, time.monotonic() - started))
    result.notes.insert(
        1,
        "O perfil Discreto testa só uma lista curta de portas sensíveis. Uma porta aberta fora da lista não aparece "
        "aqui: para procurar o inesperado, use o Completo ou o Infra.",
    )
    if left_out:
        result.notes.append(f"Portas esperadas que ficaram fora do teste discreto: {', '.join(map(str, left_out))}.")
    return result


def _light_ports(ctx: ScanContext) -> tuple[list[int], list[int]]:
    """As portas a testar e as esperadas que não couberam."""
    chosen = {*LIGHT_PORTS, *(p for p in (ctx.http_port, ctx.https_port) if p)}
    extra = sorted((ctx.expected_ports or frozenset()) - chosen)
    room = max(0, LIGHT_MAX - len(chosen))
    return sorted(chosen | set(extra[:room])), extra[room:]


async def _knock(ip: str, port: int) -> str:
    """Abre e fecha uma conexão TCP, sem enviar nada. O IP já passou pelo NetGuard."""
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), LIGHT_TIMEOUT)
    except ConnectionRefusedError:
        return "closed"
    except (OSError, TimeoutError):
        return SILENT
    writer.close()
    return "open"


async def _nmap_scan(ctx: ScanContext, ip: str, progress: Progress) -> ModuleResult:
    infra = ctx.profile == "infra"
    label = "Procurando portas abertas" + (" (todas as 65.535)" if infra else "")
    started = time.monotonic()
    states: dict[int, str] = {}
    planned = 0
    try:
        parts = ALL_PORTS if infra else (await _common_ports(ctx),)
        for done, part in enumerate(parts):
            await progress(0.8 * done / len(parts), label)
            found = await _nmap([*_PACE, "-p", part], ip, DISCOVERY_TIMEOUT)
            states |= _states(found)
            planned += int(found.find("scaninfo").get("numservices"))  # type: ignore[union-attr, arg-type]
    except NmapError as exc:
        return ModuleResult("ports", "failed", [str(exc)])
    doubts: list[str] = []
    blocked: list[Sign] = []
    if len(states) != planned:
        doubts.append(f"O nmap só deu resultado para {_number(len(states))} das {_number(planned)} portas.")
    if any(state != SILENT for state in states.values()):
        await progress(0.8, "Conferindo se houve bloqueio")
        try:
            again = _states(await _nmap([*_RECHECK_PACE, "-p", _sample(states)], ip, DISCOVERY_TIMEOUT))
        except NmapError as exc:
            doubts.append(f"Não foi possível conferir se houve bloqueio. {exc}")
        else:
            blocked += blocking_signs(states, again)
            # O que só respondeu agora também entra no resultado.
            states |= {port: state for port, state in again.items() if states[port] == SILENT}
    blocked += changed_ports(ctx.guard.accepted_ports(ip), states)
    open_ports = _open(states)

    services: dict[int, Service] | None = {}
    problem = ""
    if 0 < len(open_ports) <= MAX_OPEN:
        await progress(0.85, "Identificando os serviços encontrados")
        try:
            wanted = ",".join(map(str, open_ports))
            services = _services(await _nmap(["-sV", "--version-light", "-p", wanted], ip, VERSION_TIMEOUT))
        except NmapError as exc:
            services, problem = None, str(exc)
    result = analyze(ctx, ip, states, services, [*doubts, *(s.text for s in blocked)])
    result.signs += blocked
    result.notes.insert(0, summary(states, time.monotonic() - started))
    if problem:
        result.partial(f"As portas foram encontradas, mas os serviços não foram identificados. {problem}")
    if SILENT in states.values():
        result.notes.append(ALLOWLIST)
    return result


def analyze(
    ctx: ScanContext,
    ip: str,
    states: dict[int, str],
    services: dict[int, Service] | None,
    doubts: Sequence[str] = (),
) -> ModuleResult:
    """`services` nulo: a identificação falhou. `doubts`: motivos para não confiar que as portas ausentes fecharam."""
    result = ModuleResult("ports")
    result.facts = [("IP verificado", ip)]
    open_ports = _open(states)
    for doubt in doubts:
        result.partial(doubt)
    if all(state == SILENT for state in states.values()):
        # Bloqueio do scanner e servidor sem portas abertas são iguais vistos daqui, então nada é dado como resolvido.
        result.partial(
            f"Nenhuma porta de {ip} respondeu. O servidor pode estar fora do ar ou um firewall pode estar "
            "bloqueando o OpenStrike."
        )
        return result
    # Na lista curta, quase tudo aberto ao mesmo tempo já não é um servidor comum.
    everywhere = ctx.light and len(states.keys() & open_ports & set(LIGHT_PORTS)) > len(LIGHT_PORTS) * 0.8
    if everywhere or len(open_ports) > MAX_OPEN:
        sign = Sign(
            f"{len(open_ports)} portas aceitaram conexão. Isso costuma ser um firewall ou proteção contra ataques "
            "respondendo no lugar do servidor, então as portas não foram avaliadas."
        )
        result.partial(sign.text)
        result.signs.append(sign)
        return result

    expected = None
    if ctx.expected_ports is not None:
        expected = ctx.expected_ports | {p for p in (ctx.http_port, ctx.https_port) if p}
    public = ipaddress.ip_address(ip).is_global
    for port in open_ports:
        service = (services or {}).get(port, Service())
        is_expected = None if expected is None else port in expected
        result.facts.append((f"{port}/tcp", _describe(service, is_expected)))
        if service.known:
            location = f"{url_host(ctx.host)}:{port}"
            result.software += from_service(service.product, service.version, service.extra, location)
        if risky := classify(port, service):
            result.findings.append(_risky_finding(risky, ip, port, service, public, is_expected))
        elif is_expected is False:
            result.findings.append(_unexpected_finding(ip, port, service, public))
    if expected is None and open_ports:
        result.findings.append(_not_reviewed(open_ports))
    # No Completo e no Infra, as portas esperadas entram sempre na lista testada. No Discreto, algumas podem não caber.
    looked_for = ctx.expected_ports or frozenset()
    if ctx.light:
        looked_for &= states.keys()
    if missing := sorted(looked_for - set(open_ports)):
        result.facts.append(("Esperadas, mas não abertas", ", ".join(map(str, missing))))

    if services is None:
        return result
    if open_ports and not services:
        stopped = Sign(
            "O servidor parou de responder durante a verificação. Um firewall pode ter bloqueado o OpenStrike."
        )
        result.signs.append(stopped)
        if not doubts:
            result.partial(stopped.text)
        return result
    unknown = sum(s.asked and not s.known for s in services.values())
    if unknown >= MANY_UNKNOWN and unknown * 2 >= len(services):
        result.signs.append(
            Sign(f"{unknown} de {len(services)} portas abertas não identificaram o próprio serviço.", sure=False)
        )
    if doubts:
        return result
    if ctx.light:
        # Só conclui sobre as portas da lista curta.
        result.closed_ports = frozenset(states).difference(open_ports)
        result.cleared = {f"{check}:{port}" for check in CHECKS for port in result.closed_ports}
        if expected is not None:
            result.evaluated.add("ports.not_reviewed")
    else:
        result.evaluated |= CHECKS
        result.closed_ports = frozenset(states).difference(open_ports)
    return result


def summary(states: dict[int, str], seconds: float) -> str:
    """O que foi mesmo testado, contado a partir da resposta do nmap."""
    count = Counter(states.values())
    minutes, rest = divmod(round(seconds), 60)
    duration = f"{minutes} min {rest} s" if minutes else f"{rest} s"
    return (
        f"{_number(len(states))} portas TCP testadas em {duration}. Abertas: {_number(count['open'])}. "
        f"Fechadas: {_number(count['closed'])}. Sem resposta ou bloqueadas: {_number(count[SILENT])}."
    )


def _number(value: int) -> str:
    return f"{value:,}".replace(",", ".")


def _sample(states: dict[int, str]) -> str:
    """Portas para testar de novo, devagar: algumas que responderam e algumas que não."""
    chosen = []
    for silent, size in ((False, RECHECK_ANSWERED), (True, RECHECK_SILENT)):
        group = [port for port, state in states.items() if (state == SILENT) is silent]
        chosen += random.sample(group, min(size, len(group)))  # noqa: S311
    return ",".join(map(str, sorted(chosen)))


def changed_ports(accepted: set[int], states: dict[int, str]) -> list[Sign]:
    """Portas que aceitaram conexão nos módulos anteriores e agora não aceitam mais."""
    changed = sorted(port for port in accepted if states.get(port, "open") != "open")
    return [Sign(f"A porta {port} aceitou conexão no começo da verificação e depois parou.") for port in changed]


def blocking_signs(before: dict[int, str], again: dict[int, str]) -> list[Sign]:
    """Compara a varredura com a conferência feita logo depois, em ritmo lento."""
    signs = []
    answered = [port for port in again if before[port] != SILENT]
    lost = [port for port in answered if again[port] == SILENT]
    if lost and len(lost) * 2 >= len(answered):
        signs.append(
            Sign(
                f"Sinal de bloqueio: {len(lost)} de {len(answered)} portas que tinham respondido pararam de "
                "responder. Um firewall pode ter bloqueado o OpenStrike no meio, e pode haver portas abertas que não "
                "aparecem aqui."
            )
        )
    silent = [port for port in again if before[port] == SILENT]
    late = [port for port in silent if again[port] != SILENT]
    everything_rechecked = len(silent) == sum(state == SILENT for state in before.values())
    # Uma só pode ser perda comum de rede. E, se todas foram testadas de novo, não ficou nenhuma dúvida.
    if len(late) > 1 and not everything_rechecked:
        signs.append(
            Sign(
                f"Sinal de bloqueio: {len(late)} de {len(silent)} portas sem resposta responderam na segunda "
                "tentativa, mais lenta. Um firewall pode estar limitando as conexões ou a rede pode estar perdendo "
                "pacotes, e pode haver portas abertas que não aparecem aqui.",
                sure=False,
            )
        )
    return signs


def _describe(service: Service, expected: bool | None) -> str:
    if service.known:
        text = f"{service.name}, {service.software}" if service.software else service.name
    else:
        text = "aberta, mas o serviço não se identificou" if service.asked else "aberta"
    return text + {None: "", True: " (esperada)", False: " (fora da lista de esperadas)"}[expected]


def _evidence(ip: str, port: int, service: Service) -> list[tuple[str, str]]:
    items = [("Endereço", f"{url_host(ip)}:{port}")]
    if service.known:
        items.append(("Serviço identificado", service.name))
        if service.software:
            items.append(("Software informado", service.software))
    else:
        answer = "Não respondeu à identificação" if service.asked else "O perfil Discreto não faz essa identificação"
        items.append(("Serviço identificado", answer))
    return items


def _risky_finding(risky: Risky, ip: str, port: int, service: Service, public: bool, expected: bool | None) -> Detected:
    evidence = _evidence(ip, port, service)
    if expected is not None:
        evidence.append(("Na lista de portas esperadas", "Sim" if expected else "Não"))
    description = f"A porta {port} aceitou conexão a partir do servidor do OpenStrike."
    if not service.known:
        reason = "O serviço não se identificou." if service.asked else "O perfil Discreto não identifica o serviço."
        description += f" {reason} {risky.label} foi deduzido pelo número da porta."
    return Detected(
        risky.check_id,
        risky.public if public else risky.internal,
        description,
        evidence,
        title=f"{risky.label}: porta {port} aberta {'para a internet' if public else 'na rede interna'}",
        discriminator=str(port),
        tentative=not service.known,
    )


def _unexpected_finding(ip: str, port: int, service: Service, public: bool) -> Detected:
    return Detected(
        "ports.unexpected",
        "medium" if public else "low",
        f"A porta {port} está aberta, mas não está na lista de portas esperadas deste alvo.",
        _evidence(ip, port, service),
        title=f"Porta {port} aberta fora do esperado",
        discriminator=str(port),
        tentative=not service.known,
    )


def _not_reviewed(open_ports: list[int]) -> Detected:
    return Detected(
        "ports.not_reviewed",
        "info",
        "Estas portas aceitaram conexão. Este alvo ainda não tem uma lista de portas esperadas para comparar.",
        [("Portas abertas agora", ", ".join(map(str, open_ports)))],
    )


async def _common_ports(ctx: ScanContext) -> str:
    """As mil mais comuns, as de maior risco, as esperadas e as que já apareceram em algum achado.

    As duas últimas são o que permite dizer, também neste perfil, que uma porta foi fechada.
    """
    listing = await _nmap(["--top-ports", "1000"], None, 30)
    info = listing.find("scaninfo")
    if info is None:
        raise NmapError("O nmap não informou a lista de portas mais comuns.")
    extra = {p for r in _RISKY for p in r.ports} | ctx.known_ports | (ctx.expected_ports or frozenset())
    return ",".join([info.get("services", ""), *map(str, sorted(extra))])


async def _nmap(arguments: list[str], ip: str | None, timeout: float) -> ET.Element:  # noqa: ASYNC109
    command = [*_BASE, *arguments]
    if ip is not None:
        command += ["-6", ip] if ":" in ip else [ip]
    try:
        process = await asyncio.create_subprocess_exec(
            *command,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
    except FileNotFoundError as exc:
        raise NmapError(_MISSING) from exc
    try:
        output, _ = await asyncio.wait_for(process.communicate(), timeout)
    except TimeoutError as exc:
        raise NmapError("A verificação de portas passou do limite de tempo.") from exc
    finally:
        if process.returncode is None:
            with contextlib.suppress(ProcessLookupError):
                process.kill()
            await process.wait()
    if process.returncode != 0:
        raise NmapError(f"O nmap terminou com código {process.returncode}.")
    try:
        return ET.fromstring(output)  # noqa: S314 - escrito pelo nmap, que escapa o que veio do alvo
    except ET.ParseError as exc:
        raise NmapError("O resultado do nmap não pôde ser lido.") from exc


def _open(states: dict[int, str]) -> list[int]:
    return sorted(port for port, state in states.items() if state == "open")


def _states(root: ET.Element) -> dict[int, str]:
    """Estado de cada porta. O nmap agrupa em `extraports` os estados que se repetem muito."""
    found = {int(p.get("portid", 0)): _state(p) for p in root.iter("port")}
    for group in root.iter("extraports"):
        for reason in group.iter("extrareasons"):
            for item in reason.get("ports", "").split(","):
                first, _, last = item.partition("-")
                if first:
                    found |= dict.fromkeys(range(int(first), int(last or first) + 1), group.get("state", ""))
    return {port: state if state in ("open", "closed") else SILENT for port, state in found.items()}


def _state(port: ET.Element) -> str:
    state = port.find("state")
    return "" if state is None else state.get("state", "")


def _services(root: ET.Element) -> dict[int, Service]:
    """Só as portas que continuavam abertas na hora da identificação."""
    found = {}
    for port in root.iter("port"):
        if _state(port) != "open":
            continue
        item = port.find("service")
        found[int(port.get("portid", 0))] = (
            Service()
            if item is None
            else Service(
                item.get("name", ""),
                item.get("method") == "probed",
                item.get("product", "")[:200],
                item.get("version", "")[:100],
                item.get("extrainfo", "")[:200],
            )
        )
    return found
