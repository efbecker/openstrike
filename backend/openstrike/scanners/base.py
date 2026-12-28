from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Literal

from ..catalog import Reference
from ..cdn import Cdn
from ..netguard import NetGuard
from ..scope import in_scope

Severity = Literal["critical", "high", "medium", "low", "info"]
SEVERITY_ORDER: dict[str, int] = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass(frozen=True)
class Cve:
    """Falha pública ligada a um achado. `confirmed`: um teste no alvo mostrou a falha; se falso, só a versão bate."""

    id: str
    confirmed: bool
    score: float | None = None  # CVSS
    severity: Severity | None = None
    exploited: bool = False  # está na CISA KEV, a lista de falhas usadas em ataques reais


@dataclass(frozen=True)
class Software:
    """Programa que o alvo disse usar. Produto vazio: não é um programa que o OpenStrike sabe consultar."""

    product: str  # chave de cves.PRODUCTS
    version: str  # vazia se não foi informada com precisão
    location: str  # host:porta
    banner: str


@dataclass(frozen=True)
class Detected:
    """Problema encontrado. Os textos fixos (por que importa, correção) vêm do catálogo."""

    check_id: str
    severity: Severity
    description: str
    evidence: list[tuple[str, str]]
    title: str | None = None  # substitui o título do catálogo
    # Diferencia achados do mesmo tipo no mesmo alvo, como dois cookies.
    discriminator: str = ""
    cves: tuple[Cve, ...] = ()
    references: tuple[Reference, ...] = ()  # somadas às do catálogo
    # Pode ter vindo de um firewall no caminho. Só vira achado se não houver sinal de interferência.
    tentative: bool = False


@dataclass(frozen=True)
class Sign:
    """Indício de que um firewall ou IPS respondeu no lugar do alvo. `sure` falso: sozinho, não basta para avisar."""

    text: str
    sure: bool = True


TLS_CUT = "A porta {port} aceita conexão, mas ela cai ou se cala antes de completar o TLS."


@dataclass
class ModuleResult:
    module: str
    status: Literal["completed", "partial", "failed", "skipped"] = "completed"
    notes: list[str] = field(default_factory=list)
    facts: list[tuple[str, str]] = field(default_factory=list)
    findings: list[Detected] = field(default_factory=list)
    # Checagens que chegaram a uma conclusão. Só elas permitem dizer que um problema sumiu.
    evaluated: set[str] = field(default_factory=set)
    # O mesmo, para um achado só, pela identidade dele.
    cleared: set[str] = field(default_factory=set)
    software: list[Software] = field(default_factory=list)
    # Portas que com certeza não estão mais abertas no alvo.
    closed_ports: frozenset[int] = frozenset()
    signs: list[Sign] = field(default_factory=list)
    cdn: Cdn | None = None

    def partial(self, note: str) -> None:
        self.status = "partial"
        self.notes.append(note)

    def check(self, check_id: str, *found: Detected | None) -> None:
        self.evaluated.add(check_id)
        self.findings.extend(f for f in found if f is not None)


@dataclass(frozen=True)
class ScanContext:
    host: str
    http_port: int | None
    https_port: int | None
    path: str
    include_subdomains: bool
    profile: str
    guard: NetGuard
    extra_ca_file: str | None = None
    # Nulo: a equipe ainda não disse quais portas são normais neste alvo.
    expected_ports: frozenset[int] | None = None
    # Portas que já apareceram em achados deste alvo.
    known_ports: frozenset[int] = frozenset()
    # Achados de versão com CVE deste alvo, e os endereços (host:porta) onde cada um foi visto por último.
    known_cves: dict[str, frozenset[str]] = field(default_factory=dict)
    # CDN reconhecido na frente do alvo. O IP, as portas e o TLS são dele, e não do servidor do cliente.
    cdn: Cdn | None = None

    @property
    def full(self) -> bool:
        return self.profile not in ("quick", "discreet")

    @property
    def light(self) -> bool:
        """Perfil Discreto: testa poucas portas, uma de cada vez e sem nmap."""
        return self.profile == "discreet"

    @property
    def web_optional(self) -> bool:
        """No perfil Infra, um servidor sem site é normal, e não uma falha da verificação."""
        return self.profile == "infra"

    def allows(self, host: str) -> bool:
        return in_scope(host, self.host, self.include_subdomains)


Progress = Callable[[float, str], Awaitable[None]]
