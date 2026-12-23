"""Proteção anti-SSRF.

Todo IP é validado antes da conexão, e a conexão é feita no próprio IP validado (nunca no nome), para
que uma mudança de DNS entre a checagem e o uso não leve o scanner a outro lugar.
"""

import asyncio
import ipaddress
import socket
from collections.abc import Iterable
from dataclasses import dataclass, field

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

# Loopback e link-local dão acesso ao próprio servidor e aos metadados da nuvem. Só valem se a faixa
# liberada estiver contida nelas: liberar 0.0.0.0/0 por engano não abre estes endereços.
_SENSITIVE: tuple[IPNetwork, ...] = tuple(
    ipaddress.ip_network(n)
    for n in (
        "127.0.0.0/8",
        "169.254.0.0/16",
        "100.100.100.200/32",
        "192.0.0.192/32",
        "168.63.129.16/32",
        "::1/128",
        "fe80::/10",
        "fd00:ec2::254/128",
    )
)
_NAT64 = ipaddress.IPv6Network("64:ff9b::/96")
CONNECT_TIMEOUT = 6.0


class Blocked(Exception):
    """O endereço existe, mas não pode ser acessado. A mensagem é mostrada ao usuário."""


class Unreachable(Exception):
    """Não foi possível conectar. `refused` indica porta fechada, e não uma falha passageira."""

    def __init__(self, message: str, *, refused: bool = False) -> None:
        super().__init__(message)
        self.refused = refused


def _embedded_ipv4(ip: IPAddress) -> ipaddress.IPv4Address | None:
    """IPv4 escondido dentro de um IPv6 (mapeado, 6to4, Teredo ou NAT64)."""
    if isinstance(ip, ipaddress.IPv4Address):
        return None
    if ip.ipv4_mapped:
        return ip.ipv4_mapped
    if ip.sixtofour:
        return ip.sixtofour
    if ip.teredo:
        return ip.teredo[1]
    if ip in _NAT64:
        return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return None


def is_allowed(ip: IPAddress, networks: Iterable[IPNetwork]) -> bool:
    networks = list(networks)
    embedded = _embedded_ipv4(ip)
    if embedded is not None:
        return is_allowed(embedded, networks)
    if ip.is_multicast or ip.is_unspecified or ip == ipaddress.IPv4Address("255.255.255.255"):
        return False

    def same_family(a: IPNetwork, b: IPNetwork) -> bool:
        return a.version == b.version

    for zone in _SENSITIVE:
        if ip in zone:
            return any(same_family(n, zone) and n.subnet_of(zone) and ip in n for n in networks)  # type: ignore[arg-type]
    return ip.is_global or any(ip in n for n in networks)


@dataclass
class NetGuard:
    networks: list[IPNetwork]
    _pinned: dict[tuple[str, int], str] = field(default_factory=dict)

    async def resolve(self, host: str) -> list[str]:
        """IPs do host que podem ser acessados, IPv4 primeiro."""
        try:
            infos = await asyncio.wait_for(
                asyncio.get_running_loop().getaddrinfo(host, None, type=socket.SOCK_STREAM), 10
            )
        except (OSError, UnicodeError, TimeoutError) as exc:
            raise Unreachable(f"O DNS não encontrou o endereço {host}.") from exc
        ips = {ipaddress.ip_address(str(info[4][0]).split("%")[0]) for info in infos}
        allowed = sorted((ip for ip in ips if is_allowed(ip, self.networks)), key=lambda ip: (ip.version, ip))
        if not allowed:
            found = ", ".join(sorted(map(str, ips)))
            raise Blocked(
                f"{host} aponta para {found}, uma faixa interna ou reservada que nenhum administrador liberou."
            )
        return [str(ip) for ip in allowed]

    async def connect_ip(self, host: str, port: int) -> str:
        """Primeiro IP permitido que aceita conexão. Fica fixo até o fim do scan."""
        if (pinned := self._pinned.get((host, port))) is not None:
            return pinned
        refused = True
        for ip in (await self.resolve(host))[:4]:
            try:
                _, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), CONNECT_TIMEOUT)
            except ConnectionRefusedError:
                continue
            except (OSError, TimeoutError):
                refused = False
                continue
            writer.close()
            self._pinned[(host, port)] = ip
            return ip
        reason = "recusou a conexão" if refused else "não respondeu"
        raise Unreachable(f"{host} {reason} na porta {port}.", refused=refused)
