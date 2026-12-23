"""Interpretação do endereço digitado e regra do que está dentro do escopo autorizado."""

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

import idna

_LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")
_PATH = re.compile(r"^/[A-Za-z0-9\-._~!$&'()*+,;=:@%/]*$")


class InvalidAddress(ValueError):
    """Endereço que não dá para cadastrar. A mensagem é mostrada ao usuário."""


@dataclass(frozen=True)
class Address:
    canonical: str
    host: str
    http_port: int | None
    https_port: int | None
    path: str


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def url_host(host: str) -> str:
    return f"[{host}]" if ":" in host else host


def normalize_host(raw: str) -> str:
    host = raw.strip().rstrip(".").lower()
    if not host:
        raise InvalidAddress("Informe um domínio ou endereço IP.")
    if is_ip(host):
        address = ipaddress.ip_address(host)
        if getattr(address, "scope_id", None):
            raise InvalidAddress("Endereços IPv6 com zona (%) não são aceitos.")
        return str(address)
    if not host.isascii():
        try:
            host = idna.encode(host, uts46=True).decode()
        except idna.IDNAError as exc:
            raise InvalidAddress("Este domínio não é válido.") from exc
    labels = host.split(".")
    # Último rótulo numérico (ex.: 127.1, 0x7f.1) seria lido como IPv4 por alguns resolvedores.
    if re.fullmatch(r"\d+|0x[0-9a-f]*", labels[-1]):
        raise InvalidAddress("Este endereço IP não é válido. Use o formato completo, como 192.0.2.10.")
    if len(host) > 253 or not all(_LABEL.match(label) for label in labels):
        raise InvalidAddress("Este domínio não é válido.")
    return host


def parse_address(raw: str) -> Address:
    text = raw.strip()
    if "://" not in text:
        try:  # IPv6 sem colchetes
            text = f"[{ipaddress.IPv6Address(text)}]"
        except ValueError:
            pass
        text = f"//{text}"
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError as exc:
        raise InvalidAddress("Este endereço não é válido.") from exc
    if parts.scheme not in ("", "http", "https"):
        raise InvalidAddress("Use um endereço http:// ou https://, ou apenas o domínio ou IP.")
    if parts.username is not None or parts.password is not None:
        raise InvalidAddress("Não inclua usuário e senha no endereço.")
    if port == 0:
        raise InvalidAddress("A porta precisa estar entre 1 e 65535.")
    if parts.query or parts.fragment:
        raise InvalidAddress("Remova os parâmetros (? ou #) do endereço.")
    host = normalize_host(parts.hostname or "")
    path = parts.path or "/"
    if not _PATH.match(path) or len(path) > 300:
        raise InvalidAddress("O caminho do endereço tem caracteres não aceitos.")

    default = {"http": 80, "https": 443}.get(parts.scheme)
    if port is None or port == default or (not parts.scheme and port in (80, 443)):
        http_port, https_port, origin = 80, 443, url_host(host)
    elif parts.scheme == "http":
        http_port, https_port, origin = port, None, f"http://{url_host(host)}:{port}"
    else:
        # Porta sem esquema (ex.: painel.interno:8443) é tratada como HTTPS.
        http_port, https_port, origin = None, port, f"https://{url_host(host)}:{port}"
    return Address(origin + ("" if path == "/" else path), host, http_port, https_port, path)


def in_scope(host: str, target_host: str, include_subdomains: bool) -> bool:
    if host == target_host:
        return True
    return include_subdomains and not is_ip(target_host) and host.endswith(f".{target_host}")
