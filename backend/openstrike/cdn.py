"""Reconhece CDN ou cache na frente do alvo, pelo DNS e pelos cabeçalhos da resposta.

Para incluir outro serviço, acrescente uma linha em `PROVIDERS`. Só entram sinais que apenas aquele serviço usa: os
genéricos, como Via e X-Cache, também aparecem em um cache do próprio cliente e ficam em `cache_hint`.
"""

import re
from collections.abc import Iterable
from dataclasses import dataclass

from .netguard import NetGuard
from .scope import is_ip


@dataclass(frozen=True)
class Cdn:
    name: str
    evidence: str


@dataclass(frozen=True)
class Provider:
    name: str
    domains: tuple[str, ...]  # finais do nome para onde o CNAME aponta
    # Cabeçalho e trecho esperado no valor. Vazio: basta o cabeçalho existir.
    headers: tuple[tuple[str, str], ...] = ()


PROVIDERS = (
    Provider("GoCache", ("gocache.net",), (("server", r"^gocache"), ("x-gocache-cachestatus", ""))),
    Provider("Cloudflare", ("cdn.cloudflare.net",), (("server", r"^cloudflare$"), ("cf-ray", ""))),
    Provider("Amazon CloudFront", ("cloudfront.net",), (("x-amz-cf-id", ""), ("via", r"\(CloudFront\)"))),
    Provider(
        "Fastly",
        ("fastly.net", "fastlylb.net"),
        (("x-fastly-request-id", ""), ("x-served-by", r"^cache-[a-z]{3}")),
    ),
    Provider(
        "Akamai",
        ("akamai.net", "akamaiedge.net", "akamaized.net", "edgekey.net", "edgesuite.net"),
        (("server", r"^AkamaiGHost"), ("x-akamai-transformed", ""), ("akamai-grn", "")),
    ),
    Provider("Azion", ("azioncdn.net", "azionedge.net"), (("server", r"^Azion\b"),)),
    Provider("Azure Front Door", ("azureedge.net", "azurefd.net", "t-msedge.net"), (("x-azure-ref", ""),)),
    Provider("Imperva", ("incapdns.net", "impervadns.net"), (("x-iinfo", ""), ("x-cdn", r"Incapsula|Imperva"))),
    Provider("Sucuri", ("sucuri.net",), (("x-sucuri-id", ""),)),
    Provider("Bunny", ("b-cdn.net",), (("server", r"^BunnyCDN"),)),
    Provider("CDN77", ("cdn77.org", "cdn77.net"), (("server", r"^CDN77"),)),
    Provider("KeyCDN", ("kxcdn.com",), (("server", r"^keycdn"),)),
    Provider("Gcore", ("gcdn.co",)),
)
_CACHE_HEADERS = ("via", "x-cache", "x-cache-status", "cache-status", "x-varnish")


def from_name(host: str, canonical: str) -> Cdn | None:
    name = canonical.rstrip(".").lower()
    for provider in PROVIDERS:
        if any(name == d or name.endswith(f".{d}") for d in provider.domains):
            return Cdn(provider.name, f"O DNS de {host} aponta para {name}")
    return None


async def from_dns(guard: NetGuard, host: str) -> Cdn | None:
    return None if is_ip(host) else from_name(host, await guard.canonical_name(host))


def from_headers(headers: Iterable[tuple[str, str]]) -> Cdn | None:
    received = list(headers)
    for provider in PROVIDERS:
        for wanted, pattern in provider.headers:
            for name, value in received:
                if name == wanted and re.search(pattern, value, re.I):
                    return Cdn(provider.name, f"O site respondeu com o cabeçalho {name}: {value[:120]}")
    return None


def cache_hint(headers: Iterable[tuple[str, str]]) -> str | None:
    """Sinal de cache ou proxy que não diz de quem é."""
    found = [f"{name}: {value[:120]}" for name, value in headers if name in _CACHE_HEADERS]
    return "; ".join(found) or None
