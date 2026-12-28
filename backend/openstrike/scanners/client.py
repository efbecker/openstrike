"""Cliente HTTP que só conecta em IPs já validados pelo NetGuard e nunca segue redirecionamento sozinho."""

import asyncio
import ssl
from dataclasses import dataclass
from types import TracebackType
from typing import Self
from urllib.parse import urlsplit

import httpx

from .. import __version__
from ..netguard import NetGuard, Unreachable
from ..scope import is_ip, url_host

USER_AGENT = f"OpenStrike/{__version__} (auditoria autorizada)"
REQUEST_TIMEOUT = 20.0


@dataclass(frozen=True)
class Response:
    url: str
    status: int
    headers: list[tuple[str, str]]
    body: bytes

    def get(self, name: str) -> str | None:
        """Valores repetidos são unidos por vírgula, como manda o HTTP."""
        values = [v for k, v in self.headers if k == name.lower()]
        return ", ".join(values) if values else None

    def all(self, name: str) -> list[str]:
        return [v for k, v in self.headers if k == name.lower()]

    @property
    def is_redirect(self) -> bool:
        return self.status in (301, 302, 303, 307, 308) and self.get("location") is not None

    @property
    def is_https(self) -> bool:
        return self.url.startswith("https:")


def build_url(scheme: str, host: str, port: int, path: str) -> str:
    default = {"http": 80, "https": 443}[scheme]
    return f"{scheme}://{url_host(host)}{'' if port == default else f':{port}'}{path}"


def permissive_tls() -> ssl.SSLContext:
    # A validade do certificado é avaliada no módulo TLS. Aqui aceitamos qualquer servidor, até os antigos,
    # para conseguir auditar os cabeçalhos. Nenhuma credencial é enviada.
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    context.set_ciphers("ALL:@SECLEVEL=0")
    context.options |= ssl.OP_LEGACY_SERVER_CONNECT
    return context


# Fim inesperado ou espera por dados que não chegaram. Os outros erros de SSL são uma resposta do servidor.
_NO_ANSWER = (ssl.SSLEOFError, ssl.SSLWantReadError, ssl.SSLWantWriteError)


def was_cut(exc: BaseException | None) -> bool:
    """A conexão caiu ou se calou durante o TLS. Falso se o servidor respondeu algo, mesmo que não seja TLS."""
    while exc is not None:
        if isinstance(exc, ssl.SSLError) and not isinstance(exc, _NO_ANSWER):
            return False
        exc = exc.__cause__ or exc.__context__
    return True


class GuardedClient:
    def __init__(self, guard: NetGuard) -> None:
        self._guard = guard
        self._slots = asyncio.Semaphore(3)  # ritmo leve para não sobrecarregar o alvo
        self._http = httpx.AsyncClient(
            verify=permissive_tls(),
            trust_env=False,
            follow_redirects=False,
            timeout=httpx.Timeout(10.0),
            # Sem reuso: dois nomes no mesmo IP não podem dividir a conexão (o SNI seria o errado).
            limits=httpx.Limits(max_keepalive_connections=0),
        )

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None:
        await self._http.aclose()

    async def request(
        self, method: str, url: str, headers: dict[str, str] | None = None, max_body: int = 65_536
    ) -> Response:
        parts = urlsplit(url)
        host = parts.hostname or ""
        port = parts.port or (443 if parts.scheme == "https" else 80)
        async with self._slots:
            ip = await self._guard.connect_ip(host, port)
            target = f"{parts.scheme}://{url_host(ip)}:{port}{parts.path or '/'}"
            if parts.query:
                target += f"?{parts.query}"
            request = self._http.build_request(
                method,
                target,
                headers={
                    "Host": parts.netloc.rpartition("@")[2],
                    "User-Agent": USER_AGENT,
                    "Accept": "*/*",
                    "Accept-Encoding": "identity",
                    **(headers or {}),
                },
                extensions={} if is_ip(host) else {"sni_hostname": host},
            )
            # O cliente é compartilhado; cookies recebidos não podem vazar para outras requisições.
            self._http.cookies.clear()
            try:
                async with asyncio.timeout(REQUEST_TIMEOUT):
                    response = await self._http.send(request, stream=True)
                    try:
                        body = b""
                        async for chunk in response.aiter_raw():
                            body += chunk
                            if len(body) >= max_body:
                                break
                    finally:
                        await response.aclose()
            except (httpx.HTTPError, httpx.InvalidURL, TimeoutError, ssl.SSLError) as exc:
                cut = (
                    parts.scheme == "https"
                    and isinstance(exc, (httpx.ConnectError, httpx.ConnectTimeout))
                    and was_cut(exc)
                )
                raise Unreachable(f"Falha ao acessar {url}: {str(exc) or 'tempo esgotado'}", cut=cut) from exc
        return Response(
            url=url,
            status=response.status_code,
            headers=[(k.lower(), v) for k, v in response.headers.multi_items()],
            body=body[:max_body],
        )
