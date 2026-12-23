from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy import text

from . import __version__
from .api import admin, ai, auth, findings, scans, targets
from .api.deps import Db, require_csrf_header
from .db import engine

_FIELDS = {
    "email": "E-mail",
    "password": "Senha",
    "new_password": "Nova senha",
    "name": "Nome",
    "address": "Endereço",
    "expected_ports": "Portas esperadas (números de 1 a 65535)",
    "authorization_note": "Autorização",
    "authorization_confirmed": "Confirmação de autorização",
    "description": "Descrição",
    "tags": "Etiquetas",
    "note": "Observação",
    "comment": "Comentário",
    "api_key": "Chave de API",
    "model": "Modelo",
}


@asynccontextmanager
async def _lifespan(_: FastAPI) -> AsyncIterator[None]:
    yield
    await engine().dispose()


async def _validation_error(_: Request, exc: Exception) -> JSONResponse:
    """Uma mensagem em português, sem devolver o que foi enviado (pode ser uma senha)."""
    assert isinstance(exc, RequestValidationError)  # noqa: S101
    error = exc.errors()[0]
    name = next((str(p) for p in error["loc"][1:] if isinstance(p, str)), "")
    label = _FIELDS.get(name, name)
    context = error.get("ctx", {})
    if error["type"] == "value_error" and name != "email":
        message = str(context.get("error"))
    elif error["type"] == "string_too_short":
        message = f"{label}: use pelo menos {context['min_length']} caracteres."
    elif error["type"] == "string_too_long":
        message = f"{label}: use no máximo {context['max_length']} caracteres."
    else:
        message = f"Confira o campo {label}." if label else "A requisição não é válida."
    return JSONResponse({"detail": message}, status_code=422)


app = FastAPI(
    title="OpenStrike",
    version=__version__,
    lifespan=_lifespan,
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
    dependencies=[Depends(require_csrf_header)],
    exception_handlers={RequestValidationError: _validation_error},
)


@app.middleware("http")
async def _no_store(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
    response = await call_next(request)
    response.headers.setdefault("Cache-Control", "no-store")
    return response


for module in (auth, admin, targets, scans, findings, ai):
    app.include_router(module.router, prefix="/api")


@app.get("/api/health")
async def health(db: Db) -> dict[str, str]:
    await db.execute(text("SELECT 1"))
    return {"status": "ok"}
