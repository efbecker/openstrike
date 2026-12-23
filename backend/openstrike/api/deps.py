import ipaddress
from typing import Annotated

from fastapi import Depends, HTTPException, Request
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import get_settings
from ..db import get_db
from ..models import AuditLog, User
from ..security import find_user_by_token

Db = Annotated[AsyncSession, Depends(get_db)]


def cookie_name() -> str:
    # O prefixo __Host- faz o navegador exigir HTTPS e impede que um subdomínio troque o cookie.
    return "__Host-openstrike" if get_settings().cookie_secure else "openstrike"


async def require_csrf_header(request: Request) -> None:
    """Outro site não consegue enviar cabeçalho próprio sem passar pelo CORS, que nunca liberamos."""
    if request.method not in ("GET", "HEAD", "OPTIONS") and request.headers.get("x-openstrike") != "1":
        raise HTTPException(403, "Requisição recusada.")


async def authenticated_user(request: Request, db: Db) -> User:
    token = request.cookies.get(cookie_name())
    user = await find_user_by_token(db, token) if token else None
    if user is None:
        raise HTTPException(401, "Entre para continuar.")
    return user


async def current_user(user: Annotated[User, Depends(authenticated_user)]) -> User:
    if user.must_change_password:
        raise HTTPException(403, "Troque a senha provisória antes de continuar.")
    return user


async def admin_user(user: Annotated[User, Depends(current_user)]) -> User:
    if user.role != "admin":
        raise HTTPException(403, "Só administradores podem fazer isso.")
    return user


AuthenticatedUser = Annotated[User, Depends(authenticated_user)]
CurrentUser = Annotated[User, Depends(current_user)]
AdminUser = Annotated[User, Depends(admin_user)]


def client_ip(request: Request) -> str | None:
    try:
        return str(ipaddress.ip_address(request.client.host)) if request.client else None
    except ValueError:
        return None


def audit(
    db: AsyncSession,
    request: Request,
    action: str,
    *,
    user: User | None = None,
    email: str | None = None,
    subject: str | None = None,
    **detail: object,
) -> None:
    """Entra na mesma transação da ação: ou as duas são gravadas, ou nenhuma."""
    db.add(
        AuditLog(
            user_id=user.id if user else None,
            user_email=user.email if user else email,
            action=action,
            subject=subject[:600] if subject else None,
            ip=client_ip(request),
            detail=detail,
        )
    )
