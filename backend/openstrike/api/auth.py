from fastapi import APIRouter, HTTPException, Request, Response
from sqlalchemy import func, select

from ..config import get_settings
from ..models import User
from ..schemas import LoginIn, PasswordChangeIn, UserOut
from ..security import create_session, end_all_sessions, end_session, hash_password, login_blocked, verify_password
from .deps import AuthenticatedUser, Db, audit, client_ip, cookie_name

router = APIRouter(prefix="/auth", tags=["auth"])


def _set_cookie(response: Response, token: str) -> None:
    settings = get_settings()
    response.set_cookie(
        cookie_name(),
        token,
        max_age=settings.session_hours * 3600,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="strict",
        path="/",
    )


@router.post("/login")
async def login(data: LoginIn, request: Request, response: Response, db: Db) -> UserOut:
    if await login_blocked(db, data.email, client_ip(request)):
        raise HTTPException(429, "Muitas tentativas seguidas. Aguarde 15 minutos e tente de novo.")
    user = await db.scalar(select(User).where(User.email == data.email))
    valid = await verify_password(data.password, user.password_hash if user else None)
    if user is None or not valid or not user.is_active:
        audit(db, request, "auth.login_failed", email=data.email)
        await db.commit()
        raise HTTPException(401, "E-mail ou senha incorretos.")
    user.last_login_at = func.now()
    token = create_session(db, user)
    audit(db, request, "auth.login", user=user)
    await db.commit()
    await db.refresh(user)
    _set_cookie(response, token)
    return UserOut.model_validate(user)


@router.post("/logout", status_code=204)
async def logout(request: Request, response: Response, user: AuthenticatedUser, db: Db) -> None:
    await end_session(db, request.cookies[cookie_name()])
    audit(db, request, "auth.logout", user=user)
    await db.commit()
    response.delete_cookie(cookie_name(), path="/", secure=get_settings().cookie_secure, httponly=True)


@router.get("/me")
async def me(user: AuthenticatedUser) -> UserOut:
    return UserOut.model_validate(user)


@router.post("/password")
async def change_password(
    data: PasswordChangeIn, request: Request, response: Response, user: AuthenticatedUser, db: Db
) -> UserOut:
    # Mesmo limite do login: uma sessão roubada não pode servir para descobrir a senha.
    if await login_blocked(db, user.email, client_ip(request)):
        raise HTTPException(429, "Muitas tentativas seguidas. Aguarde 15 minutos e tente de novo.")
    if not await verify_password(data.current_password, user.password_hash):
        audit(db, request, "auth.login_failed", user=user, reason="troca de senha")
        await db.commit()
        raise HTTPException(400, "A senha atual está incorreta.")
    if data.new_password == data.current_password:
        raise HTTPException(400, "A nova senha precisa ser diferente da atual.")
    user.password_hash = await hash_password(data.new_password)
    user.must_change_password = False
    await end_all_sessions(db, user.id)
    token = create_session(db, user)
    audit(db, request, "auth.password_changed", user=user)
    await db.commit()
    _set_cookie(response, token)
    return UserOut.model_validate(user)
