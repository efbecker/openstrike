import asyncio
import hashlib
import secrets
import uuid
from datetime import UTC, datetime, timedelta

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from sqlalchemy import delete, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from .config import get_settings
from .models import AuditLog, User, UserSession

_hasher = PasswordHasher()  # Argon2id com os parâmetros da RFC 9106
_DUMMY_HASH = _hasher.hash(secrets.token_hex(16))
# Cada verificação usa 64 MB. O limite impede que uma enxurrada de logins esgote a memória.
_hash_slots = asyncio.Semaphore(4)

LOGIN_WINDOW = timedelta(minutes=15)
MAX_FAILURES_PER_EMAIL_AND_IP = 5
MAX_FAILURES_PER_IP = 30
MAX_FAILURES_PER_EMAIL = 50


async def hash_password(password: str) -> str:
    async with _hash_slots:
        return await asyncio.to_thread(_hasher.hash, password)


async def verify_password(password: str, password_hash: str | None) -> bool:
    """Sem usuário, verifica um hash falso, para o tempo de resposta não revelar quais e-mails existem."""

    def verify() -> bool:
        try:
            return _hasher.verify(password_hash or _DUMMY_HASH, password) and password_hash is not None
        except (VerificationError, InvalidHashError):
            return False

    async with _hash_slots:
        return await asyncio.to_thread(verify)


async def login_blocked(db: AsyncSession, email: str, ip: str | None) -> bool:
    same_ip = AuditLog.ip == ip
    same_email = AuditLog.user_email == email
    row = (
        await db.execute(
            select(
                func.count().filter(same_ip, same_email),
                func.count().filter(same_ip),
                func.count().filter(same_email),
            ).where(
                AuditLog.action == "auth.login_failed",
                AuditLog.created_at > func.now() - LOGIN_WINDOW,
                or_(same_ip, same_email),
            )
        )
    ).one()
    return row[0] >= MAX_FAILURES_PER_EMAIL_AND_IP or row[1] >= MAX_FAILURES_PER_IP or row[2] >= MAX_FAILURES_PER_EMAIL


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def create_session(db: AsyncSession, user: User) -> str:
    token = secrets.token_urlsafe(32)
    expires = datetime.now(UTC) + timedelta(hours=get_settings().session_hours)
    db.add(UserSession(token_hash=_hash_token(token), user_id=user.id, expires_at=expires))
    return token


async def find_user_by_token(db: AsyncSession, token: str) -> User | None:
    session = await db.scalar(
        select(UserSession).where(UserSession.token_hash == _hash_token(token), UserSession.expires_at > func.now())
    )
    return session.user if session and session.user.is_active else None


async def end_session(db: AsyncSession, token: str) -> None:
    await db.execute(delete(UserSession).where(UserSession.token_hash == _hash_token(token)))


async def end_all_sessions(db: AsyncSession, user_id: uuid.UUID) -> None:
    await db.execute(delete(UserSession).where(UserSession.user_id == user_id))
