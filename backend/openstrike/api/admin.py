"""Usuários, faixas de rede liberadas e trilha de auditoria. Tudo restrito a administradores."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, HTTPException, Query, Request
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from ..models import AllowedNetwork, AuditLog, User
from ..schemas import AuditOut, NetworkIn, NetworkOut, UserCreateIn, UserOut, UserUpdateIn
from ..security import end_all_sessions, hash_password
from .deps import AdminUser, Db, audit

router = APIRouter(tags=["admin"])


@router.get("/users")
async def list_users(_: AdminUser, db: Db) -> list[UserOut]:
    return [UserOut.model_validate(u) for u in await db.scalars(select(User).order_by(User.name))]


@router.post("/users", status_code=201)
async def create_user(data: UserCreateIn, request: Request, admin: AdminUser, db: Db) -> UserOut:
    user = User(
        email=data.email,
        name=data.name,
        role=data.role,
        password_hash=await hash_password(data.password),
        must_change_password=True,
    )
    db.add(user)
    audit(db, request, "user.created", user=admin, subject=data.email, role=data.role)
    try:
        await db.commit()
    except IntegrityError as exc:
        raise HTTPException(409, "Já existe um usuário com este e-mail.") from exc
    await db.refresh(user)
    return UserOut.model_validate(user)


@router.patch("/users/{user_id}")
async def update_user(user_id: UUID, data: UserUpdateIn, request: Request, admin: AdminUser, db: Db) -> UserOut:
    user = await db.get(User, user_id, with_for_update=True)
    if user is None:
        raise HTTPException(404, "Usuário não encontrado.")
    changes = {k: v for k, v in data.model_dump(exclude_unset=True).items() if v is not None}
    password = changes.pop("password", None)
    if user.id == admin.id and (
        password or changes.get("role", "admin") != "admin" or not changes.get("is_active", True)
    ):
        # Também garante que sempre reste um administrador ativo.
        raise HTTPException(400, "Você não pode remover o próprio acesso. Para trocar sua senha, use Minha conta.")
    for key, value in changes.items():
        setattr(user, key, value)
    if password:
        user.password_hash = await hash_password(password)
        user.must_change_password = True
    if password or not user.is_active:
        await end_all_sessions(db, user.id)
    audit(db, request, "user.updated", user=admin, subject=user.email, **changes, password_reset=bool(password))
    await db.commit()
    return UserOut.model_validate(user)


@router.get("/networks")
async def list_networks(_: AdminUser, db: Db) -> list[NetworkOut]:
    rows = await db.scalars(select(AllowedNetwork).order_by(AllowedNetwork.cidr))
    return [NetworkOut.model_validate(n) for n in rows]


@router.post("/networks", status_code=201)
async def allow_network(data: NetworkIn, request: Request, admin: AdminUser, db: Db) -> NetworkOut:
    network = AllowedNetwork(cidr=data.cidr, description=data.description, created_by_id=admin.id)
    db.add(network)
    audit(db, request, "network.allowed", user=admin, subject=data.cidr, description=data.description)
    try:
        await db.commit()
    except IntegrityError as exc:
        raise HTTPException(409, "Esta faixa já está liberada.") from exc
    await db.refresh(network)
    return NetworkOut.model_validate(network)


@router.delete("/networks/{network_id}", status_code=204)
async def revoke_network(network_id: UUID, request: Request, admin: AdminUser, db: Db) -> None:
    network = await db.get(AllowedNetwork, network_id)
    if network is None:
        raise HTTPException(404, "Faixa não encontrada.")
    audit(db, request, "network.revoked", user=admin, subject=str(network.cidr))
    await db.delete(network)
    await db.commit()


@router.get("/audit")
async def list_audit(
    _: AdminUser,
    db: Db,
    before: int | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> list[AuditOut]:
    query = select(AuditLog).order_by(AuditLog.id.desc()).limit(limit)
    if before is not None:
        query = query.where(AuditLog.id < before)
    return [AuditOut.model_validate(a) for a in await db.scalars(query)]
