import ipaddress
from collections.abc import Sequence
from uuid import UUID

from fastapi import APIRouter, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import distinct_on
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import joinedload

from ..models import AllowedNetwork, Scan, Target
from ..netguard import Blocked, NetGuard, Unreachable
from ..schemas import TargetCreateIn, TargetOut, TargetUpdateIn
from ..scope import InvalidAddress, parse_address
from .deps import AdminUser, CurrentUser, Db, audit

router = APIRouter(prefix="/targets", tags=["targets"])


async def with_last_scan(db: AsyncSession, targets: Sequence[Target]) -> list[TargetOut]:
    latest = (
        await db.scalars(
            select(Scan)
            .where(Scan.status == "completed", Scan.target_id.in_([t.id for t in targets]))
            .order_by(Scan.target_id, Scan.finished_at.desc())
            .ext(distinct_on(Scan.target_id))
        )
    ).all()
    by_target = {s.target_id: s for s in latest}
    out = []
    for target in targets:
        item = TargetOut.model_validate(target)
        if scan := by_target.get(target.id):
            item.last_score, item.last_scan_id, item.last_scan_at = scan.score, scan.id, scan.finished_at
        out.append(item)
    return out


async def _load(db: AsyncSession, target_id: UUID) -> Target:
    target = await db.scalar(
        select(Target)
        .where(Target.id == target_id)
        .options(joinedload(Target.authorized_by))
        .execution_options(populate_existing=True)
    )
    if target is None:
        raise HTTPException(404, "Alvo não encontrado.")
    return target


@router.get("")
async def list_targets(_: CurrentUser, db: Db) -> list[TargetOut]:
    query = select(Target).options(joinedload(Target.authorized_by)).order_by(Target.name, Target.address)
    return await with_last_scan(db, (await db.scalars(query)).all())


@router.post("", status_code=201)
async def create_target(data: TargetCreateIn, request: Request, admin: AdminUser, db: Db) -> TargetOut:
    try:
        address = parse_address(data.address)
    except InvalidAddress as exc:
        raise HTTPException(422, str(exc)) from exc
    networks = [ipaddress.ip_network(str(c)) for c in await db.scalars(select(AllowedNetwork.cidr))]
    try:
        # Aviso antecipado. A proteção de verdade é repetida em cada conexão do scan.
        await NetGuard(networks).resolve(address.host)
    except Blocked as exc:
        raise HTTPException(422, f"{exc} Libere a rede em Configurações e tente de novo.") from exc
    except Unreachable:
        pass  # o nome pode ser criado no DNS depois
    target = Target(
        address=address.canonical,
        name=data.name or address.host[:120],
        host=address.host,
        http_port=address.http_port,
        https_port=address.https_port,
        path=address.path,
        include_subdomains=data.include_subdomains,
        tags=list(dict.fromkeys(data.tags)),
        expected_ports=data.expected_ports,
        authorization_note=data.authorization_note,
        authorized_by_id=admin.id,
    )
    db.add(target)
    audit(db, request, "target.authorized", user=admin, subject=address.canonical, note=data.authorization_note)
    try:
        await db.commit()
    except IntegrityError as exc:
        raise HTTPException(409, "Este alvo já está cadastrado.") from exc
    return (await with_last_scan(db, [await _load(db, target.id)]))[0]


@router.patch("/{target_id}")
async def update_target(target_id: UUID, data: TargetUpdateIn, request: Request, admin: AdminUser, db: Db) -> TargetOut:
    target = await _load(db, target_id)
    changes = {k: v for k, v in data.model_dump(exclude_unset=True).items() if v is not None or k == "expected_ports"}
    for key, value in changes.items():
        setattr(target, key, value)
    audit(db, request, "target.updated", user=admin, subject=target.address, **changes)
    await db.commit()
    return (await with_last_scan(db, [target]))[0]
