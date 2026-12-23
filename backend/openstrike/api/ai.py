"""Configuração do Claude e pedidos de análise. A chave de API entra, mas nunca sai."""

from datetime import UTC, datetime, timedelta
from uuid import UUID

from fastapi import APIRouter, HTTPException, Request
from sqlalchemy import func, select

from ..ai import AiError, connect
from ..analysis import PROVIDER, active_provider
from ..config import get_settings
from ..models import AiAnalysis, AiProvider, AuditLog, FindingOccurrence, Scan, Target
from ..schemas import AiConnectionOut, AiModel, AiSettingsIn, AiSettingsOut, AiStatusOut, AiTestIn
from ..vault import VaultError, decrypt, encrypt
from .deps import AdminUser, CurrentUser, Db, audit

router = APIRouter(tags=["ai"])


@router.get("/ai")
async def status(_: CurrentUser, db: Db) -> AiStatusOut:
    return AiStatusOut(available=await active_provider(db) is not None)


@router.get("/ai/settings")
async def get_ai_settings(_: AdminUser, db: Db) -> AiSettingsOut | None:
    provider = await db.get(AiProvider, PROVIDER)
    return AiSettingsOut.model_validate(provider) if provider else None


async def _connect(api_key: str | None, saved: AiProvider | None, model: str | None) -> tuple[list[AiModel], str]:
    if api_key is None and saved is None:
        raise HTTPException(422, "Informe a chave de API.")
    try:
        models, chosen = await connect(api_key or decrypt(saved.api_key_encrypted), model)  # type: ignore[union-attr]
    except (AiError, VaultError) as exc:
        raise HTTPException(422, str(exc)) from exc
    return [AiModel(id=m.id, name=m.name) for m in models], chosen


@router.post("/ai/test")
async def test_connection(data: AiTestIn, _: AdminUser, db: Db) -> AiConnectionOut:
    models, chosen = await _connect(data.api_key, await db.get(AiProvider, PROVIDER), data.model)
    return AiConnectionOut(models=models, model=chosen)


@router.put("/ai/settings")
async def save_ai_settings(data: AiSettingsIn, request: Request, admin: AdminUser, db: Db) -> AiSettingsOut:
    provider = await db.get(AiProvider, PROVIDER)
    if data.api_key or provider is None or data.model != provider.model:
        await _connect(data.api_key, provider, data.model)
    if provider is None:
        provider = AiProvider(provider=PROVIDER)
        db.add(provider)
    if data.api_key:
        try:
            provider.api_key_encrypted = encrypt(data.api_key)
        except VaultError as exc:
            raise HTTPException(422, str(exc)) from exc
        provider.key_last4 = data.api_key[-4:]
    provider.model = data.model
    provider.is_active = data.is_active
    provider.updated_at = datetime.now(UTC)
    audit(
        db,
        request,
        "ai.updated",
        user=admin,
        subject="Claude",
        model=data.model,
        is_active=data.is_active,
        key_changed=bool(data.api_key),
    )
    await db.commit()
    return AiSettingsOut.model_validate(provider)


@router.delete("/ai/settings", status_code=204)
async def remove_ai_settings(request: Request, admin: AdminUser, db: Db) -> None:
    provider = await db.get(AiProvider, PROVIDER)
    if provider is None:
        return
    await db.delete(provider)
    audit(db, request, "ai.removed", user=admin, subject="Claude")
    await db.commit()


@router.post("/scans/{scan_id}/analysis", status_code=202)
async def request_analysis(scan_id: UUID, request: Request, user: CurrentUser, db: Db) -> dict[str, str]:
    # O bloqueio da linha do scan evita dois pedidos simultâneos.
    scan = await db.get(Scan, scan_id, with_for_update=True)
    if scan is None or scan.status != "completed":
        raise HTTPException(404, "Esta verificação não existe ou não terminou.")
    if await active_provider(db) is None:
        raise HTTPException(409, "A análise por IA não está ligada. Um administrador pode ligar em Configurações.")
    if not await db.scalar(select(func.count()).where(FindingOccurrence.scan_id == scan_id)):
        raise HTTPException(409, "Esta verificação não tem achados para analisar.")
    recent = await db.scalar(
        select(func.count())
        .select_from(AuditLog)
        .where(
            AuditLog.user_id == user.id,
            AuditLog.action == "ai.requested",
            AuditLog.created_at > func.now() - timedelta(hours=1),
        )
    )
    if (recent or 0) >= get_settings().max_scans_per_user_hour:
        raise HTTPException(429, "Você atingiu o limite de análises por hora. Tente mais tarde.")
    job = await db.get(AiAnalysis, scan_id)
    if job is None:
        db.add(AiAnalysis(scan_id=scan_id))
    elif job.status in ("queued", "running"):
        raise HTTPException(409, "A análise já está em andamento.")
    else:
        # O resultado anterior continua visível até o novo chegar.
        job.status, job.attempts, job.error, job.queued_at = "queued", 0, None, datetime.now(UTC)
    target = await db.get_one(Target, scan.target_id)
    audit(db, request, "ai.requested", user=user, subject=target.address)
    await db.commit()
    return {"status": "queued"}
