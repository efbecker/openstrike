import asyncio
import json
from collections import Counter, defaultdict
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from sqlalchemy import case, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import joinedload, selectinload

from ..analysis import active_provider
from ..config import get_settings
from ..db import session_factory
from ..models import SEVERITIES, AiAnalysis, Finding, FindingFeedback, FindingOccurrence, Scan, Target
from ..schemas import (
    AnalysisOut,
    DashboardOut,
    FeedbackOut,
    FindingOut,
    ModuleOut,
    ReportOut,
    ScanCreateIn,
    ScanOut,
    ScanPage,
)
from .deps import CurrentUser, Db, audit
from .targets import with_last_scan

router = APIRouter(tags=["scans"])

_WITH_REFS = (joinedload(Scan.target), joinedload(Scan.requested_by))
_ACTIVE = ("queued", "running")
_severity_order = case({s: i for i, s in enumerate(SEVERITIES)}, value=FindingOccurrence.severity)


async def _load(db: AsyncSession, scan_id: UUID, *options: object) -> Scan:
    scan = await db.scalar(
        select(Scan)
        .where(Scan.id == scan_id)
        .options(*_WITH_REFS, *options)  # type: ignore[arg-type]
        .execution_options(populate_existing=True)
    )
    if scan is None:
        raise HTTPException(404, "Verificação não encontrada.")
    return scan


@router.post("/scans", status_code=201)
async def create_scan(data: ScanCreateIn, request: Request, user: CurrentUser, db: Db) -> ScanOut:
    target = await db.get(Target, data.target_id)
    if target is None or not target.is_active:
        raise HTTPException(404, "Este alvo não existe ou foi desativado.")
    recent = await db.scalar(
        select(func.count())
        .select_from(Scan)
        .where(Scan.requested_by_id == user.id, Scan.queued_at > func.now() - timedelta(hours=1))
    )
    if (recent or 0) >= get_settings().max_scans_per_user_hour:
        raise HTTPException(429, "Você atingiu o limite de verificações por hora. Tente mais tarde.")
    if data.use_ai and await active_provider(db) is None:
        raise HTTPException(409, "A análise por IA foi desligada. Desmarque a opção e inicie de novo.")
    scan = Scan(
        target_id=target.id,
        profile=data.profile,
        requested_by_id=user.id,
        authorization_confirmed_at=datetime.now(UTC),
        ai_requested=data.use_ai,
    )
    db.add(scan)
    audit(db, request, "scan.requested", user=user, subject=target.address, profile=data.profile, ai=data.use_ai)
    try:
        await db.commit()
    except IntegrityError as exc:
        raise HTTPException(409, "Já existe uma verificação em andamento para este alvo.") from exc
    return ScanOut.model_validate(await _load(db, scan.id))


@router.get("/scans")
async def list_scans(
    _: CurrentUser,
    db: Db,
    target_id: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> ScanPage:
    where = [Scan.target_id == target_id] if target_id else []
    total = await db.scalar(select(func.count()).select_from(Scan).where(*where))
    query = select(Scan).where(*where).options(*_WITH_REFS).order_by(Scan.queued_at.desc(), Scan.id)
    rows = await db.scalars(query.limit(limit).offset(offset))
    return ScanPage(items=[ScanOut.model_validate(s) for s in rows], total=total or 0)


@router.get("/scans/{scan_id}")
async def get_report(scan_id: UUID, user: CurrentUser, db: Db) -> ReportOut:
    scan = await _load(db, scan_id, selectinload(Scan.modules))
    occurrences = (
        await db.scalars(
            select(FindingOccurrence)
            .where(FindingOccurrence.scan_id == scan.id)
            .options(joinedload(FindingOccurrence.finding))
            .order_by(_severity_order, FindingOccurrence.title)
        )
    ).all()
    feedback: dict[UUID, list[FindingFeedback]] = defaultdict(list)
    for item in await db.scalars(
        select(FindingFeedback).where(FindingFeedback.occurrence_id.in_([o.id for o in occurrences]))
    ):
        feedback[item.occurrence_id].append(item)
    previous = await db.scalar(
        select(Scan)
        .where(Scan.target_id == scan.target_id, Scan.status == "completed", Scan.queued_at < scan.queued_at)
        .order_by(Scan.queued_at.desc())
        .limit(1)
    )

    analysis = await db.get(AiAnalysis, scan.id)

    def to_finding(o: FindingOccurrence) -> FindingOut:
        mine = next((f for f in feedback[o.id] if f.user_id == user.id), None)
        return FindingOut(
            id=o.finding_id,
            occurrence_id=o.id,
            check_id=o.finding.check_id,
            category=o.category,
            severity=o.severity,
            title=o.title,
            description=o.description,
            why=o.why,
            recommendation=o.recommendation,
            fixes=o.fixes,  # type: ignore[arg-type]
            evidence=o.evidence,  # type: ignore[arg-type]
            cves=o.cves,  # type: ignore[arg-type]
            references=o.references,  # type: ignore[arg-type]
            status=o.finding.status,  # type: ignore[arg-type]
            first_seen_at=o.finding.first_seen_at,
            is_new=previous is not None and scan.started_at is not None and o.finding.first_seen_at >= scan.started_at,
            my_feedback=FeedbackOut(verdict=mine.verdict, comment=mine.comment) if mine else None,  # type: ignore[arg-type]
            feedback_counts=dict(Counter(f.verdict for f in feedback[o.id])),
        )

    return ReportOut(
        **ScanOut.model_validate(scan).model_dump(),
        analysis=AnalysisOut.model_validate(analysis) if analysis else None,
        ai_available=await active_provider(db) is not None,
        modules=[ModuleOut.model_validate(m) for m in scan.modules],
        findings=[to_finding(o) for o in occurrences],
        previous_score=previous.score if previous and previous.profile == scan.profile else None,
    )


@router.post("/scans/{scan_id}/cancel")
async def cancel_scan(scan_id: UUID, request: Request, user: CurrentUser, db: Db) -> ScanOut:
    scan = await db.get(Scan, scan_id, with_for_update=True)
    if scan is None:
        raise HTTPException(404, "Verificação não encontrada.")
    if scan.status not in _ACTIVE:
        raise HTTPException(409, "Esta verificação já terminou.")
    if scan.requested_by_id != user.id and user.role != "admin":
        raise HTTPException(403, "Só quem iniciou a verificação ou um administrador pode cancelar.")
    scan.cancel_requested = True
    if scan.status == "queued":
        scan.status, scan.current_step, scan.finished_at = "cancelled", "Cancelado", datetime.now(UTC)
    target = await db.get_one(Target, scan.target_id)
    audit(db, request, "scan.cancelled", user=user, subject=target.address)
    await db.commit()
    return ScanOut.model_validate(await _load(db, scan_id))


@router.get("/scans/{scan_id}/events")
async def scan_events(scan_id: UUID, request: Request, _: CurrentUser, db: Db) -> StreamingResponse:
    await _load(db, scan_id)
    # A resposta pode ficar aberta por minutos; devolve já a conexão do banco.
    await db.close()

    async def stream() -> AsyncIterator[str]:
        last = None
        quiet = 0.0
        # Depois deste prazo o navegador reconecta sozinho, e a sessão é conferida de novo.
        for _ in range(600):
            async with session_factory()() as session:
                row = (
                    await session.execute(
                        select(Scan.status, Scan.progress, Scan.current_step).where(Scan.id == scan_id)
                    )
                ).one_or_none()
            if row is None:
                return
            if row != last:
                last, quiet = row, 0.0
                data = {"status": row.status, "progress": row.progress, "current_step": row.current_step}
                yield f"data: {json.dumps(data, ensure_ascii=False)}\n\n"
            if row.status not in _ACTIVE or await request.is_disconnected():
                return
            await asyncio.sleep(0.5)
            quiet += 0.5
            if quiet >= 15:
                quiet = 0.0
                yield ": ping\n\n"

    return StreamingResponse(
        stream(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
    )


@router.get("/dashboard")
async def dashboard(_: CurrentUser, db: Db) -> DashboardOut:
    rows = (await db.scalars(select(Target).where(Target.is_active).options(joinedload(Target.authorized_by)))).all()
    targets = await with_last_scan(db, rows)
    scanned = [t for t in targets if t.last_score is not None]
    open_findings = await db.execute(
        select(FindingOccurrence.severity, func.count())
        .join(FindingOccurrence.finding)
        .where(
            FindingOccurrence.scan_id.in_([t.last_scan_id for t in scanned]),
            Finding.status.in_(("open", "in_progress")),
        )
        .group_by(FindingOccurrence.severity)
    )
    counts = {severity: count for severity, count in open_findings}
    recent = await db.scalars(select(Scan).options(*_WITH_REFS).order_by(Scan.queued_at.desc()).limit(8))
    return DashboardOut(
        score=round(sum(t.last_score or 0 for t in scanned) / len(scanned)) if scanned else None,
        targets_total=len(targets),
        targets_scanned=len(scanned),
        severities={s: counts.get(s, 0) for s in SEVERITIES},
        attention=sorted(scanned, key=lambda t: t.last_score or 0)[:5],
        recent=[ScanOut.model_validate(s) for s in recent],
    )
