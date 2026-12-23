from uuid import UUID

from fastapi import APIRouter, HTTPException, Request
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import joinedload

from ..models import Finding, FindingEvent, FindingFeedback, FindingOccurrence, Scan, Target
from ..schemas import FeedbackIn, FeedbackOut, FindingEventOut, FindingStatus, FindingStatusIn
from .deps import CurrentUser, Db, audit

router = APIRouter(tags=["findings"])


@router.patch("/findings/{finding_id}")
async def set_status(
    finding_id: UUID, data: FindingStatusIn, request: Request, user: CurrentUser, db: Db
) -> dict[str, FindingStatus]:
    finding = await db.get(Finding, finding_id, with_for_update=True)
    if finding is None:
        raise HTTPException(404, "Achado não encontrado.")
    if data.status == "accepted" and not data.note:
        raise HTTPException(422, "Explique por que o risco foi aceito.")
    if finding.status == data.status:
        return {"status": data.status}
    db.add(
        FindingEvent(
            finding_id=finding.id,
            user_id=user.id,
            from_status=finding.status,
            to_status=data.status,
            note=data.note,
        )
    )
    finding.status = data.status
    finding.accepted_severity = None
    if data.status == "accepted":
        finding.accepted_severity = await db.scalar(
            select(FindingOccurrence.severity)
            .where(FindingOccurrence.finding_id == finding.id)
            .join(Scan, Scan.id == FindingOccurrence.scan_id)
            .order_by(Scan.finished_at.desc())
            .limit(1)
        )
    target = await db.get_one(Target, finding.target_id)
    audit(
        db,
        request,
        "finding.status",
        user=user,
        subject=target.address,
        finding=finding.fingerprint,
        status=data.status,
    )
    await db.commit()
    return {"status": data.status}


@router.get("/findings/{finding_id}/events")
async def list_events(finding_id: UUID, _: CurrentUser, db: Db) -> list[FindingEventOut]:
    rows = await db.scalars(
        select(FindingEvent)
        .where(FindingEvent.finding_id == finding_id)
        .options(joinedload(FindingEvent.user))
        .order_by(FindingEvent.id.desc())
    )
    return [FindingEventOut.model_validate(e) for e in rows]


@router.put("/occurrences/{occurrence_id}/feedback")
async def set_feedback(occurrence_id: UUID, data: FeedbackIn, user: CurrentUser, db: Db) -> FeedbackOut:
    if await db.get(FindingOccurrence, occurrence_id) is None:
        raise HTTPException(404, "Achado não encontrado.")
    values = {"verdict": data.verdict, "comment": data.comment}
    await db.execute(
        insert(FindingFeedback)
        .values(occurrence_id=occurrence_id, user_id=user.id, **values)
        .on_conflict_do_update(index_elements=["occurrence_id", "user_id"], set_={**values, "updated_at": func.now()})
    )
    await db.commit()
    return FeedbackOut(verdict=data.verdict, comment=data.comment)


@router.delete("/occurrences/{occurrence_id}/feedback", status_code=204)
async def clear_feedback(occurrence_id: UUID, user: CurrentUser, db: Db) -> None:
    await db.execute(
        FindingFeedback.__table__.delete().where(
            FindingFeedback.occurrence_id == occurrence_id, FindingFeedback.user_id == user.id
        )
    )
    await db.commit()
