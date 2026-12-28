"""Fila das análises por IA e montagem do que é enviado.

A análise roda depois do scan e fica em tabela própria. Se ela falhar, o relatório continua completo.
"""

import asyncio
import logging
import uuid
from collections import Counter
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import joinedload, selectinload

from .ai import AiError, Analysis, analyze
from .db import session_factory
from .models import AiAnalysis, AiProvider, Finding, FindingEvent, FindingFeedback, FindingOccurrence, Scan
from .redact import redact
from .scanners.base import SEVERITY_ORDER
from .vault import VaultError, decrypt

log = logging.getLogger("openstrike.analysis")

PROVIDER = "anthropic"
CONSUMERS = 2
POLL_SECONDS = 1.0
TIMEOUT = 600
STALE_AFTER = timedelta(seconds=TIMEOUT + 60)
MAX_ATTEMPTS = 2
FEEDBACK_PER_CHECK = 3


async def active_provider(db: AsyncSession) -> AiProvider | None:
    return await db.scalar(select(AiProvider).where(AiProvider.provider == PROVIDER, AiProvider.is_active))


async def recover_stale() -> None:
    stale = (AiAnalysis.status == "running", AiAnalysis.started_at < func.now() - STALE_AFTER)
    async with session_factory()() as db, db.begin():
        await db.execute(
            update(AiAnalysis)
            .where(*stale, AiAnalysis.attempts >= MAX_ATTEMPTS)
            .values(status="failed", error="A análise foi interrompida. Tente de novo.", finished_at=func.now())
        )
        await db.execute(update(AiAnalysis).where(*stale).values(status="queued"))


async def claim() -> tuple[uuid.UUID, datetime] | None:
    async with session_factory()() as db, db.begin():
        job = await db.scalar(
            select(AiAnalysis)
            .where(AiAnalysis.status == "queued")
            .order_by(AiAnalysis.queued_at)
            .limit(1)
            .with_for_update(skip_locked=True)
        )
        if job is None:
            return None
        job.status = "running"
        job.attempts += 1
        job.started_at = datetime.now(UTC)
        return job.scan_id, job.started_at


async def _save(scan_id: uuid.UUID, started_at: datetime, **values: object) -> None:
    """`started_at` identifica a execução: uma que já foi substituída não grava nada."""
    async with session_factory()() as db, db.begin():
        await db.execute(
            update(AiAnalysis)
            .where(AiAnalysis.scan_id == scan_id, AiAnalysis.started_at == started_at, AiAnalysis.status == "running")
            .values(**values)
        )


async def build_payload(db: AsyncSession, scan_id: uuid.UUID) -> tuple[dict, dict[str, str]]:
    """Devolve o JSON a enviar, já mascarado, e a ligação entre cada `ref` e a ocorrência no banco."""
    scan = await db.get_one(Scan, scan_id, options=[joinedload(Scan.target), selectinload(Scan.modules)])
    occurrences = (
        await db.scalars(
            select(FindingOccurrence)
            .where(FindingOccurrence.scan_id == scan_id)
            .options(joinedload(FindingOccurrence.finding))
        )
    ).all()
    occurrences = sorted(occurrences, key=lambda o: (SEVERITY_ORDER[o.severity], o.title))
    finding_ids = [o.finding_id for o in occurrences]

    # A última observação escrita por uma pessoa, como o motivo de um risco aceito.
    notes: dict[uuid.UUID, str] = {}
    for event in await db.scalars(
        select(FindingEvent)
        .where(FindingEvent.finding_id.in_(finding_ids), FindingEvent.user_id.is_not(None), FindingEvent.note != "")
        .order_by(FindingEvent.id)
    ):
        notes[event.finding_id] = event.note

    feedback = []
    per_check: Counter[str] = Counter()
    rows = await db.execute(
        select(FindingFeedback, FindingOccurrence, Finding)
        .join(FindingOccurrence, FindingOccurrence.id == FindingFeedback.occurrence_id)
        .join(Finding, Finding.id == FindingOccurrence.finding_id)
        .where(Finding.check_id.in_({o.finding.check_id for o in occurrences}))
        .order_by(FindingFeedback.updated_at.desc())
        .limit(300)
    )
    for item, occurrence, finding in rows:
        if per_check[finding.check_id] < FEEDBACK_PER_CHECK:
            per_check[finding.check_id] += 1
            feedback.append(
                {
                    "check_id": finding.check_id,
                    "same_target": finding.target_id == scan.target_id,
                    "finding": redact(occurrence.description),
                    "verdict": item.verdict,
                    "comment": redact(item.comment),
                }
            )

    def pairs(items: list[dict]) -> list[dict]:
        # Rótulo e valor são mascarados juntos, porque a pista da credencial pode estar no rótulo.
        return [{"label": i["label"], "value": _redact_pair(i["label"], i["value"])} for i in items]

    refs = {f"F{number}": str(o.id) for number, o in enumerate(occurrences, 1)}
    payload = {
        "target": {
            "address": redact(scan.target.address),
            "tags": scan.target.tags,
            "expected_ports": scan.target.expected_ports,
        },
        "score": scan.score,
        "interference": [redact(s) for s in scan.interference],
        "cdn": scan.cdn and {"name": scan.cdn["name"], "evidence": redact(scan.cdn["evidence"])},
        "modules": [
            {"name": m.module, "status": m.status, "notes": [redact(n) for n in m.notes], "facts": pairs(m.facts)}
            for m in scan.modules
        ],
        "findings": [
            {
                "ref": ref,
                "check_id": o.finding.check_id,
                "severity": o.severity,
                "title": redact(o.title),
                "description": redact(o.description),
                "evidence": pairs(o.evidence),
                "cves": o.cves,
                "standard_recommendation": o.recommendation,
                "status": o.finding.status,
                "team_note": redact(notes.get(o.finding_id, "")),
            }
            for ref, o in zip(refs, occurrences, strict=True)
        ],
        "team_feedback": feedback,
    }
    return payload, refs


def _redact_pair(label: str, value: str) -> str:
    prefix = f"{label}: "
    masked = redact(prefix + value)
    return masked.removeprefix(prefix) if masked.startswith(prefix) else redact(value)


def to_result(analysis: Analysis, refs: dict[str, str]) -> dict:
    """Troca os `ref` por ocorrências do banco e descarta o que não aponta para um achado deste scan."""

    def known(items: list[str]) -> list[str]:
        return [refs[r] for r in dict.fromkeys(items) if r in refs]

    result = {
        "summary": analysis.summary,
        "priorities": [
            {"action": p.action, "reason": p.reason, "occurrence_ids": known(p.refs)} for p in analysis.priorities
        ],
        "risk_chains": [
            {"title": c.title, "explanation": c.explanation, "occurrence_ids": known(c.refs)}
            for c in analysis.risk_chains
            if len(known(c.refs)) > 1
        ],
        "findings": {refs[f.ref]: f.model_dump(exclude={"ref"}) for f in analysis.findings if f.ref in refs},
    }
    return _strip_nul(result)


def _strip_nul(value):  # noqa: ANN001, ANN202
    # O PostgreSQL não aceita NUL em JSONB.
    if isinstance(value, str):
        return value.replace("\x00", "")
    if isinstance(value, list):
        return [_strip_nul(v) for v in value]
    if isinstance(value, dict):
        return {k: _strip_nul(v) for k, v in value.items()}
    return value


async def run(scan_id: uuid.UUID, started_at: datetime) -> None:
    async def fail(message: str) -> None:
        await _save(scan_id, started_at, status="failed", error=message, finished_at=func.now())

    try:
        async with asyncio.timeout(TIMEOUT):
            async with session_factory()() as db:
                provider = await active_provider(db)
                if provider is None:
                    raise AiError("A análise por IA está desligada em Configurações.")
                payload, refs = await build_payload(db, scan_id)
            reply = await analyze(decrypt(provider.api_key_encrypted), provider.model, payload)
        await _save(
            scan_id,
            started_at,
            status="completed",
            error=None,
            model=reply.model,
            result=to_result(reply.analysis, refs),
            input_tokens=reply.input_tokens,
            output_tokens=reply.output_tokens,
            finished_at=func.now(),
        )
        log.info("Análise do scan %s terminou", scan_id)
    except (AiError, VaultError) as exc:
        await fail(str(exc))
    except TimeoutError:
        await fail("O Claude demorou demais para responder. Tente de novo.")
    except asyncio.CancelledError:
        # O serviço está parando: devolve à fila sem gastar a tentativa.
        await _save(scan_id, started_at, status="queued", attempts=AiAnalysis.attempts - 1)
        raise
    except Exception:
        log.exception("Falha na análise do scan %s", scan_id)
        await fail("Erro interno na análise. O detalhe está no log do worker.")


async def consume() -> None:
    while True:
        try:
            if claimed := await claim():
                await run(*claimed)
                continue
        except Exception:
            log.exception("Falha na fila de análises")
            await asyncio.sleep(5)
        await asyncio.sleep(POLL_SECONDS)
