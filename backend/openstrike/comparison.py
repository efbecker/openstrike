"""Compara um scan com o anterior do mesmo alvo e do mesmo perfil, achado por achado.

Só há comparação entre resultados confiáveis e completos. Fora disso, sai o motivo no lugar da variação.
"""

from collections.abc import Sequence
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import joinedload, selectinload

from .models import FindingOccurrence, Scan
from .scanners.base import SEVERITY_ORDER
from .schemas import ComparedFindingOut, ComparisonOut


async def _previous(db: AsyncSession, scan: Scan) -> Scan | None:
    """O mais recente do mesmo perfil. Sem nenhum, o mais recente de outro perfil, só para avisar."""
    return await db.scalar(
        select(Scan)
        .where(Scan.target_id == scan.target_id, Scan.status == "completed", Scan.queued_at < scan.queued_at)
        .options(selectinload(Scan.modules))
        .order_by((Scan.profile == scan.profile).desc(), Scan.queued_at.desc())
        .limit(1)
    )


def _doubts(scan: Scan, which: str) -> list[str]:
    reasons = []
    if scan.interference:
        reasons.append(f"Na verificação {which}, um firewall ou IPS atrapalhou o teste, e o resultado não é confiável.")
    if scan.cdn:
        reasons.append(
            f"Na verificação {which}, o endereço passava pelo {scan.cdn['name']}. Parte do resultado é do CDN, e não "
            "do servidor."
        )
    if not scan.interference and any(m.status in ("partial", "failed") for m in scan.modules):
        reasons.append(f"A verificação {which} ficou incompleta: parte dos testes não terminou.")
    return reasons


async def compare(db: AsyncSession, scan: Scan, current: Sequence[FindingOccurrence]) -> ComparisonOut | None:
    """Nulo se o scan não terminou ou se é o primeiro do alvo. `scan.modules` já precisa estar carregado."""
    if scan.status != "completed" or (previous := await _previous(db, scan)) is None:
        return None
    result = ComparisonOut(
        previous_id=previous.id,
        previous_profile=previous.profile,
        previous_at=previous.finished_at or previous.queued_at,
        previous_score=previous.score,
        reasons=[],
    )
    if previous.profile != scan.profile:
        result.reasons = ["A verificação anterior usou outro perfil, que testa outros itens."]
    else:
        result.reasons = _doubts(scan, "atual") + _doubts(previous, "anterior")
    if result.reasons:
        return result

    rows = await db.scalars(
        select(FindingOccurrence)
        .where(FindingOccurrence.scan_id == previous.id)
        .options(joinedload(FindingOccurrence.finding))
    )
    before: dict[UUID, FindingOccurrence] = {o.finding_id: o for o in rows}
    evaluated = {c for m in scan.modules for c in m.checks_evaluated}
    evaluated_before = {c for m in previous.modules for c in m.checks_evaluated}
    cleared = {key for m in scan.modules for key in m.findings_cleared}

    for o in current:
        old = before.pop(o.finding_id, None)
        item = ComparedFindingOut(occurrence_id=o.id, title=o.title, severity=o.severity)
        if old is None:
            # Uma checagem que só rodou agora não mostra se o problema já existia.
            check = o.finding.check_id
            item.untested_before = check in evaluated and check not in evaluated_before
            result.new.append(item)
            continue
        if old.severity != o.severity:
            item.previous_severity = old.severity
        worse = SEVERITY_ORDER[o.severity] < SEVERITY_ORDER[old.severity]
        (result.worse if worse else result.same).append(item)

    for old in sorted(before.values(), key=lambda o: (SEVERITY_ORDER[o.severity], o.title)):
        # Sumir do relatório não basta: a checagem precisa ter rodado, como em results.py.
        gone = old.finding.check_id in evaluated or old.finding.fingerprint in cleared
        item = ComparedFindingOut(title=old.title, severity=old.severity)
        (result.resolved if gone else result.unconfirmed).append(item)
    return result
