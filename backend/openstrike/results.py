"""Grava o resultado de um scan e atualiza o ciclo de vida dos achados, tudo em uma transação."""

import hashlib
from collections.abc import Sequence
from dataclasses import asdict, replace
from datetime import UTC, datetime

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from .catalog import CATALOG
from .models import AiAnalysis, Finding, FindingEvent, FindingOccurrence, Scan, ScanModule
from .scanners.base import SEVERITY_ORDER, Detected, ModuleResult
from .scoring import score


def fingerprint(found: Detected) -> str:
    """Identidade do problema no alvo. Não inclui a evidência, que muda a cada scan."""
    value = f"{found.check_id}:{found.discriminator}" if found.discriminator else found.check_id
    if len(value) > 200:
        value = f"{value[:135]}:{hashlib.sha256(value.encode()).hexdigest()}"
    return value


def _clean(value: str) -> str:
    # O PostgreSQL não aceita NUL em texto, e o alvo pode mandar qualquer coisa.
    return value.replace("\x00", "")


def _pairs(items: Sequence[tuple[str, str]]) -> list[dict]:
    return [{"label": _clean(label), "value": _clean(value)} for label, value in items]


def interference(modules: Sequence[ModuleResult]) -> list[str]:
    """Sinais de que um firewall ou IPS atrapalhou a verificação. Vazio se não há o bastante para avisar."""
    signs = list(dict.fromkeys(s for m in modules for s in m.signs))
    enough = any(s.sure for s in signs) or len(signs) > 1
    return [_clean(s.text) for s in signs] if enough else []


def _distrust(module: ModuleResult) -> ModuleResult:
    """O que veio do firewall não diz nada sobre o servidor: não gera achado nem resolve os anteriores."""
    kept = [f for f in module.findings if not f.tentative]
    notes = module.notes
    if removed := len(module.findings) - len(kept):
        what = "1 possível problema ficou" if removed == 1 else f"{removed} possíveis problemas ficaram"
        notes = [*notes, f"{what} fora dos achados, porque a resposta pode ter vindo do firewall."]
    return replace(module, findings=kept, notes=notes, evaluated=set(), cleared=set())


async def save_results(db: AsyncSession, scan: Scan, modules: list[ModuleResult]) -> None:
    now = datetime.now(UTC)
    scan.interference = interference(modules)
    scan.cdn = next((asdict(m.cdn) for m in modules if m.cdn), None)
    if scan.interference:
        modules = [_distrust(m) for m in modules]
    # Uma tentativa anterior interrompida nunca chega a gravar, mas o delete deixa a função repetível.
    await db.execute(delete(ScanModule).where(ScanModule.scan_id == scan.id))
    for position, module in enumerate(modules):
        db.add(
            ScanModule(
                scan_id=scan.id,
                module=module.module,
                position=position,
                status=module.status,
                notes=[_clean(n) for n in module.notes],
                facts=_pairs(module.facts),
                checks_evaluated=sorted(module.evaluated),
                findings_cleared=sorted(_clean(k) for k in module.cleared),
            )
        )

    useful = [m for m in modules if m.status in ("completed", "partial")]
    if not useful:
        scan.status = "failed"
        scan.error = " ".join(dict.fromkeys(_clean(n) for m in modules for n in m.notes)) or "Nada foi verificado."
        scan.finished_at = now
        scan.current_step = "Não foi possível verificar o alvo"
        return

    detected: dict[str, Detected] = {}
    for found in (f for m in useful for f in m.findings):
        key = _clean(fingerprint(found))
        # Se o mesmo problema aparecer duas vezes, vale o mais grave.
        if key not in detected or SEVERITY_ORDER[found.severity] < SEVERITY_ORDER[detected[key].severity]:
            detected[key] = found
    evaluated = {c for m in useful for c in m.evaluated}
    cleared = {_clean(k) for m in useful for k in m.cleared}

    known = {
        f.fingerprint: f
        for f in await db.scalars(
            select(Finding).where(Finding.target_id == scan.target_id).order_by(Finding.id).with_for_update()
        )
    }
    for key, found in detected.items():
        finding = known.get(key)
        if finding is None:
            finding = Finding(target_id=scan.target_id, fingerprint=key, check_id=found.check_id, status="open")
            db.add(finding)
            await db.flush()
        else:
            finding.last_seen_at = now
            _reopen_if_needed(db, finding, found)
        check = CATALOG[found.check_id]
        db.add(
            FindingOccurrence(
                scan_id=scan.id,
                finding_id=finding.id,
                category=check.category,
                severity=found.severity,
                title=_clean(found.title or check.title)[:300],
                description=_clean(found.description),
                why=check.why,
                recommendation=check.recommendation,
                fixes=[{"label": f.label, "code": f.code} for f in check.fixes],
                evidence=_pairs(found.evidence),
                cves=[asdict(c) for c in found.cves],
                references=[asdict(r) for r in (*check.references, *found.references)],
            )
        )

    for key, finding in known.items():
        gone = key not in detected and (finding.check_id in evaluated or key in cleared)
        if gone and finding.status in ("open", "in_progress"):
            _change(db, finding, "resolved", "O problema não apareceu mais nesta verificação.")

    scan.score = None if scan.interference else score(f.severity for f in detected.values())
    scan.status = "completed"
    scan.progress = 100
    scan.current_step = "Concluído"
    scan.finished_at = now
    if scan.ai_requested and detected:
        db.add(AiAnalysis(scan_id=scan.id))


def _reopen_if_needed(db: AsyncSession, finding: Finding, found: Detected) -> None:
    if finding.status == "resolved":
        _change(db, finding, "open", "O problema voltou a aparecer.")
    elif (
        finding.status == "accepted"
        and finding.accepted_severity
        and SEVERITY_ORDER[found.severity] < SEVERITY_ORDER[finding.accepted_severity]
    ):
        _change(db, finding, "open", "A severidade aumentou depois que o risco foi aceito.")


def _change(db: AsyncSession, finding: Finding, status: str, note: str) -> None:
    db.add(FindingEvent(finding_id=finding.id, from_status=finding.status, to_status=status, note=note))
    finding.status = status
    finding.accepted_severity = None
