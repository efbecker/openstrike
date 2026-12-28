"""Executa os scans da fila. Roda em processo separado da API.

A fila é a própria tabela `scans`. Cada execução tem um número (`attempts`), e toda gravação confere esse
número: se o worker travar e outro assumir o scan, o primeiro não consegue mais gravar nada.
"""

import asyncio
import contextlib
import ipaddress
import logging
import signal
import uuid
from dataclasses import replace
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select, update
from sqlalchemy.orm import joinedload

from . import analysis, cdn, cves
from .config import get_settings
from .db import engine, session_factory
from .models import AllowedNetwork, Finding, FindingOccurrence, Scan, UserSession
from .netguard import NetGuard
from .results import save_results
from .scanners import http, ports, tls
from .scanners.base import ModuleResult, ScanContext
from .scope import url_host

log = logging.getLogger("openstrike.worker")

POLL_SECONDS = 1.0
HEARTBEAT_SECONDS = 2.0
STALE_AFTER = timedelta(seconds=60)
MAX_ATTEMPTS = 2
SCAN_TIMEOUT = {"quick": 600, "discreet": 1200, "web_full": 1200, "infra": 3600}

# (nome, função, peso no progresso). As portas vêm por último: se o alvo reagir bloqueando o OpenStrike, os outros
# módulos já terminaram.
MODULES = (("http", http.scan, 45), ("tls", tls.scan, 50), ("ports", ports.scan, 95))


class _Cancelled(Exception):
    """O usuário cancelou o scan ou outro worker assumiu."""


async def recover_stale() -> None:
    """Devolve à fila os scans de um worker que morreu. Na segunda vez, desiste."""
    limit = func.now() - STALE_AFTER
    stale = (Scan.status == "running", Scan.heartbeat_at < limit)
    async with session_factory()() as db, db.begin():
        await db.execute(
            update(Scan)
            .where(*stale, Scan.cancel_requested)
            .values(status="cancelled", finished_at=func.now(), current_step="Cancelado")
        )
        await db.execute(
            update(Scan)
            .where(*stale, Scan.attempts >= MAX_ATTEMPTS)
            .values(
                status="failed",
                finished_at=func.now(),
                current_step="Interrompido",
                error="A verificação foi interrompida duas vezes. Veja os logs do openstrike-worker.",
            )
        )
        await db.execute(
            update(Scan).where(*stale).values(status="queued", progress=0, current_step="Na fila novamente")
        )


async def claim() -> tuple[uuid.UUID, int] | None:
    async with session_factory()() as db, db.begin():
        scan = await db.scalar(
            select(Scan)
            .where(Scan.status == "queued")
            .order_by(Scan.queued_at)
            .limit(1)
            .with_for_update(skip_locked=True)
        )
        if scan is None:
            return None
        now = datetime.now(UTC)
        scan.status = "running"
        scan.attempts += 1
        scan.started_at = now
        scan.heartbeat_at = now
        scan.current_step = "Iniciando"
        return scan.id, scan.attempts


async def _update(scan_id: uuid.UUID, attempt: int, **values: object) -> bool:
    """Grava só se esta execução ainda for a dona do scan e ninguém pediu cancelamento."""
    async with session_factory()() as db, db.begin():
        cancel_requested = await db.scalar(
            update(Scan)
            .where(Scan.id == scan_id, Scan.attempts == attempt, Scan.status == "running")
            .values(heartbeat_at=func.now(), **values)
            .returning(Scan.cancel_requested)
        )
    return cancel_requested is False


async def _heartbeat(scan_id: uuid.UUID, attempt: int) -> None:
    while True:
        await asyncio.sleep(HEARTBEAT_SECONDS)
        if not await _update(scan_id, attempt):
            raise _Cancelled


async def _execute(scan_id: uuid.UUID, attempt: int) -> list[ModuleResult]:
    async with session_factory()() as db:
        scan = await db.get_one(Scan, scan_id, options=[joinedload(Scan.target)])
        networks = [ipaddress.ip_network(str(c)) for c in await db.scalars(select(AllowedNetwork.cidr))]
        # A identidade destes achados termina na porta, como em "ports.database:3306".
        seen = await db.scalars(
            select(Finding.fingerprint).where(
                Finding.target_id == scan.target_id, Finding.fingerprint.like("ports.%:%")
            )
        )
        known_ports = {int(f.rpartition(":")[2]) for f in seen}
        # Da ocorrência mais antiga para a mais nova, para valer a última.
        rows = await db.execute(
            select(Finding.fingerprint, FindingOccurrence.evidence)
            .join(FindingOccurrence, FindingOccurrence.finding_id == Finding.id)
            .join(Scan, Scan.id == FindingOccurrence.scan_id)
            .where(Finding.target_id == scan.target_id, Finding.check_id == cves.CHECK)
            .order_by(Scan.queued_at)
        )
        known_cves = {key: cves.locations(evidence) for key, evidence in rows}
    target = scan.target
    if not target.is_active:
        return [ModuleResult("http", "failed", ["O alvo foi desativado antes da verificação."])]
    prefix = f"{url_host(target.host)}:"
    seen_at = [place for places in known_cves.values() for place in places]
    known_ports |= {int(place.removeprefix(prefix)) for place in seen_at if place.startswith(prefix)}
    extra_ca = get_settings().extra_ca_file
    context = ScanContext(
        host=target.host,
        http_port=target.http_port,
        https_port=target.https_port,
        path=target.path,
        include_subdomains=target.include_subdomains,
        profile=scan.profile,
        guard=NetGuard(networks),
        extra_ca_file=str(extra_ca) if extra_ca else None,
        expected_ports=None if target.expected_ports is None else frozenset(target.expected_ports),
        known_ports=frozenset(known_ports),
        known_cves=known_cves,
    )
    context = replace(context, cdn=await cdn.from_dns(context.guard, context.host))
    modules = [m for m in MODULES if m[0] != "ports" or context.full or context.light]
    total = sum(weight for _, _, weight in modules)
    results = []
    done = 0
    for name, run, weight in modules:
        share = 95 * weight // total

        async def report(fraction: float, step: str, base: int = done, share: int = share) -> None:
            if not await _update(scan_id, attempt, progress=base + int(share * fraction), current_step=step):
                raise _Cancelled

        try:
            results.append(await run(context, report))
        except _Cancelled:
            raise
        except Exception:
            # Um defeito em um módulo não pode esconder o resultado do outro.
            log.exception("Falha inesperada no módulo %s do scan %s", name, scan_id)
            results.append(ModuleResult(name, "failed", ["Erro interno neste módulo. O detalhe está no log."]))
        # Os cabeçalhos do site mostram um CDN que o DNS não mostra. As portas, que vêm depois, precisam saber.
        context = replace(context, cdn=context.cdn or results[-1].cdn)
        results[-1].cdn = context.cdn
        done += share
    if any(r.status in ("completed", "partial") for r in results):
        if not await _update(scan_id, attempt, progress=95, current_step="Procurando falhas conhecidas (CVE)"):
            raise _Cancelled
        try:
            results.append(await cves.check(context, results))
        except Exception:
            log.exception("Falha inesperada na busca de CVE do scan %s", scan_id)
            results.append(ModuleResult("cves", "failed", ["Erro interno neste módulo. O detalhe está no log."]))
    return results


async def _time_limit(scan_id: uuid.UUID) -> int:
    async with session_factory()() as db:
        return SCAN_TIMEOUT[(await db.get_one(Scan, scan_id)).profile]


async def run_scan(scan_id: uuid.UUID, attempt: int) -> None:
    work = asyncio.create_task(_execute(scan_id, attempt))
    pulse = asyncio.create_task(_heartbeat(scan_id, attempt))
    try:
        limit = await _time_limit(scan_id)
        await asyncio.wait({work, pulse}, timeout=limit, return_when=asyncio.FIRST_COMPLETED)
        if pulse.done():
            pulse.result()  # propaga cancelamento ou falha de banco
        if not work.done():
            await _finish(
                scan_id, attempt, "failed", "Tempo esgotado", f"A verificação passou de {limit // 60} minutos."
            )
            return
        results = work.result()
        async with session_factory()() as db, db.begin():
            scan = await db.scalar(
                select(Scan)
                .where(Scan.id == scan_id, Scan.attempts == attempt, Scan.status == "running")
                .with_for_update()
            )
            if scan is None:
                return
            if scan.cancel_requested:
                raise _Cancelled
            await save_results(db, scan, results)
        log.info("Scan %s terminou", scan_id)
    except _Cancelled:
        await _finish(scan_id, attempt, "cancelled", "Cancelado")
    except asyncio.CancelledError:
        # O serviço está parando: devolve o scan à fila sem gastar a tentativa.
        await _requeue(scan_id, attempt)
        raise
    except Exception:
        log.exception("Falha ao executar o scan %s", scan_id)
        await _finish(scan_id, attempt, "failed", "Erro interno", "Erro interno. O detalhe está no log do worker.")
    finally:
        for task in (work, pulse):
            task.cancel()
        await asyncio.gather(work, pulse, return_exceptions=True)


async def _finish(scan_id: uuid.UUID, attempt: int, status: str, step: str, error: str | None = None) -> None:
    async with session_factory()() as db, db.begin():
        await db.execute(
            update(Scan)
            .where(Scan.id == scan_id, Scan.attempts == attempt, Scan.status == "running")
            .values(status=status, current_step=step, error=error, finished_at=func.now())
        )


async def _requeue(scan_id: uuid.UUID, attempt: int) -> None:
    async with session_factory()() as db, db.begin():
        await db.execute(
            update(Scan)
            .where(Scan.id == scan_id, Scan.attempts == attempt, Scan.status == "running")
            .values(status="queued", attempts=attempt - 1, progress=0, current_step="Na fila novamente")
        )


async def _maintenance() -> None:
    """Scans parados e sessões vencidas. Uma queda do banco é passageira e não derruba o worker."""
    while True:
        try:
            await recover_stale()
            await analysis.recover_stale()
            async with session_factory()() as db, db.begin():
                await db.execute(UserSession.__table__.delete().where(UserSession.expires_at < func.now()))
        except Exception:
            log.exception("Falha na manutenção; nova tentativa em 15 segundos")
        await asyncio.sleep(15)


async def run_forever(stop: asyncio.Event) -> None:
    limit = get_settings().worker_concurrency
    running: set[asyncio.Task[None]] = set()
    background = [asyncio.create_task(_maintenance())]
    background += [asyncio.create_task(analysis.consume()) for _ in range(analysis.CONSUMERS)]
    log.info("Worker pronto, até %s scans ao mesmo tempo", limit)
    try:
        while not stop.is_set():
            claimed = None
            if len(running) < limit:
                try:
                    claimed = await claim()
                except Exception:
                    log.exception("Falha ao ler a fila")
                    await asyncio.sleep(5)
            if claimed:
                task = asyncio.create_task(run_scan(*claimed))
                running.add(task)
                task.add_done_callback(running.discard)
            else:
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(stop.wait(), POLL_SECONDS)
    finally:
        for task in (*running, *background):
            task.cancel()
        await asyncio.gather(*running, *background, return_exceptions=True)
        await engine().dispose()


async def _main() -> None:
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for name in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(name, stop.set)
    await run_forever(stop)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    asyncio.run(_main())


if __name__ == "__main__":
    main()
