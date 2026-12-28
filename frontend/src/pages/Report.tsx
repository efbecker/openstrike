import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { CircleAlert, CircleCheck, CircleMinus, Cloud, ShieldAlert } from 'lucide-react'
import { useEffect, useState } from 'react'
import { useParams } from 'react-router'
import { api, type Report, type Scan, type ScanModule, type Severity } from '../api'
import { AnalysisPanel } from '../components/AnalysisPanel'
import { DownloadReport } from '../components/DownloadReport'
import { FindingCard } from '../components/FindingCard'
import { Button, ButtonLink, Empty, ErrorText, Loading, PageTitle, Panel, Score, SeverityBadge } from '../components/ui'
import { cdnText, formatDate, formatDuration, interferenceText, moduleLabel, moduleStatusLabel, profileLabel, SEVERITIES, scoreTone, severityLabel } from '../labels'
import { useUser } from '../session'

const isAnalyzing = (report: Report) => report.analysis?.status === 'queued' || report.analysis?.status === 'running'
const isActive = (scan: Scan) => scan.status === 'queued' || scan.status === 'running'

export function ReportPage() {
  const { id = '' } = useParams()
  const { data: report, error } = useQuery({
    queryKey: ['scan', id],
    queryFn: () => api<Report>(`/scans/${id}`),
    // Reserva para quando um proxy no caminho segura o progresso ao vivo.
    refetchInterval: ({ state: { data } }) => (!data ? false : isActive(data) ? 5_000 : isAnalyzing(data) ? 3_000 : false),
  })
  if (error && !report) return <ErrorText error={error} />
  if (!report) return <Loading />
  const duration = formatDuration(report.started_at, report.finished_at)
  const again = <ButtonLink variant="secondary" to={`/verificacoes/nova?alvo=${report.target.id}`}>Verificar de novo</ButtonLink>
  return (
    <>
      <PageTitle title={report.target.name} action={!isActive(report) && again}>
        {report.target.address !== report.target.name && `${report.target.address}, `}perfil {profileLabel[report.profile]},{' '}
        {formatDate(report.queued_at)}
        {report.requested_by && `, por ${report.requested_by.name}`}
        {duration && `. Durou ${duration}`}
      </PageTitle>
      {!isActive(report) && report.interference.length > 0 && <Interference signs={report.interference} />}
      {!isActive(report) && report.cdn && <CdnNotice cdn={report.cdn} />}
      {isActive(report) ? (
        <LiveProgress report={report} />
      ) : report.status === 'completed' ? (
        <Results report={report} />
      ) : (
        <Panel>
          <Empty title={report.status === 'failed' ? 'Não foi possível verificar este alvo' : 'Verificação cancelada'}>
            {report.error ?? 'Nenhum resultado foi gravado.'}
          </Empty>
        </Panel>
      )}
    </>
  )
}

function Interference({ signs }: { signs: string[] }) {
  return (
    <section aria-label="Aviso de firewall" className="mb-6 flex gap-3 rounded-xl border border-medium/40 bg-medium-tint p-5">
      <ShieldAlert className="mt-0.5 size-6 shrink-0 text-medium" aria-hidden />
      <div className="min-w-0">
        <h2 className="font-bold">{interferenceText.title}</h2>
        <p className="mt-1">{interferenceText.body}</p>
        <p className="mt-2 font-semibold">{interferenceText.action}</p>
        <p className="mt-3 text-sm font-semibold">O que indicou isso:</p>
        <ul className="mt-1 list-disc space-y-1 pl-5 text-sm break-words">
          {signs.map((sign) => (
            <li key={sign}>{sign}</li>
          ))}
        </ul>
      </div>
    </section>
  )
}

function CdnNotice({ cdn }: { cdn: NonNullable<Report['cdn']> }) {
  const text = cdnText(cdn.name)
  return (
    <section aria-label="Aviso de CDN" className="mb-6 flex gap-3 rounded-xl border border-low/30 bg-low-tint p-5">
      <Cloud className="mt-0.5 size-6 shrink-0 text-low" aria-hidden />
      <div className="min-w-0">
        <h2 className="font-bold">{text.title}</h2>
        <p className="mt-1">{text.body}</p>
        <p className="mt-2 font-semibold">{text.action}</p>
        <p className="mt-3 text-sm break-words">Como sabemos: {cdn.evidence}.</p>
      </div>
    </section>
  )
}

function LiveProgress({ report }: { report: Report }) {
  const user = useUser()
  const client = useQueryClient()
  const [waiting, setWaiting] = useState(false)
  const cancel = useMutation({ mutationFn: () => api(`/scans/${report.id}/cancel`, 'POST') })

  useEffect(() => {
    const source = new EventSource(`/api/scans/${report.id}/events`)
    source.onmessage = (event) => {
      const update = JSON.parse(event.data) as Pick<Scan, 'status' | 'progress' | 'current_step'>
      if (update.status === 'queued' || update.status === 'running') {
        client.setQueryData<Report>(['scan', report.id], (old) => old && { ...old, ...update })
      } else {
        source.close()
        client.invalidateQueries({ queryKey: ['scan', report.id] })
        client.invalidateQueries({ queryKey: ['dashboard'] })
      }
    }
    return () => source.close()
  }, [client, report.id])

  const queued = report.status === 'queued'
  useEffect(() => {
    setWaiting(false)
    if (!queued) return
    const timer = setTimeout(() => setWaiting(true), 20_000)
    return () => clearTimeout(timer)
  }, [queued])

  const mayCancel = user.role === 'admin' || user.id === report.requested_by?.id
  return (
    <Panel className="mx-auto max-w-2xl">
      <div className="mb-3 flex items-baseline justify-between gap-4">
        <p className="text-lg font-bold" aria-live="polite">
          {report.current_step}
        </p>
        <p className="font-semibold tabular-nums">{report.progress}%</p>
      </div>
      <div role="progressbar" aria-label="Progresso" aria-valuenow={report.progress} aria-valuemin={0} aria-valuemax={100} className="h-2.5 overflow-hidden rounded-full bg-brand-tint">
        <div className="h-full rounded-full bg-brand transition-[width] duration-500" style={{ width: `${report.progress}%` }} />
      </div>
      <p className="mt-4 text-soft">
        {waiting
          ? 'A fila está demorando. Se isso continuar, peça a um administrador para conferir o serviço openstrike-worker.'
          : 'Você pode sair desta página. A verificação continua no servidor.'}
      </p>
      <div className="mt-5 space-y-3">
        <ErrorText error={cancel.error} />
        {mayCancel && (
          <Button variant="secondary" disabled={cancel.isPending || cancel.isSuccess} onClick={() => cancel.mutate()}>
            {cancel.isSuccess ? 'Cancelando…' : 'Cancelar verificação'}
          </Button>
        )}
      </div>
    </Panel>
  )
}

function Results({ report }: { report: Report }) {
  const [filter, setFilter] = useState<Severity | null>(null)
  // Um objeto novo a cada clique, para o mesmo achado poder ser aberto de novo.
  const [shown, setShown] = useState<{ id: string } | null>(null)
  const groups = SEVERITIES.map((severity) => ({ severity, items: report.findings.filter((f) => f.severity === severity) }))
  const incomplete = report.modules.some((m) => m.status === 'partial' || m.status === 'failed')
  const unreliable = report.interference.length > 0
  const change = report.score !== null && report.previous_score !== null ? report.score - report.previous_score : null
  return (
    <div className="grid items-start gap-6 lg:grid-cols-[18rem_1fr]">
      <aside className="space-y-5 lg:sticky lg:top-6">
        <Panel>
          <h2 className="font-bold">Score</h2>
          <p className="mt-3">
            <Score value={report.score} size="lg" />
          </p>
          {report.score !== null && <p className="mt-2 font-semibold">{incomplete ? 'Resultado parcial' : scoreTone(report.score).label}</p>}
          {unreliable && <p className="mt-2 font-semibold">Resultado não confiável</p>}
          {incomplete && !unreliable && <p className="mt-1 text-sm text-soft">Parte da verificação não terminou, então o score real pode ser menor.</p>}
          {change !== null && (
            <p className="mt-1 text-sm text-soft">
              {change === 0 ? 'Igual à verificação anterior.' : `${Math.abs(change)} ${Math.abs(change) === 1 ? 'ponto' : 'pontos'} ${change > 0 ? 'a mais' : 'a menos'} que na anterior.`}
            </p>
          )}
        </Panel>
        <DownloadReport report={report} />
        <Panel>
          <h2 className="mb-3 font-bold">O que foi verificado</h2>
          <ul className="space-y-4">
            {report.modules.map((m) => (
              <ModuleSummary key={m.module} module={m} />
            ))}
          </ul>
        </Panel>
      </aside>
      <div className="min-w-0">
        <AnalysisPanel
          report={report}
          onShow={(id) => {
            setFilter(null)
            setShown({ id })
          }}
        />
        {report.findings.length === 0 ? (
          <Panel>
            <Empty title="Nenhum problema encontrado">
              {unreliable ? 'Mas o resultado não é confiável. Veja o aviso acima.' : incomplete ? 'Mas parte da verificação não terminou. Veja os detalhes ao lado e tente de novo.' : 'As checagens deste perfil passaram. Verifique de novo depois de mudanças no servidor.'}
            </Empty>
          </Panel>
        ) : (
          <>
            <div role="group" aria-label="Filtrar por severidade" className="mb-5 flex flex-wrap gap-2">
              <FilterButton active={filter === null} onClick={() => setFilter(null)}>
                Todos ({report.findings.length})
              </FilterButton>
              {groups.map(
                ({ severity, items }) =>
                  items.length > 0 && (
                    <FilterButton key={severity} active={filter === severity} onClick={() => setFilter(severity)}>
                      {severityLabel[severity]} ({items.length})
                    </FilterButton>
                  ),
              )}
            </div>
            <div className="space-y-7">
              {groups.map(
                ({ severity, items }) =>
                  items.length > 0 &&
                  (filter === null || filter === severity) && (
                    <section key={severity} aria-label={`Severidade ${severityLabel[severity]}`}>
                      <h2 className="mb-2.5">
                        <SeverityBadge severity={severity} />
                      </h2>
                      <div className="space-y-3">
                        {items.map((f) => (
                          <FindingCard key={f.occurrence_id} finding={f} review={report.analysis?.result?.findings[f.occurrence_id]} shown={shown?.id === f.occurrence_id ? shown : null} scanId={report.id} startOpen={f.occurrence_id === report.findings[0]?.occurrence_id} />
                        ))}
                      </div>
                    </section>
                  ),
              )}
            </div>
          </>
        )}
      </div>
    </div>
  )
}

function FilterButton({ active, ...props }: { active: boolean; onClick: () => void; children: React.ReactNode }) {
  return (
    <button
      type="button"
      aria-pressed={active}
      {...props}
      className={`min-h-9 rounded-lg border px-3 text-sm font-semibold ${active ? 'border-brand bg-brand text-white' : 'border-line bg-white hover:border-soft/50'}`}
    />
  )
}

function ModuleSummary({ module }: { module: ScanModule }) {
  const Icon = { completed: CircleCheck, partial: CircleAlert, failed: CircleAlert, skipped: CircleMinus }[module.status]
  const color = { completed: 'text-good', partial: 'text-medium', failed: 'text-critical', skipped: 'text-soft' }[module.status]
  return (
    <li>
      <p className="font-semibold">{moduleLabel[module.module]}</p>
      <p className={`mt-0.5 flex items-center gap-1.5 text-sm font-semibold ${color}`}>
        <Icon className="size-4" aria-hidden />
        {moduleStatusLabel[module.status]}
      </p>
      {module.notes.map((note) => (
        <p key={note} className="mt-1 text-sm break-words text-soft">
          {note}
        </p>
      ))}
      {module.facts.length > 0 && (
        <details className="mt-1.5 text-sm">
          <summary className="font-semibold text-brand">Ver dados coletados</summary>
          <dl className="mt-2 space-y-2">
            {module.facts.map((fact) => (
              <div key={fact.label}>
                <dt className="text-soft">{fact.label}</dt>
                <dd className="break-words">{fact.value}</dd>
              </div>
            ))}
          </dl>
        </details>
      )}
    </li>
  )
}
