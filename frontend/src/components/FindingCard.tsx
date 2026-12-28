import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ChevronDown, Sparkles } from 'lucide-react'
import { type FormEvent, useEffect, useId, useRef, useState } from 'react'
import { api, type Cve, type FindingReview, type Feedback, type Finding, type FindingEvent, type FindingStatus, type Verdict } from '../api'
import { assessmentLabel, cveCertainty, cveScore, cveUrl, formatDate, statusLabel, verdictLabel } from '../labels'
import { CodeTabs } from './CodeTabs'
import { Button, ErrorText, Field } from './ui'

interface Props {
  finding: Finding
  review?: FindingReview
  /** Muda quando alguém clica neste achado na análise: abre o cartão e rola até ele. */
  shown: object | null
  scanId: string
  startOpen: boolean
}

export function FindingCard({ finding, review, shown, scanId, startOpen }: Props) {
  const [open, setOpen] = useState(startOpen)
  const card = useRef<HTMLElement>(null)
  useEffect(() => {
    if (!shown) return
    setOpen(true)
    card.current?.scrollIntoView({ block: 'start' })
  }, [shown])
  const panel = useId()
  const done = finding.status === 'resolved' || finding.status === 'accepted'
  return (
    <article ref={card} className="scroll-mt-6 rounded-xl border border-line bg-white">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2 px-4 py-3 sm:px-5">
        <h3 className="min-w-0 flex-1 basis-60">
          <button type="button" aria-expanded={open} aria-controls={panel} onClick={() => setOpen(!open)} className="flex w-full items-center gap-2.5 py-1 text-left">
            <ChevronDown className={`size-4.5 shrink-0 text-soft transition-transform ${open ? '' : '-rotate-90'}`} aria-hidden />
            <span className={`min-w-0 font-semibold break-words ${done ? 'text-soft' : ''}`}>{finding.title}</span>
            {finding.is_new && <span className="shrink-0 rounded bg-brand-tint px-1.5 py-0.5 text-xs font-bold text-brand-dark">Novo</span>}
          </button>
        </h3>
        <StatusControl finding={finding} scanId={scanId} />
      </div>
      {open && (
        <div id={panel} className="space-y-6 border-t border-line px-4 py-5 sm:px-5">
          <Block title="O que encontramos">
            <p>{finding.description}</p>
            <details className="mt-2">
              <summary className="text-sm font-semibold text-brand">Ver evidência técnica</summary>
              <dl className="mt-2 divide-y divide-line rounded-lg bg-page px-3.5 text-sm">
                {finding.evidence.map((item, index) => (
                  <div key={index} className="gap-4 py-2 sm:flex">
                    <dt className="shrink-0 text-soft sm:w-52">{item.label}</dt>
                    <dd className="min-w-0 font-mono text-[0.8125rem] break-words">{item.value}</dd>
                  </div>
                ))}
              </dl>
            </details>
          </Block>
          {finding.cves.length > 0 && (
            <Block title="CVEs relacionados">
              <CveList items={finding.cves} />
            </Block>
          )}
          <Block title="Por que isso importa">
            <p>{finding.why}</p>
          </Block>
          <Block title="Como corrigir">
            <p>{finding.recommendation}</p>
            {finding.fixes.length > 0 && <CodeTabs items={finding.fixes} />}
          </Block>
          {finding.references.length > 0 && (
            <p className="flex flex-wrap gap-x-4 text-sm text-soft">
              Referências:
              {finding.references.map((item) => (
                <a key={item.url} href={item.url} target="_blank" rel="noreferrer" className="font-semibold text-brand">
                  {item.label}
                </a>
              ))}
            </p>
          )}
          {review && <Review review={review} />}
          <FeedbackBar finding={finding} scanId={scanId} />
          <History findingId={finding.id} firstSeen={finding.first_seen_at} />
        </div>
      )}
    </article>
  )
}

function Block({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section>
      <h4 className="mb-1 font-bold">{title}</h4>
      <div className="max-w-[70ch] leading-relaxed">{children}</div>
    </section>
  )
}

function CveList({ items }: { items: Cve[] }) {
  return (
    <ul className="divide-y divide-line text-sm">
      {items.map((cve) => (
        <li key={cve.id} className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2">
          <a href={cveUrl(cve)} target="_blank" rel="noreferrer" className="font-mono font-semibold text-brand">
            {cve.id}
          </a>
          <span className={cve.confirmed ? 'font-semibold' : 'text-soft'}>{cveCertainty(cve)}</span>
          {cveScore(cve) && <span className="text-soft">{cveScore(cve)}</span>}
          {cve.exploited && <span className="rounded bg-critical-tint px-1.5 py-0.5 text-xs font-bold text-critical">Usada em ataques reais</span>}
        </li>
      ))}
    </ul>
  )
}

const assessmentTone = { confirmed: 'text-ink', needs_review: 'text-medium', likely_false_positive: 'text-medium' }

function Review({ review }: { review: FindingReview }) {
  return (
    <section className="space-y-3 rounded-lg border border-brand/25 bg-brand-tint/50 p-4">
      <h4 className="flex items-center gap-2 font-bold text-brand-dark">
        <Sparkles className="size-4" aria-hidden />
        Análise do Claude
      </h4>
      <p className="max-w-[70ch] leading-relaxed">
        <strong className={assessmentTone[review.assessment]}>{assessmentLabel[review.assessment]}.</strong> {review.assessment_reason}
      </p>
      <p className="max-w-[70ch] leading-relaxed whitespace-pre-line">{review.diagnosis}</p>
      {review.steps.length > 0 && (
        <ol className="max-w-[70ch] list-decimal space-y-1.5 pl-5 leading-relaxed">
          {review.steps.map((step, index) => (
            <li key={index}>{step}</li>
          ))}
        </ol>
      )}
      {review.snippets.length > 0 && <CodeTabs items={review.snippets} />}
    </section>
  )
}

function StatusControl({ finding, scanId }: { finding: Finding; scanId: string }) {
  const client = useQueryClient()
  const [accepting, setAccepting] = useState(false)
  const [note, setNote] = useState('')
  const change = useMutation({
    mutationFn: (body: { status: FindingStatus; note?: string }) => api(`/findings/${finding.id}`, 'PATCH', body),
    onSuccess: () => {
      setAccepting(false)
      setNote('')
      client.invalidateQueries({ queryKey: ['finding-events', finding.id] })
      client.invalidateQueries({ queryKey: ['dashboard'] })
      return client.invalidateQueries({ queryKey: ['scan', scanId] })
    },
  })
  const submit = (event: FormEvent) => {
    event.preventDefault()
    change.mutate({ status: 'accepted', note })
  }
  return (
    <>
      <select
        aria-label={`Status de ${finding.title}`}
        value={accepting ? 'accepted' : finding.status}
        disabled={change.isPending}
        onChange={(event) => {
          const status = event.target.value as FindingStatus
          setAccepting(status === 'accepted')
          if (status !== 'accepted' && status !== finding.status) change.mutate({ status })
        }}
        className="min-h-9 rounded-lg border border-line bg-white px-2.5 text-sm font-semibold"
      >
        {Object.entries(statusLabel).map(([value, label]) => (
          <option key={value} value={value}>
            {label}
          </option>
        ))}
      </select>
      {accepting && finding.status !== 'accepted' && (
        <form onSubmit={submit} className="flex w-full flex-wrap items-end gap-3 rounded-lg bg-page p-3.5">
          <div className="min-w-0 flex-1 basis-64">
            <Field label="Por que o risco foi aceito?" required maxLength={2000} autoFocus value={note} onChange={(e) => setNote(e.target.value)} />
          </div>
          <Button type="submit" disabled={change.isPending || !note.trim()}>
            Aceitar risco
          </Button>
          <Button variant="secondary" onClick={() => setAccepting(false)}>
            Voltar
          </Button>
        </form>
      )}
      {change.error && (
        <div className="w-full">
          <ErrorText error={change.error} />
        </div>
      )}
    </>
  )
}

function FeedbackBar({ finding, scanId }: { finding: Finding; scanId: string }) {
  const client = useQueryClient()
  const mine = finding.my_feedback
  const [comment, setComment] = useState(mine?.comment ?? '')
  const refresh = () => client.invalidateQueries({ queryKey: ['scan', scanId] })
  const path = `/occurrences/${finding.occurrence_id}/feedback`
  const save = useMutation({ mutationFn: (body: Feedback) => api(path, 'PUT', body), onSuccess: refresh })
  const clear = useMutation({ mutationFn: () => api(path, 'DELETE'), onSuccess: refresh })
  const busy = save.isPending || clear.isPending
  return (
    <section className="rounded-lg bg-page p-4">
      <h4 className="font-bold">Esta análise ajudou?</h4>
      <p className="mb-3 text-sm text-soft">A avaliação da equipe fica guardada e serve de exemplo para as próximas análises do Claude.</p>
      <div className="flex flex-wrap gap-2">
        {(Object.keys(verdictLabel) as Verdict[]).map((verdict) => {
          const active = mine?.verdict === verdict
          const count = finding.feedback_counts[verdict] ?? 0
          return (
            <button
              key={verdict}
              type="button"
              aria-pressed={active}
              disabled={busy}
              onClick={() => (active ? clear.mutate() : save.mutate({ verdict, comment }))}
              className={`min-h-9 rounded-lg border px-3 text-sm font-semibold ${active ? 'border-brand bg-brand text-white' : 'border-line bg-white hover:border-soft/50'}`}
            >
              {verdictLabel[verdict]}
              {count > 0 && ` (${count})`}
            </button>
          )
        })}
      </div>
      {mine && mine.verdict !== 'useful' && (
        <form
          onSubmit={(event) => {
            event.preventDefault()
            save.mutate({ verdict: mine.verdict, comment })
          }}
          className="mt-3 flex flex-wrap items-end gap-3"
        >
          <div className="min-w-0 flex-1 basis-64">
            <Field label="O que estava errado? (opcional)" maxLength={2000} value={comment} onChange={(e) => setComment(e.target.value)} />
          </div>
          <Button type="submit" variant="secondary" disabled={busy || comment.trim() === mine.comment}>
            {mine.comment && comment.trim() === mine.comment ? 'Comentário salvo' : 'Salvar comentário'}
          </Button>
        </form>
      )}
      <div className="mt-3 empty:hidden">
        <ErrorText error={save.error ?? clear.error} />
      </div>
    </section>
  )
}

function History({ findingId, firstSeen }: { findingId: string; firstSeen: string }) {
  const { data } = useQuery({ queryKey: ['finding-events', findingId], queryFn: () => api<FindingEvent[]>(`/findings/${findingId}/events`) })
  return (
    <section className="text-sm text-soft">
      <p>Visto pela primeira vez em {formatDate(firstSeen)}.</p>
      {data && data.length > 0 && (
        <ul className="mt-1 space-y-1">
          {data.map((event) => (
            <li key={event.id}>
              {formatDate(event.created_at)}: {event.user?.name ?? 'OpenStrike'} mudou de {statusLabel[event.from_status]} para{' '}
              {statusLabel[event.to_status]}.{event.note && ` ${event.note}`}
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}
