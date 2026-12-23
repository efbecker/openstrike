import { useMutation, useQueryClient } from '@tanstack/react-query'
import { LoaderCircle, Sparkles } from 'lucide-react'
import { api, type Report } from '../api'
import { formatDate } from '../labels'
import { Button, ErrorText, Panel } from './ui'

/** Tudo o que veio da IA fica neste quadro ou no bloco "Análise do Claude" de cada achado. */
export function AnalysisPanel({ report, onShow }: { report: Report; onShow: (occurrenceId: string) => void }) {
  const client = useQueryClient()
  const request = useMutation({
    mutationFn: () => api(`/scans/${report.id}/analysis`, 'POST'),
    onSettled: () => client.invalidateQueries({ queryKey: ['scan', report.id] }),
  })
  const { analysis } = report
  const working = analysis?.status === 'queued' || analysis?.status === 'running'
  const result = analysis?.result
  if (report.findings.length === 0 || (!analysis && !report.ai_available)) return null
  const titles = new Map(report.findings.map((f) => [f.occurrence_id, f.title]))
  const links = (ids: string[]) => (
    <span className="mt-1 flex flex-col items-start gap-0.5 text-sm">
      {ids.map((id) => (
        <button key={id} type="button" onClick={() => onShow(id)} className="text-left font-semibold text-brand hover:underline">
          {titles.get(id)}
        </button>
      ))}
    </span>
  )
  return (
    <Panel className="mb-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="flex items-center gap-2 text-lg font-bold">
          <Sparkles className="size-5 text-brand" aria-hidden />
          Análise do Claude
        </h2>
        {report.ai_available && !working && (
          <Button variant={analysis ? 'quiet' : 'primary'} disabled={request.isPending} onClick={() => request.mutate()}>
            {analysis?.status === 'failed' ? 'Tentar de novo' : analysis ? 'Refazer análise' : 'Analisar com o Claude'}
          </Button>
        )}
      </div>
      <div className="mt-3 space-y-5">
        <ErrorText error={request.error ?? (analysis?.status === 'failed' && analysis.error ? new Error(analysis.error) : null)} />
        {working && (
          <p role="status" className="flex items-center gap-2 text-soft">
            <LoaderCircle className="size-4 animate-spin" aria-hidden />
            O Claude está lendo os achados. Isso pode levar alguns minutos, e o relatório abaixo já está completo.
          </p>
        )}
        {!analysis && <p className="max-w-prose text-soft">Peça um resumo, a ordem do que corrigir primeiro e os passos para cada achado.</p>}
        {result && (
          <>
            <p className="max-w-[70ch] leading-relaxed whitespace-pre-line">{result.summary}</p>
            {result.priorities.length > 0 && (
              <section>
                <h3 className="mb-2 font-bold">O que fazer primeiro</h3>
                <ol className="max-w-[70ch] list-decimal space-y-3 pl-5 marker:font-bold marker:text-brand">
                  {result.priorities.map((item, index) => (
                    <li key={index}>
                      <strong>{item.action}</strong>
                      <span className="block">{item.reason}</span>
                      {links(item.occurrence_ids)}
                    </li>
                  ))}
                </ol>
              </section>
            )}
            {result.risk_chains.length > 0 && (
              <section>
                <h3 className="mb-2 font-bold">Riscos que se somam</h3>
                <ul className="max-w-[70ch] space-y-3">
                  {result.risk_chains.map((item, index) => (
                    <li key={index}>
                      <strong>{item.title}</strong>
                      <span className="block">{item.explanation}</span>
                      {links(item.occurrence_ids)}
                    </li>
                  ))}
                </ul>
              </section>
            )}
            <p className="border-t border-line pt-3 text-sm text-soft">
              Escrito por IA ({analysis.model}
              {analysis.finished_at && `, ${formatDate(analysis.finished_at)}`}
              {analysis.input_tokens !== null &&
                analysis.output_tokens !== null &&
                `, ${(analysis.input_tokens + analysis.output_tokens).toLocaleString('pt-BR')} tokens`}
              ). Confira antes de aplicar. O score e a severidade vêm só dos scanners.
            </p>
          </>
        )}
      </div>
    </Panel>
  )
}
