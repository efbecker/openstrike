import { Link } from 'react-router'
import type { Comparison, Report } from '../api'
import { comparedNote, comparisonGroups, formatDate, profileLabel, scoreChange } from '../labels'
import { Panel, SeverityBadge } from './ui'

const toneClass: Record<string, string> = { bad: 'text-critical', good: 'text-good', plain: 'text-ink' }

export function ComparisonPanel({ report, comparison, onShow }: { report: Report; comparison: Comparison; onShow: (occurrenceId: string) => void }) {
  const comparable = comparison.reasons.length === 0
  const groups = comparisonGroups(comparison)
  return (
    <Panel className="mb-6">
      <h2 className="text-lg font-bold">Comparação com a verificação anterior</h2>
      {comparable && comparison.previous_score !== null && report.score !== null && <ScoreChange before={comparison.previous_score} now={report.score} />}
      <p className="mt-1 text-sm text-soft">
        Anterior:{' '}
        <Link to={`/verificacoes/${comparison.previous_id}`} className="font-semibold text-brand hover:underline">
          {formatDate(comparison.previous_at)}
        </Link>
        , perfil {profileLabel[comparison.previous_profile]}.
      </p>
      {!comparable && (
        <div className="mt-3 max-w-[70ch]">
          <p className="font-semibold">As duas verificações não são comparáveis, então não mostramos a variação.</p>
          <ul className="mt-1 list-disc space-y-1 pl-5">
            {comparison.reasons.map((reason) => (
              <li key={reason}>{reason}</li>
            ))}
          </ul>
        </div>
      )}
      {comparable && groups.length === 0 && <p className="mt-3">Nenhum problema nas duas verificações.</p>}
      <div className="mt-4 space-y-4 empty:hidden">
        {groups.map((group) => (
          <details key={group.key} open={group.key !== 'same'}>
            <summary className={`font-bold ${toneClass[group.tone]}`}>
              {group.title} ({group.items.length})
            </summary>
            {group.hint && <p className="mt-1 max-w-[70ch] text-sm text-soft">{group.hint}</p>}
            <ul className="mt-1.5 divide-y divide-line">
              {group.items.map((item, index) => {
                const { occurrence_id: id } = item
                const note = comparedNote(item)
                return (
                  <li key={id ?? index} className="flex items-center justify-between gap-3 py-2">
                    <span className="min-w-0 break-words">
                      {id ? (
                        <button type="button" onClick={() => onShow(id)} className="text-left font-semibold text-brand hover:underline">
                          {item.title}
                        </button>
                      ) : (
                        item.title
                      )}
                      {note && <span className="block text-sm text-soft">{note}</span>}
                    </span>
                    <SeverityBadge severity={item.severity} />
                  </li>
                )
              })}
            </ul>
          </details>
        ))}
      </div>
    </Panel>
  )
}

function ScoreChange({ before, now }: { before: number; now: number }) {
  const change = scoreChange(before, now)
  return (
    <p className="mt-2 text-3xl font-bold tabular-nums">
      <span className="sr-only">Score: </span>
      {before} <span aria-label="para">→</span> {now} <span className={`text-xl ${change.tone}`}>({change.text})</span>
    </p>
  )
}
