import type { Analysis, Comparison, Cve, Finding, FindingReview, Report, ScanModule, Severity } from '../api'
import { assessmentLabel, cdnText, comparedNote, comparisonGroups, cveCertainty, cveScore, cveUrl, formatDate, formatDuration, interferenceText, moduleLabel, moduleStatusLabel, profileLabel, SEVERITIES, scoreChange, scoreTone, severityLabel, statusLabel } from '../labels'

/**
 * O relatório que vai para o cliente. Fica de fora o que é só da equipe: quem pediu a verificação, avaliações, comentários,
 * histórico e motivo de risco aceito.
 */
export function ClientReport({ report, analysis }: { report: Report; analysis: Analysis | null }) {
  const { target, findings, modules, score } = report
  const result = analysis?.result
  const duration = formatDuration(report.started_at, report.finished_at)
  const incomplete = modules.some((m) => m.status === 'partial' || m.status === 'failed')
  const unreliable = report.interference.length > 0
  const numbers = new Map(findings.map((f, index) => [f.occurrence_id, index + 1]))
  const titles = new Map(findings.map((f) => [f.occurrence_id, f.title]))
  const related = (ids: string[]) =>
    ids.length > 0 && (
      <span className="related">
        {ids.map((id) => (
          <a key={id} href={`#achado-${numbers.get(id)}`}>
            {numbers.get(id)}. {titles.get(id)}
          </a>
        ))}
      </span>
    )
  return (
    <>
      <header className="top">
        <div className="wrap">
          <p className="brand">
            <svg viewBox="0 0 32 32" aria-hidden="true">
              <rect width="32" height="32" rx="9" fill="#fff" />
              <path d="M9 16.5l4.6 4.6L23.5 11" fill="none" stroke="#17645f" strokeWidth="3.2" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
            OpenStrike
          </p>
          <h1>Relatório de segurança: {target.name}</h1>
          <p className="meta">
            {target.address !== target.name && <span>{target.address}</span>}
            <span>Verificado em {formatDate(report.finished_at ?? report.queued_at)}</span>
            {duration && <span>Duração: {duration}</span>}
            <span>Perfil {profileLabel[report.profile]}</span>
          </p>
        </div>
      </header>

      <main className="wrap">
        {unreliable && (
          <section className="card warning">
            <h2>{interferenceText.title}</h2>
            <p>{interferenceText.body}</p>
            <p className="strong">{interferenceText.action}</p>
            <h3>O que indicou isso</h3>
            <ul>
              {report.interference.map((sign) => (
                <li key={sign}>{sign}</li>
              ))}
            </ul>
          </section>
        )}

        {report.cdn && (
          <section className="card cdn">
            <h2>{cdnText(report.cdn.name).title}</h2>
            <p>{cdnText(report.cdn.name).body}</p>
            <p className="strong">{cdnText(report.cdn.name).action}</p>
            <p className="soft">Como sabemos: {report.cdn.evidence}.</p>
          </section>
        )}

        <section className="card overview">
          <div>
            <h2>Score</h2>
            <p className={`score ${score === null ? '' : scoreTone(score).text}`}>
              {score ?? '—'}
              <small>/100</small>
            </p>
            {score !== null && <p className="strong">{incomplete ? 'Resultado parcial' : scoreTone(score).label}</p>}
            {unreliable && <p className="strong">Resultado não confiável</p>}
          </div>
          <div>
            <h2>{findings.length === 0 ? 'Nenhum problema encontrado' : findings.length === 1 ? '1 ponto encontrado' : `${findings.length} pontos encontrados`}</h2>
            {findings.length > 0 && (
              <ul className="counts">
                {SEVERITIES.map((severity) => {
                  const count = findings.filter((f) => f.severity === severity).length
                  return (
                    count > 0 && (
                      <li key={severity} className={severity}>
                        <b>{count}</b> {severityLabel[severity]}
                      </li>
                    )
                  )
                })}
              </ul>
            )}
            <p className="soft">
              {unreliable
                ? 'Este resultado não serve para avaliar a segurança do servidor. Veja o aviso acima.'
                : incomplete
                ? 'Parte da verificação não terminou, então podem existir problemas que não aparecem aqui. Veja o que ficou de fora no fim do relatório.'
                : findings.length === 0
                  ? 'As checagens deste perfil passaram. Verifique de novo depois de mudanças no servidor.'
                  : 'Os pontos estão em ordem de gravidade. Cada um traz a evidência, o motivo e a correção.'}
            </p>
          </div>
        </section>

        {report.comparison && <ComparisonSection comparison={report.comparison} score={score} numbers={numbers} />}

        {result && (
          <section className="card">
            <h2>Resumo e prioridades</h2>
            <p className="lines">{result.summary}</p>
            {result.priorities.length > 0 && (
              <>
                <h3>O que fazer primeiro</h3>
                <ol className="steps">
                  {result.priorities.map((item, index) => (
                    <li key={index}>
                      <strong>{item.action}</strong>
                      <span className="block">{item.reason}</span>
                      {related(item.occurrence_ids)}
                    </li>
                  ))}
                </ol>
              </>
            )}
            {result.risk_chains.length > 0 && (
              <>
                <h3>Riscos que se somam</h3>
                <ul className="plain">
                  {result.risk_chains.map((item, index) => (
                    <li key={index}>
                      <strong>{item.title}</strong>
                      <span className="block">{item.explanation}</span>
                      {related(item.occurrence_ids)}
                    </li>
                  ))}
                </ul>
              </>
            )}
            <p className="note">Este resumo e as orientações marcadas como “Análise por IA” foram escritos por inteligência artificial. Confira antes de aplicar.</p>
          </section>
        )}

        {findings.length > 0 && (
          <>
            <nav className="card" aria-labelledby="indice">
              <h2 id="indice">Índice</h2>
              <ol className="index">
                {findings.map((f, index) => (
                  <li key={f.occurrence_id}>
                    <span className="number">{index + 1}</span>
                    <a href={`#achado-${index + 1}`}>{f.title}</a>
                    <Badge severity={f.severity} />
                  </li>
                ))}
              </ol>
            </nav>
            {findings.map((f, index) => (
              <FindingSection key={f.occurrence_id} finding={f} number={index + 1} review={result?.findings[f.occurrence_id]} />
            ))}
          </>
        )}

        <section className="card">
          <h2>O que foi verificado</h2>
          {modules.map((m) => (
            <ModuleSection key={m.module} module={m} />
          ))}
          <p className="note">
            O relatório mostra a situação do endereço na data da verificação e cobre só os itens acima. Ele traz detalhes técnicos do ambiente: compartilhe apenas com quem vai cuidar da correção.
          </p>
        </section>
      </main>
    </>
  )
}

function Badge({ severity }: { severity: Severity }) {
  return <span className={`badge ${severity}`}>{severityLabel[severity]}</span>
}

function FindingSection({ finding, number, review }: { finding: Finding; number: number; review?: FindingReview }) {
  return (
    <article id={`achado-${number}`} className={`card finding ${finding.severity}`}>
      <p className="tags">
        <Badge severity={finding.severity} />
        {finding.status !== 'open' && <span className="badge status">{statusLabel[finding.status]}</span>}
      </p>
      <h2>
        {number}. {finding.title}
      </h2>
      <h3>O que encontramos</h3>
      <p>{finding.description}</p>
      <Pairs items={finding.evidence} />
      {finding.cves.length > 0 && <Cves items={finding.cves} />}
      <h3>Por que isso importa</h3>
      <p>{finding.why}</p>
      <h3>Como corrigir</h3>
      <p>{finding.recommendation}</p>
      <Codes items={finding.fixes} />
      {finding.references.length > 0 && (
        <p className="refs">
          Referências:
          {finding.references.map((item) => (
            <a key={item.url} href={item.url}>
              {item.label}
            </a>
          ))}
        </p>
      )}
      {review && (
        <section className="review">
          <h3>Análise por IA</h3>
          <p>
            <strong>{assessmentLabel[review.assessment]}.</strong> {review.assessment_reason}
          </p>
          <p className="lines">{review.diagnosis}</p>
          {review.steps.length > 0 && (
            <ol className="steps">
              {review.steps.map((step, index) => (
                <li key={index}>{step}</li>
              ))}
            </ol>
          )}
          <Codes items={review.snippets} />
        </section>
      )}
    </article>
  )
}

function Cves({ items }: { items: Cve[] }) {
  return (
    <>
      <h3>CVEs relacionados</h3>
      <ul className="cves">
        {items.map((cve) => (
          <li key={cve.id}>
            <a href={cveUrl(cve)}>{cve.id}</a>
            <span className={cve.confirmed ? 'strong' : 'soft'}>{cveCertainty(cve)}</span>
            {cveScore(cve) && <span className="soft">{cveScore(cve)}</span>}
            {cve.exploited && <span className="badge critical">Usada em ataques reais</span>}
          </li>
        ))}
      </ul>
    </>
  )
}

function ComparisonSection({ comparison, score, numbers }: { comparison: Comparison; score: number | null; numbers: Map<string, number> }) {
  const comparable = comparison.reasons.length === 0
  const before = comparison.previous_score
  const change = comparable && before !== null && score !== null ? scoreChange(before, score) : null
  const groups = comparisonGroups(comparison)
  return (
    <section className="card comparison">
      <h2>Comparação com a verificação anterior</h2>
      {change && (
        <p className="change">
          {before} → {score} <span className={change.tone}>({change.text})</span>
        </p>
      )}
      <p className="soft">
        Anterior: {formatDate(comparison.previous_at)}, perfil {profileLabel[comparison.previous_profile]}.
      </p>
      {!comparable && (
        <>
          <p className="strong">As duas verificações não são comparáveis, então não mostramos a variação.</p>
          <ul className="reasons">
            {comparison.reasons.map((reason) => (
              <li key={reason}>{reason}</li>
            ))}
          </ul>
        </>
      )}
      {comparable && groups.length === 0 && <p>Nenhum problema nas duas verificações.</p>}
      {groups.map((group) => (
        <section key={group.key}>
          <h3 className={group.tone}>
            {group.title} ({group.items.length})
          </h3>
          {group.hint && <p className="soft">{group.hint}</p>}
          <ul className="index">
            {group.items.map((item, index) => {
              const note = comparedNote(item)
              return (
                <li key={item.occurrence_id ?? index}>
                  <span className="what">
                    {item.occurrence_id ? <a href={`#achado-${numbers.get(item.occurrence_id)}`}>{item.title}</a> : item.title}
                    {note && <small>{note}</small>}
                  </span>
                  <Badge severity={item.severity} />
                </li>
              )
            })}
          </ul>
        </section>
      ))}
    </section>
  )
}

function ModuleSection({ module }: { module: ScanModule }) {
  return (
    <section className="module">
      <h3>
        {moduleLabel[module.module] ?? module.module} <span className={`module-status ${module.status}`}>{moduleStatusLabel[module.status]}</span>
      </h3>
      {module.notes.map((note) => (
        <p key={note} className="soft">
          {note}
        </p>
      ))}
      {module.facts.length > 0 && (
        <details>
          <summary>Ver dados coletados</summary>
          <Pairs items={module.facts} />
        </details>
      )}
    </section>
  )
}

function Pairs({ items }: { items: { label: string; value: string }[] }) {
  if (items.length === 0) return null
  return (
    <dl>
      {items.map((item, index) => (
        <div key={index}>
          <dt>{item.label}</dt>
          <dd>{item.value}</dd>
        </div>
      ))}
    </dl>
  )
}

/** O arquivo não tem JavaScript, então um clique seleciona o trecho inteiro para copiar. */
function Codes({ items }: { items: { label: string; code: string }[] }) {
  return items.map((item, index) => (
    <figure key={index}>
      <figcaption>
        {item.label} <span>Clique no código para selecionar tudo</span>
      </figcaption>
      <pre>{item.code}</pre>
    </figure>
  ))
}
