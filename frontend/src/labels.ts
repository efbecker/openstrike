import type { ComparedFinding, Comparison, Cve, FindingReview, FindingStatus, Profile, ScanModule, ScanStatus, Severity, Verdict } from './api'

export const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'info']

export const severityLabel: Record<Severity, string> = {
  critical: 'Crítico',
  high: 'Alto',
  medium: 'Médio',
  low: 'Baixo',
  info: 'Informativo',
}
export const statusLabel: Record<FindingStatus, string> = {
  open: 'Aberto',
  in_progress: 'Em correção',
  resolved: 'Resolvido',
  accepted: 'Risco aceito',
}
export const verdictLabel: Record<Verdict, string> = {
  useful: 'Útil',
  false_positive: 'Falso positivo',
  wrong_fix: 'Correção errada',
}
export const assessmentLabel: Record<FindingReview['assessment'], string> = {
  confirmed: 'Confirmado',
  needs_review: 'Precisa de conferência',
  likely_false_positive: 'Provável falso positivo',
}
export const scanStatusLabel: Record<ScanStatus, string> = {
  queued: 'Na fila',
  running: 'Em andamento',
  completed: 'Concluída',
  failed: 'Falhou',
  cancelled: 'Cancelada',
}
export const profileLabel: Record<Profile, string> = { quick: 'Rápido', discreet: 'Discreto', web_full: 'Completo', infra: 'Infra' }
export const moduleLabel: Record<ScanModule['module'], string> = { http: 'Web e HTTP', tls: 'TLS e certificado', ports: 'Portas e serviços', cves: 'Falhas conhecidas (CVE)' }
export const moduleStatusLabel: Record<ScanModule['status'], string> = {
  completed: 'Verificado',
  partial: 'Verificado em parte',
  failed: 'Não verificado',
  skipped: 'Não se aplica',
}
export const interferenceText = {
  title: 'Resultado não confiável: provavelmente há um firewall na frente',
  body: 'Um firewall ou IPS parece ter respondido no lugar do servidor ou bloqueado o OpenStrike. Por isso não há score, e o que não aparece aqui não pode ser considerado seguro.',
  action: 'Para uma visão completa, o cliente deve liberar o IP do OpenStrike no firewall e no IPS. Depois, repita a verificação.',
}
export const cdnText = (name: string) => ({
  title: `Este endereço passa pelo ${name}`,
  body: `O IP e o TLS vistos aqui são da borda do ${name}, e não do servidor do cliente. As portas não são testadas, porque esses IPs são de terceiros e compartilhados. Os cabeçalhos e o conteúdo são do site e continuam válidos.`,
  action: 'Para avaliar o servidor, cadastre como outro alvo o IP de origem, informado pelo cliente. Se o servidor só aceitar conexões do CDN, peça para liberarem o IP do OpenStrike.',
})
/** Os grupos da comparação que têm itens, com o que piorou primeiro. */
export const comparisonGroups = (c: Comparison) =>
  [
    { key: 'new', title: 'Novos', hint: null, tone: 'bad', items: c.new },
    { key: 'worse', title: 'Ficaram mais graves', hint: null, tone: 'bad', items: c.worse },
    { key: 'resolved', title: 'Resolvidos', hint: null, tone: 'good', items: c.resolved },
    { key: 'unconfirmed', title: 'Sem confirmação', hint: 'Não apareceram desta vez, mas o teste não conseguiu mostrar que foram corrigidos. O score não conta com eles.', tone: 'plain', items: c.unconfirmed },
    { key: 'same', title: 'Continuam', hint: null, tone: 'plain', items: c.same },
  ].filter((group) => group.items.length > 0)
export const comparedNote = (item: ComparedFinding) =>
  item.previous_severity ? `antes era ${severityLabel[item.previous_severity].toLowerCase()}` : item.untested_before ? 'a anterior não testou este item' : null
export function scoreChange(before: number, now: number) {
  const change = now - before
  return {
    text: change > 0 ? `+${change}` : change < 0 ? `−${-change}` : 'sem mudança',
    tone: change > 0 ? 'text-good' : change < 0 ? 'text-critical' : 'text-soft',
  }
}
export const cveUrl = (cve: Cve) => `https://nvd.nist.gov/vuln/detail/${cve.id}`
export const cveCertainty = (cve: Cve) => (cve.confirmed ? 'Confirmada por teste' : 'Possível')
export const cveScore = (cve: Cve) =>
  cve.score === null ? null : `CVSS ${cve.score.toLocaleString('pt-BR', { minimumFractionDigits: 1 })}${cve.severity ? ` (${severityLabel[cve.severity].toLowerCase()})` : ''}`
export const roleLabel = { admin: 'Administrador', analyst: 'Analista' }

const actions: Record<string, string> = {
  'auth.login': 'Entrou',
  'auth.login_failed': 'Falha ao entrar',
  'auth.logout': 'Saiu',
  'auth.password_changed': 'Trocou a senha',
  'user.created': 'Criou usuário',
  'user.updated': 'Alterou usuário',
  'network.allowed': 'Liberou rede',
  'network.revoked': 'Removeu rede',
  'target.authorized': 'Autorizou alvo',
  'target.updated': 'Alterou alvo',
  'scan.requested': 'Iniciou verificação',
  'scan.cancelled': 'Cancelou verificação',
  'ai.updated': 'Configurou a IA',
  'ai.removed': 'Removeu a chave da IA',
  'ai.requested': 'Pediu análise por IA',
  'finding.status': 'Mudou status de achado',
}
export const actionLabel = (action: string) => actions[action] ?? action

const dateTime = new Intl.DateTimeFormat('pt-BR', { dateStyle: 'short', timeStyle: 'short' })
export const formatDate = (iso: string | null) => (iso ? dateTime.format(new Date(iso)) : '—')

export function formatDuration(start: string | null, end: string | null) {
  if (!start || !end) return null
  const seconds = Math.max(1, Math.round((Date.parse(end) - Date.parse(start)) / 1000))
  return seconds < 60 ? `${seconds} s` : `${Math.floor(seconds / 60)} min ${seconds % 60} s`
}

export function scoreTone(score: number): { text: string; label: string } {
  if (score < 40) return { text: 'text-critical', label: 'Precisa de ação agora' }
  if (score < 70) return { text: 'text-high', label: 'Precisa de atenção' }
  if (score < 90) return { text: 'text-low', label: 'Bom, com ajustes a fazer' }
  return { text: 'text-good', label: 'Muito bom' }
}
