export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info'
export type FindingStatus = 'open' | 'in_progress' | 'resolved' | 'accepted'
export type Verdict = 'useful' | 'false_positive' | 'wrong_fix'
export type ScanStatus = 'queued' | 'running' | 'completed' | 'failed' | 'cancelled'
export type Profile = 'quick' | 'discreet' | 'web_full' | 'infra'
export type Role = 'admin' | 'analyst'

export interface UserRef {
  id: string
  name: string
}
export interface User extends UserRef {
  email: string
  role: Role
  is_active: boolean
  must_change_password: boolean
  last_login_at: string | null
}
export interface Network {
  id: string
  cidr: string
  description: string
  created_at: string
}
export interface TargetRef {
  id: string
  name: string
  address: string
}
export interface Target extends TargetRef {
  include_subdomains: boolean
  tags: string[]
  expected_ports: number[] | null
  is_active: boolean
  authorization_note: string
  authorized_by: UserRef | null
  authorized_at: string
  last_score: number | null
  last_scan_id: string | null
  last_scan_at: string | null
}
export interface Scan {
  id: string
  target: TargetRef
  profile: Profile
  status: ScanStatus
  progress: number
  current_step: string
  score: number | null
  error: string | null
  /** Sinais de firewall ou IPS no caminho. Com algum, o resultado não é confiável e não há score. */
  interference: string[]
  /** CDN reconhecido na frente do alvo. */
  cdn: { name: string; evidence: string } | null
  requested_by: UserRef | null
  queued_at: string
  started_at: string | null
  finished_at: string | null
}
export interface LabelValue {
  label: string
  value: string
}
export interface ScanModule {
  module: 'http' | 'tls' | 'ports' | 'cves'
  status: 'completed' | 'partial' | 'failed' | 'skipped'
  notes: string[]
  facts: LabelValue[]
}
export interface Feedback {
  verdict: Verdict
  comment: string
}
/** `confirmed`: um teste mostrou a falha. Se falso, só a versão informada bate. `exploited`: está na CISA KEV. */
export interface Cve {
  id: string
  confirmed: boolean
  score: number | null
  severity: Severity | null
  exploited: boolean
}
export interface Finding {
  id: string
  occurrence_id: string
  category: string
  severity: Severity
  title: string
  description: string
  why: string
  recommendation: string
  fixes: { label: string; code: string }[]
  evidence: LabelValue[]
  cves: Cve[]
  references: { label: string; url: string }[]
  status: FindingStatus
  first_seen_at: string
  is_new: boolean
  my_feedback: Feedback | null
  feedback_counts: Partial<Record<Verdict, number>>
}
export interface FindingReview {
  assessment: 'confirmed' | 'needs_review' | 'likely_false_positive'
  assessment_reason: string
  diagnosis: string
  steps: string[]
  snippets: { label: string; code: string }[]
}
export interface Analysis {
  status: 'queued' | 'running' | 'completed' | 'failed'
  error: string | null
  model: string | null
  result: {
    summary: string
    priorities: { action: string; reason: string; occurrence_ids: string[] }[]
    risk_chains: { title: string; explanation: string; occurrence_ids: string[] }[]
    findings: Record<string, FindingReview>
  } | null
  input_tokens: number | null
  output_tokens: number | null
  finished_at: string | null
}
export interface AiSettings {
  key_last4: string
  model: string
  is_active: boolean
  updated_at: string
}
export interface AiConnection {
  models: { id: string; name: string }[]
  model: string
}
export interface ComparedFinding {
  title: string
  severity: Severity
  /** Nulo se o achado não está nesta verificação. */
  occurrence_id: string | null
  /** Só se a severidade mudou. */
  previous_severity: Severity | null
  /** A verificação anterior não fez esta checagem. */
  untested_before: boolean
}
/** Com algum motivo em `reasons`, as duas verificações não são comparáveis e as listas ficam vazias. */
export interface Comparison {
  previous_id: string
  previous_profile: Profile
  previous_at: string
  previous_score: number | null
  reasons: string[]
  new: ComparedFinding[]
  worse: ComparedFinding[]
  resolved: ComparedFinding[]
  /** Sumiram, mas nada mostrou que foram corrigidos. */
  unconfirmed: ComparedFinding[]
  same: ComparedFinding[]
}
export interface Report extends Scan {
  analysis: Analysis | null
  ai_available: boolean
  modules: ScanModule[]
  findings: Finding[]
  comparison: Comparison | null
}
export interface FindingEvent {
  id: number
  from_status: FindingStatus
  to_status: FindingStatus
  note: string
  created_at: string
  user: UserRef | null
}
export interface Dashboard {
  score: number | null
  targets_total: number
  targets_scanned: number
  severities: Record<Severity, number>
  attention: Target[]
  recent: Scan[]
}
export interface AuditEntry {
  id: number
  created_at: string
  user_email: string | null
  action: string
  subject: string | null
  ip: string | null
  detail: Record<string, unknown>
}

export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message)
  }
}

export async function api<T>(path: string, method = 'GET', body?: unknown): Promise<T> {
  let response: Response
  try {
    response = await fetch(`/api${path}`, {
      method,
      headers: { 'X-OpenStrike': '1', ...(body === undefined ? {} : { 'Content-Type': 'application/json' }) },
      body: body === undefined ? undefined : JSON.stringify(body),
    })
  } catch {
    throw new ApiError(0, 'Sem conexão com o servidor. Confira a rede e tente de novo.')
  }
  if (response.status === 204) return undefined as T
  const data = await response.json().catch(() => null)
  if (!response.ok) {
    const detail = typeof data?.detail === 'string' ? data.detail : null
    throw new ApiError(response.status, detail ?? 'O servidor não conseguiu responder. Tente de novo em instantes.')
  }
  return data as T
}
