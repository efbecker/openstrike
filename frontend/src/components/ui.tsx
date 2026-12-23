import { CircleAlert, CircleCheck, Info, Minus, OctagonAlert, TriangleAlert } from 'lucide-react'
import type { ComponentProps, ReactNode } from 'react'
import { useId } from 'react'
import { Link } from 'react-router'
import type { Scan, Severity } from '../api'
import { formatDate, profileLabel, scanStatusLabel, scoreTone, severityLabel } from '../labels'

const buttonStyles = {
  primary: 'bg-brand text-white hover:bg-brand-dark',
  secondary: 'border border-line bg-white text-ink hover:border-soft/50',
  quiet: 'text-brand hover:bg-brand-tint',
}
type Variant = keyof typeof buttonStyles
const buttonClass = (variant: Variant) =>
  `inline-flex min-h-10 items-center justify-center gap-2 rounded-lg px-4 py-2 text-sm font-semibold transition-colors disabled:cursor-not-allowed disabled:opacity-50 ${buttonStyles[variant]}`

export function Button({ variant = 'primary', ...props }: ComponentProps<'button'> & { variant?: Variant }) {
  return <button type="button" {...props} className={`${buttonClass(variant)} ${props.className ?? ''}`} />
}
export function ButtonLink({ variant = 'primary', ...props }: ComponentProps<typeof Link> & { variant?: Variant }) {
  return <Link {...props} className={buttonClass(variant)} />
}

export function Panel({ children, className = '' }: { children: ReactNode; className?: string }) {
  return <section className={`rounded-xl border border-line bg-white p-5 sm:p-6 ${className}`}>{children}</section>
}

export function PageTitle({ title, children, action }: { title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <header className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div className="min-w-0">
        <h1 className="text-2xl font-bold tracking-tight break-words">{title}</h1>
        {children && <p className="mt-1 max-w-prose text-soft">{children}</p>}
      </div>
      {action}
    </header>
  )
}

const inputClass =
  'w-full min-h-10 rounded-lg border border-line bg-white px-3 py-2 text-base placeholder:text-soft/80 focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/25'

export function Field({ label, hint, ...props }: ComponentProps<'input'> & { label: string; hint?: string }) {
  const id = useId()
  return (
    <div>
      <label htmlFor={id} className="mb-1.5 block text-sm font-semibold">
        {label}
      </label>
      <input id={id} aria-describedby={hint ? `${id}-hint` : undefined} {...props} className={inputClass} />
      {hint && (
        <p id={`${id}-hint`} className="mt-1.5 text-sm text-soft">
          {hint}
        </p>
      )}
    </div>
  )
}

export function Select({ label, ...props }: ComponentProps<'select'> & { label: string }) {
  const id = useId()
  return (
    <div>
      <label htmlFor={id} className="mb-1.5 block text-sm font-semibold">
        {label}
      </label>
      <select id={id} {...props} className={inputClass} />
    </div>
  )
}

export function Check({ children, ...props }: ComponentProps<'input'>) {
  return (
    <label className="flex cursor-pointer items-start gap-3 text-sm">
      <input type="checkbox" {...props} className="mt-0.5 size-4.5 shrink-0 accent-brand" />
      <span>{children}</span>
    </label>
  )
}

export function ErrorText({ error }: { error: Error | null | undefined }) {
  if (!error) return null
  return (
    <p role="alert" className="flex items-start gap-2 rounded-lg bg-critical-tint px-3 py-2.5 text-sm text-critical">
      <CircleAlert className="mt-0.5 size-4 shrink-0" aria-hidden />
      <span className="min-w-0 break-words">{error.message}</span>
    </p>
  )
}

export function Loading() {
  return (
    <p role="status" className="py-16 text-center text-soft">
      Carregando…
    </p>
  )
}

export function Empty({ title, children, action }: { title: string; children: ReactNode; action?: ReactNode }) {
  return (
    <div className="px-4 py-10 text-center">
      <p className="text-lg font-semibold">{title}</p>
      <p className="mx-auto mt-1 mb-5 max-w-md text-soft">{children}</p>
      {action}
    </div>
  )
}

const severityStyle: Record<Severity, { badge: string; icon: typeof Info }> = {
  critical: { badge: 'bg-critical-tint text-critical', icon: OctagonAlert },
  high: { badge: 'bg-high-tint text-high', icon: TriangleAlert },
  medium: { badge: 'bg-medium-tint text-medium', icon: CircleAlert },
  low: { badge: 'bg-low-tint text-low', icon: Minus },
  info: { badge: 'bg-info-tint text-info', icon: Info },
}
export function SeverityBadge({ severity }: { severity: Severity }) {
  const { badge, icon: Icon } = severityStyle[severity]
  return (
    <span className={`inline-flex shrink-0 items-center gap-1.5 rounded-md px-2 py-1 text-xs font-bold ${badge}`}>
      <Icon className="size-3.5" aria-hidden />
      {severityLabel[severity]}
    </span>
  )
}

export function Score({ value, size = 'md' }: { value: number | null; size?: 'md' | 'lg' }) {
  const big = size === 'lg'
  if (value === null)
    return <span className={`font-bold text-soft ${big ? 'text-6xl' : 'text-lg'}`}>{big ? '—' : 'Sem score'}</span>
  return (
    <span className={`font-bold tabular-nums ${scoreTone(value).text} ${big ? 'text-6xl' : 'text-lg'}`}>
      {value}
      <span className={`font-medium text-soft ${big ? 'text-xl' : 'text-sm'}`}>/100</span>
    </span>
  )
}

export function ScanList({ scans }: { scans: Scan[] }) {
  return (
    <ul className="divide-y divide-line">
      {scans.map((scan) => (
        <li key={scan.id}>
          <Link
            to={`/verificacoes/${scan.id}`}
            className="-mx-2 flex items-center justify-between gap-4 rounded-lg px-2 py-3 hover:bg-page"
          >
            <span className="min-w-0">
              <span className="block truncate font-semibold">{scan.target.name}</span>
              <span className="block text-sm text-soft">
                {profileLabel[scan.profile]}, {formatDate(scan.queued_at)}
                {scan.requested_by && `, por ${scan.requested_by.name}`}
              </span>
            </span>
            <span className="shrink-0 text-right">
              {scan.status === 'completed' ? (
                <Score value={scan.score} />
              ) : (
                <span className={`text-sm font-semibold ${scan.status === 'failed' ? 'text-critical' : 'text-soft'}`}>
                  {scanStatusLabel[scan.status]}
                </span>
              )}
            </span>
          </Link>
        </li>
      ))}
    </ul>
  )
}

export function Success({ children }: { children: ReactNode }) {
  return (
    <p role="status" className="flex items-center gap-2 rounded-lg bg-good-tint px-3 py-2.5 text-sm text-good">
      <CircleCheck className="size-4 shrink-0" aria-hidden />
      {children}
    </p>
  )
}
