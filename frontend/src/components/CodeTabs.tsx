import { Check, Copy } from 'lucide-react'
import { useState } from 'react'

export function CodeTabs({ items }: { items: { label: string; code: string }[] }) {
  const [selected, setSelected] = useState(0)
  const [copied, setCopied] = useState<'ok' | 'failed' | null>(null)
  const fix = items[selected] ?? items[0]!
  async function copy() {
    const result = await navigator.clipboard.writeText(fix.code).then(() => 'ok' as const, () => 'failed' as const)
    setCopied(result)
    setTimeout(() => setCopied(null), 2_000)
  }
  return (
    <div className="mt-3 overflow-hidden rounded-lg border border-line bg-white">
      <div className="flex flex-wrap items-center gap-1 border-b border-line bg-page px-2 py-1.5">
        {items.map((f, index) => (
          <button
            key={index}
            type="button"
            aria-pressed={index === selected}
            onClick={() => setSelected(index)}
            className={`rounded-md px-2.5 py-1.5 text-sm font-semibold ${index === selected ? 'bg-white text-ink shadow-xs' : 'text-soft hover:text-ink'}`}
          >
            {f.label}
          </button>
        ))}
        <button type="button" onClick={copy} className="ml-auto inline-flex items-center gap-1.5 rounded-md px-2.5 py-1.5 text-sm font-semibold text-brand hover:bg-white">
          {copied === 'ok' ? <Check className="size-4" aria-hidden /> : <Copy className="size-4" aria-hidden />}
          <span aria-live="polite">{copied === 'ok' ? 'Copiado' : copied === 'failed' ? 'Selecione e copie' : 'Copiar'}</span>
        </button>
      </div>
      <pre className="overflow-x-auto p-3.5 font-mono text-[0.8125rem] leading-relaxed">{fix.code}</pre>
    </div>
  )
}
