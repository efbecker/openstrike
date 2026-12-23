import font from '@fontsource-variable/figtree/files/figtree-latin-wght-normal.woff2?inline'
import { renderToStaticMarkup } from 'react-dom/server'
import type { Report } from '../api'
import css from './client-report.css?inline'
import { ClientReport } from './ClientReport'

const fontFace = `@font-face{font-family:Figtree;font-weight:300 900;src:url(${font}) format('woff2')}`
// O texto vem do alvo. O React já escapa tudo, e esta política impede script e acesso à rede mesmo se algo passar.
const policy = "default-src 'none'; style-src 'unsafe-inline'; font-src data:; base-uri 'none'; form-action 'none'"

/** Um arquivo só, que abre sem internet e sem acesso ao OpenStrike. */
function toHtml(report: Report, includeAnalysis: boolean): string {
  const page = (
    <html lang="pt-BR">
      <head>
        <meta charSet="utf-8" />
        <meta httpEquiv="Content-Security-Policy" content={policy} />
        <meta name="viewport" content="width=device-width, initial-scale=1" />
        <meta name="robots" content="noindex" />
        <title>{`Relatório de segurança: ${report.target.name}`}</title>
        <style dangerouslySetInnerHTML={{ __html: fontFace + css }} />
      </head>
      <body>
        <ClientReport report={report} analysis={includeAnalysis ? report.analysis : null} />
      </body>
    </html>
  )
  return `<!doctype html>\n${renderToStaticMarkup(page)}`
}

function fileName(report: Report): string {
  const host = report.target.address.normalize('NFD').replace(/^https?:\/\/|\p{M}/gu, '').replace(/[^a-z0-9.]+/gi, '-').replace(/^[-.]+|[-.]+$/g, '').slice(0, 80)
  const day = new Date(report.finished_at ?? report.queued_at).toLocaleDateString('sv-SE')
  return `relatorio-seguranca-${host}-${day}.html`
}

export function downloadReport(report: Report, includeAnalysis: boolean) {
  const url = URL.createObjectURL(new Blob([toHtml(report, includeAnalysis)], { type: 'text/html;charset=utf-8' }))
  const link = document.createElement('a')
  link.href = url
  link.download = fileName(report)
  link.click()
  setTimeout(() => URL.revokeObjectURL(url), 60_000)
}
