import { useMutation } from '@tanstack/react-query'
import { Download } from 'lucide-react'
import { useState } from 'react'
import type { Report } from '../api'
import { Button, Check, ErrorText, Panel } from './ui'

export function DownloadReport({ report }: { report: Report }) {
  const hasAnalysis = Boolean(report.analysis?.result)
  const [includeAnalysis, setIncludeAnalysis] = useState(true)
  const download = useMutation({
    // Funciona também sem rede, se o gerador já tiver sido carregado.
    networkMode: 'always',
    mutationFn: async () => {
      const generator = await import('../client-report/download').catch(() => {
        throw new Error('Não foi possível gerar o arquivo. Recarregue a página e tente de novo.')
      })
      generator.downloadReport(report, includeAnalysis)
    },
  })
  return (
    <Panel className="space-y-3">
      <h2 className="font-bold">Relatório para o cliente</h2>
      <p className="text-sm text-soft">Um arquivo HTML que abre em qualquer navegador, mesmo sem internet. As avaliações e os comentários da equipe não entram.</p>
      {hasAnalysis && (
        <Check checked={includeAnalysis} onChange={(event) => setIncludeAnalysis(event.target.checked)}>
          Incluir a análise do Claude. Ela pode citar observações da equipe, então leia antes de enviar.
        </Check>
      )}
      <Button className="w-full" disabled={download.isPending} onClick={() => download.mutate()}>
        <Download className="size-4" aria-hidden />
        Baixar relatório
      </Button>
      <ErrorText error={download.error} />
    </Panel>
  )
}
