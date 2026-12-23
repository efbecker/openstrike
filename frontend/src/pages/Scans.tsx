import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { useSearchParams } from 'react-router'
import { api, type Scan, type Target } from '../api'
import { Button, ButtonLink, Empty, ErrorText, Loading, PageTitle, Panel, ScanList, Select } from '../components/ui'

const PAGE = 25

export function Scans() {
  const [params, setParams] = useSearchParams()
  const target = params.get('alvo') ?? ''
  const page = Math.max(0, Number(params.get('pagina')) || 0)
  const query = new URLSearchParams({ limit: String(PAGE), offset: String(page * PAGE), ...(target && { target_id: target }) })
  const targets = useQuery({ queryKey: ['targets'], queryFn: () => api<Target[]>('/targets') })
  const { data, error } = useQuery({
    queryKey: ['scans', target, page],
    queryFn: () => api<{ items: Scan[]; total: number }>(`/scans?${query}`),
    placeholderData: keepPreviousData,
    refetchInterval: 10_000,
  })
  const go = (next: number) => setParams({ ...(target && { alvo: target }), ...(next && { pagina: String(next) }) })
  return (
    <>
      <PageTitle title="Verificações" action={<ButtonLink to="/verificacoes/nova">Nova verificação</ButtonLink>} />
      <div className="mb-5 max-w-sm">
        <Select label="Alvo" value={target} onChange={(e) => setParams(e.target.value ? { alvo: e.target.value } : {})}>
          <option value="">Todos os alvos</option>
          {targets.data?.map((t) => (
            <option key={t.id} value={t.id}>
              {t.name}
            </option>
          ))}
        </Select>
      </div>
      <ErrorText error={error} />
      {!data && !error && <Loading />}
      {data && (
        <Panel>
          {data.items.length === 0 ? (
            <Empty title="Nenhuma verificação aqui">As verificações feitas pela equipe aparecem nesta lista.</Empty>
          ) : (
            <ScanList scans={data.items} />
          )}
          {data.total > PAGE && (
            <nav aria-label="Páginas" className="mt-4 flex items-center justify-between border-t border-line pt-4 text-sm text-soft">
              <Button variant="secondary" disabled={page === 0} onClick={() => go(page - 1)}>
                Mais recentes
              </Button>
              <span>
                {page * PAGE + 1} a {Math.min((page + 1) * PAGE, data.total)} de {data.total}
              </span>
              <Button variant="secondary" disabled={(page + 1) * PAGE >= data.total} onClick={() => go(page + 1)}>
                Mais antigas
              </Button>
            </nav>
          )}
        </Panel>
      )}
    </>
  )
}
