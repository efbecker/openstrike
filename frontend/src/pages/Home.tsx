import { useQuery } from '@tanstack/react-query'
import { Link } from 'react-router'
import { api, type Dashboard } from '../api'
import { ButtonLink, Empty, ErrorText, Loading, PageTitle, Panel, ScanList, Score, SeverityBadge } from '../components/ui'
import { formatDate, SEVERITIES, scoreTone } from '../labels'
import { useUser } from '../session'

export function Home() {
  const user = useUser()
  const { data, error } = useQuery({
    queryKey: ['dashboard'],
    queryFn: () => api<Dashboard>('/dashboard'),
    refetchInterval: 15_000,
  })
  if (error) return <ErrorText error={error} />
  if (!data) return <Loading />

  if (data.recent.length === 0) {
    const needsTarget = data.targets_total === 0
    return (
      <Panel>
        <Empty
          title={needsTarget ? 'Comece autorizando um alvo' : 'Tudo pronto para a primeira verificação'}
          action={
            !needsTarget ? (
              <ButtonLink to="/verificacoes/nova">Nova verificação</ButtonLink>
            ) : (
              user.role === 'admin' && <ButtonLink to="/alvos">Autorizar um alvo</ButtonLink>
            )
          }
        >
          {!needsTarget
            ? 'Escolha um alvo autorizado e acompanhe o resultado em tempo real.'
            : user.role === 'admin'
              ? 'O OpenStrike só verifica endereços que um administrador autorizou.'
              : 'Peça a um administrador para autorizar o primeiro endereço.'}
        </Empty>
      </Panel>
    )
  }

  return (
    <>
      <PageTitle title="Painel" action={<ButtonLink to="/verificacoes/nova">Nova verificação</ButtonLink>} />
      <div className="grid gap-5 lg:grid-cols-5">
        <Panel className="lg:col-span-2">
          <h2 className="font-bold">Score geral</h2>
          <p className="mt-4">
            <Score value={data.score} size="lg" />
          </p>
          <p className="mt-2 font-semibold">{data.score === null ? 'Nenhum resultado ainda' : scoreTone(data.score).label}</p>
          <p className="mt-1 text-sm text-soft">
            Média da última verificação de cada alvo. {data.targets_scanned} de {data.targets_total} já verificados.
          </p>
        </Panel>
        <Panel className="lg:col-span-3">
          <h2 className="font-bold">Problemas em aberto</h2>
          <dl className="mt-4 divide-y divide-line">
            {SEVERITIES.map((severity) => (
              <div key={severity} className="flex items-center justify-between py-2 first:pt-0 last:pb-0">
                <dt>
                  <SeverityBadge severity={severity} />
                </dt>
                <dd className={`text-lg font-bold tabular-nums ${data.severities[severity] ? '' : 'text-soft'}`}>
                  {data.severities[severity]}
                </dd>
              </div>
            ))}
          </dl>
        </Panel>
        <Panel className="lg:col-span-2">
          <h2 className="mb-2 font-bold">Alvos com menor score</h2>
          {data.attention.length === 0 && <p className="text-soft">Aparecem aqui depois da primeira verificação.</p>}
          <ul className="divide-y divide-line">
            {data.attention.map((target) => (
              <li key={target.id}>
                <Link to={`/verificacoes/${target.last_scan_id}`} className="-mx-2 flex items-center justify-between gap-4 rounded-lg px-2 py-3 hover:bg-page">
                  <span className="min-w-0">
                    <span className="block truncate font-semibold">{target.name}</span>
                    <span className="block text-sm text-soft">{formatDate(target.last_scan_at)}</span>
                  </span>
                  <Score value={target.last_score} />
                </Link>
              </li>
            ))}
          </ul>
        </Panel>
        <Panel className="lg:col-span-3">
          <h2 className="mb-2 font-bold">Verificações recentes</h2>
          <ScanList scans={data.recent} />
        </Panel>
      </div>
    </>
  )
}
