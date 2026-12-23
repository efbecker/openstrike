import { useInfiniteQuery } from '@tanstack/react-query'
import { type AuditEntry, api } from '../api'
import { Button, ErrorText, Loading, PageTitle, Panel } from '../components/ui'
import { actionLabel, formatDate } from '../labels'

const PAGE = 50

export function Audit() {
  const { data, error, fetchNextPage, hasNextPage, isFetchingNextPage } = useInfiniteQuery({
    queryKey: ['audit'],
    queryFn: ({ pageParam }) => api<AuditEntry[]>(`/audit?limit=${PAGE}${pageParam ? `&before=${pageParam}` : ''}`),
    initialPageParam: 0,
    getNextPageParam: (last) => (last.length === PAGE ? last.at(-1)!.id : undefined),
  })
  return (
    <>
      <PageTitle title="Auditoria">Quem fez o quê, quando e de onde.</PageTitle>
      <ErrorText error={error} />
      {!data && !error && <Loading />}
      {data && (
        <Panel>
          <div className="overflow-x-auto">
            <table className="w-full min-w-2xl text-left text-sm">
              <thead className="text-soft">
                <tr>
                  {['Quando', 'Quem', 'Ação', 'Sobre', 'IP'].map((h) => (
                    <th key={h} scope="col" className="pr-4 pb-2 font-semibold">
                      {h}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {data.pages.flat().map((entry) => (
                  <tr key={entry.id} className="align-top">
                    <td className="py-2.5 pr-4 whitespace-nowrap tabular-nums">{formatDate(entry.created_at)}</td>
                    <td className="py-2.5 pr-4 break-all">{entry.user_email ?? 'Servidor'}</td>
                    <td className="py-2.5 pr-4 font-semibold">{actionLabel(entry.action)}</td>
                    <td className="py-2.5 pr-4 break-all">{entry.subject ?? '—'}</td>
                    <td className="py-2.5 whitespace-nowrap tabular-nums">{entry.ip ?? '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {hasNextPage && (
            <Button variant="secondary" className="mt-4" disabled={isFetchingNextPage} onClick={() => fetchNextPage()}>
              Mostrar mais
            </Button>
          )}
        </Panel>
      )}
    </>
  )
}
