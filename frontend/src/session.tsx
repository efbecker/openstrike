import { useQuery, useQueryClient } from '@tanstack/react-query'
import { createContext, type ReactNode, useContext } from 'react'
import { ApiError, api, type User } from './api'
import { Button, Loading } from './components/ui'
import { ChangePassword } from './pages/Account'
import { Login } from './pages/Login'

const SessionContext = createContext<User | null>(null)

export function useUser(): User {
  const user = useContext(SessionContext)
  if (!user) throw new Error('useUser fora de SessionGate')
  return user
}

/** Só mostra o conteúdo para quem entrou e já trocou a senha provisória. */
export function SessionGate({ children }: { children: ReactNode }) {
  const client = useQueryClient()
  const me = useQuery({ queryKey: ['me'], queryFn: () => api<User>('/auth/me'), staleTime: 60_000 })
  const setUser = (user: User) => client.setQueryData(['me'], user)

  if (me.error instanceof ApiError && me.error.status === 401) return <Login onLogin={setUser} />
  if (me.data?.must_change_password)
    return (
      <main className="mx-auto max-w-md px-4 py-16">
        <h1 className="mb-1 text-2xl font-bold">Crie sua senha</h1>
        <p className="mb-6 text-soft">A senha que você recebeu é provisória. Escolha uma só sua para continuar.</p>
        <ChangePassword onChanged={setUser} />
      </main>
    )
  if (me.data) return <SessionContext value={me.data}>{children}</SessionContext>
  if (me.error)
    return (
      <main className="px-4 py-24 text-center">
        <p className="mb-4">{me.error.message}</p>
        <Button onClick={() => me.refetch()}>Tentar de novo</Button>
      </main>
    )
  return <Loading />
}
