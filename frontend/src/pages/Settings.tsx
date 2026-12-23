import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { type FormEvent, useState } from 'react'
import { api, type Network, type Role, type User } from '../api'
import { Button, ErrorText, Field, Loading, PageTitle, Panel, Select, Success } from '../components/ui'
import { formatDate, roleLabel } from '../labels'
import { useUser } from '../session'
import { AiPanel } from './AiSettings'

export function Settings() {
  return (
    <>
      <PageTitle title="Configurações" />
      <div className="space-y-6">
        <AiPanel />
        <Networks />
        <Users />
      </div>
    </>
  )
}

function Networks() {
  const client = useQueryClient()
  const [cidr, setCidr] = useState('')
  const [description, setDescription] = useState('')
  const { data, error } = useQuery({ queryKey: ['networks'], queryFn: () => api<Network[]>('/networks') })
  const refresh = () => client.invalidateQueries({ queryKey: ['networks'] })
  const add = useMutation({
    mutationFn: () => api('/networks', 'POST', { cidr, description }),
    onSuccess: () => {
      setCidr('')
      setDescription('')
      return refresh()
    },
  })
  const remove = useMutation({ mutationFn: (id: string) => api(`/networks/${id}`, 'DELETE'), onSuccess: refresh })
  const submit = (event: FormEvent) => {
    event.preventDefault()
    add.mutate()
  }
  return (
    <Panel>
      <h2 className="text-lg font-bold">Redes internas liberadas</h2>
      <p className="mt-1 mb-4 max-w-prose text-soft">
        Endereços internos ficam bloqueados até você liberar a faixa aqui. Depois disso, cada servidor ainda precisa ser autorizado como alvo.
      </p>
      <ErrorText error={error ?? remove.error} />
      {data && data.length > 0 && (
        <ul className="mb-5 divide-y divide-line">
          {data.map((n) => (
            <li key={n.id} className="flex flex-wrap items-center justify-between gap-3 py-2.5">
              <span className="min-w-0 break-words">
                <strong className="tabular-nums">{n.cidr}</strong> <span className="text-soft">{n.description}</span>
              </span>
              <Button variant="quiet" disabled={remove.isPending} onClick={() => remove.mutate(n.id)} aria-label={`Bloquear ${n.cidr}`}>
                Bloquear de novo
              </Button>
            </li>
          ))}
        </ul>
      )}
      <form onSubmit={submit} className="space-y-4">
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Faixa de rede" required placeholder="10.20.0.0/16" value={cidr} onChange={(e) => setCidr(e.target.value)} />
          <Field label="Descrição" required maxLength={200} placeholder="Servidores da matriz" value={description} onChange={(e) => setDescription(e.target.value)} />
        </div>
        <ErrorText error={add.error} />
        <Button type="submit" disabled={add.isPending}>
          Liberar rede
        </Button>
      </form>
    </Panel>
  )
}

const temporaryPassword = () => {
  const alphabet = 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789'
  // 256 não é múltiplo de 55: descarta o excesso para não favorecer nenhuma letra.
  let out = ''
  while (out.length < 16) for (const n of crypto.getRandomValues(new Uint8Array(32))) if (n < 220 && out.length < 16) out += alphabet[n % 55]
  return out
}

function Users() {
  const me = useUser()
  const client = useQueryClient()
  const [name, setName] = useState('')
  const [email, setEmail] = useState('')
  const [role, setRole] = useState<Role>('analyst')
  const [shared, setShared] = useState<{ email: string; password: string } | null>(null)
  const { data, error } = useQuery({ queryKey: ['users'], queryFn: () => api<User[]>('/users') })
  const refresh = () => client.invalidateQueries({ queryKey: ['users'] })
  const create = useMutation({
    mutationFn: async () => {
      const password = temporaryPassword()
      await api('/users', 'POST', { name, email, role, password })
      return { email, password }
    },
    onSuccess: (result) => {
      setShared(result)
      setName('')
      setEmail('')
      return refresh()
    },
  })
  const reset = useMutation({
    mutationFn: async (user: User) => {
      const password = temporaryPassword()
      await api(`/users/${user.id}`, 'PATCH', { password })
      return { email: user.email, password }
    },
    onSuccess: setShared,
  })
  const update = useMutation({
    mutationFn: ({ id, ...body }: { id: string; is_active?: boolean; role?: Role }) => api(`/users/${id}`, 'PATCH', body),
    onSuccess: refresh,
  })
  const submit = (event: FormEvent) => {
    event.preventDefault()
    create.mutate()
  }
  return (
    <Panel>
      <h2 className="text-lg font-bold">Equipe</h2>
      <p className="mt-1 mb-4 max-w-prose text-soft">
        Analistas verificam alvos e tratam os problemas. Administradores também autorizam alvos, liberam redes e gerenciam a equipe.
      </p>
      <ErrorText error={error ?? update.error ?? reset.error} />
      {!data && !error && <Loading />}
      <ul className="mb-5 divide-y divide-line">
        {data?.map((user) => (
          <li key={user.id} className="flex flex-wrap items-center justify-between gap-x-6 gap-y-2 py-3">
            <div className="min-w-0">
              <p className={`font-semibold break-words ${user.is_active ? '' : 'text-soft'}`}>
                {user.name}
                {user.id === me.id && ' (você)'}
                {!user.is_active && ' (sem acesso)'}
              </p>
              <p className="text-sm break-all text-soft">
                {user.email}, {roleLabel[user.role].toLowerCase()}. {user.last_login_at ? `Último acesso em ${formatDate(user.last_login_at)}` : 'Nunca entrou'}
              </p>
            </div>
            {user.id !== me.id && (
              <div className="flex flex-wrap gap-1">
                <Button variant="quiet" onClick={() => update.mutate({ id: user.id, role: user.role === 'admin' ? 'analyst' : 'admin' })}>
                  {user.role === 'admin' ? 'Tornar analista' : 'Tornar administrador'}
                </Button>
                <Button variant="quiet" onClick={() => reset.mutate(user)}>
                  Nova senha
                </Button>
                <Button variant="quiet" onClick={() => update.mutate({ id: user.id, is_active: !user.is_active })}>
                  {user.is_active ? 'Remover acesso' : 'Devolver acesso'}
                </Button>
              </div>
            )}
          </li>
        ))}
      </ul>
      {shared && (
        <div className="mb-5">
          <Success>
            <span>
              Senha provisória de {shared.email}: <code className="font-mono font-bold select-all">{shared.password}</code>. Anote agora, porque ela não aparece de novo.
            </span>
          </Success>
        </div>
      )}
      <form onSubmit={submit} className="space-y-4">
        <div className="grid gap-4 sm:grid-cols-3">
          <Field label="Nome" required maxLength={120} value={name} onChange={(e) => setName(e.target.value)} />
          <Field label="E-mail" type="email" required value={email} onChange={(e) => setEmail(e.target.value)} />
          <Select label="Perfil" value={role} onChange={(e) => setRole(e.target.value as Role)}>
            <option value="analyst">Analista</option>
            <option value="admin">Administrador</option>
          </Select>
        </div>
        <ErrorText error={create.error} />
        <Button type="submit" disabled={create.isPending}>
          Adicionar pessoa
        </Button>
      </form>
    </Panel>
  )
}
