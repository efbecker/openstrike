import { useMutation, useQueryClient } from '@tanstack/react-query'
import { type FormEvent, useState } from 'react'
import { api, type User } from '../api'
import { Button, ErrorText, Field, PageTitle, Panel, Success } from '../components/ui'
import { roleLabel } from '../labels'
import { useUser } from '../session'

export function ChangePassword({ onChanged }: { onChanged: (user: User) => void }) {
  const [current, setCurrent] = useState('')
  const [next, setNext] = useState('')
  const [repeat, setRepeat] = useState('')
  const change = useMutation({
    mutationFn: async () => {
      if (next !== repeat) throw new Error('As duas senhas novas estão diferentes.')
      return api<User>('/auth/password', 'POST', { current_password: current, new_password: next })
    },
    onSuccess: (user) => {
      setCurrent('')
      setNext('')
      setRepeat('')
      onChanged(user)
    },
  })
  const submit = (event: FormEvent) => {
    event.preventDefault()
    change.mutate()
  }
  return (
    <form onSubmit={submit} className="space-y-4">
      <Field label="Senha atual" type="password" autoComplete="current-password" required value={current} onChange={(e) => setCurrent(e.target.value)} />
      <Field label="Nova senha" type="password" autoComplete="new-password" required minLength={12} hint="Pelo menos 12 caracteres. Uma frase funciona bem." value={next} onChange={(e) => setNext(e.target.value)} />
      <Field label="Repita a nova senha" type="password" autoComplete="new-password" required value={repeat} onChange={(e) => setRepeat(e.target.value)} />
      <ErrorText error={change.error} />
      {change.isSuccess && <Success>Senha trocada. Os outros dispositivos foram desconectados.</Success>}
      <Button type="submit" disabled={change.isPending}>
        Trocar senha
      </Button>
    </form>
  )
}

export function Account() {
  const user = useUser()
  const client = useQueryClient()
  return (
    <>
      <PageTitle title={user.name}>
        {user.email}, {roleLabel[user.role].toLowerCase()}
      </PageTitle>
      <Panel className="max-w-lg">
        <h2 className="mb-4 text-lg font-bold">Trocar senha</h2>
        <ChangePassword onChanged={(u) => client.setQueryData(['me'], u)} />
      </Panel>
    </>
  )
}
