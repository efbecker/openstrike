import { useMutation } from '@tanstack/react-query'
import { type FormEvent, useState } from 'react'
import { api, type User } from '../api'
import { Button, ErrorText, Field } from '../components/ui'

export function Login({ onLogin }: { onLogin: (user: User) => void }) {
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const login = useMutation({
    mutationFn: () => api<User>('/auth/login', 'POST', { email, password }),
    onSuccess: onLogin,
  })
  const submit = (event: FormEvent) => {
    event.preventDefault()
    login.mutate()
  }
  return (
    <main className="mx-auto flex min-h-dvh max-w-sm flex-col justify-center px-4 py-12">
      <img src="/favicon.svg" alt="" className="mb-5 size-11" />
      <h1 className="text-2xl font-bold tracking-tight">Entrar no OpenStrike</h1>
      <p className="mt-1 mb-7 text-soft">Verificação de segurança dos sistemas autorizados pelo NOC.</p>
      <form onSubmit={submit} className="space-y-4">
        <Field label="E-mail" type="email" autoComplete="username" required autoFocus value={email} onChange={(e) => setEmail(e.target.value)} />
        <Field label="Senha" type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} />
        <ErrorText error={login.error} />
        <Button type="submit" className="w-full" disabled={login.isPending}>
          {login.isPending ? 'Entrando…' : 'Entrar'}
        </Button>
      </form>
      <p className="mt-6 text-sm text-soft">Esqueceu a senha? Peça uma nova a um administrador.</p>
    </main>
  )
}
