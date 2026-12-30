import { useMutation } from '@tanstack/react-query'
import { type FormEvent, useState } from 'react'
import { api, type User } from '../api'
import background from '../assets/login.webp'
import backgroundMobile from '../assets/login-celular.webp'
import { Button, ErrorText, Field } from '../components/ui'

const checks = [
  ['Web', 'Cabeçalhos, cookies e arquivos expostos'],
  ['TLS', 'Protocolos, cifras e certificado'],
  ['Portas', 'O que está aberto e não deveria estar'],
]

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
    <main className="relative isolate min-h-dvh bg-[#0c3238]">
      <picture>
        <source media="(max-width: 639px), (orientation: portrait)" srcSet={backgroundMobile} />
        <img src={background} alt="" className="fixed inset-0 -z-10 size-full object-cover portrait:object-[50%_22%] landscape:object-[80%_50%]" />
      </picture>
      {/* Escurece o lado do texto, para ele continuar legível sobre o céu. */}
      <div className="fixed inset-0 -z-10 bg-linear-to-r from-[#061d22]/75 via-[#061d22]/35 via-45% to-transparent to-65%" />

      {/* Em pé, o texto fica em cima e o formulário embaixo. Deitado, ficam lado a lado, com o farol no meio. */}
      <div className="mx-auto flex min-h-dvh max-w-[120rem] flex-col justify-between gap-8 sm:landscape:flex-row sm:landscape:items-center sm:landscape:px-[5vw] sm:landscape:py-8">
        <section className="px-5 pt-7 text-white sm:portrait:px-10 sm:portrait:pt-12 sm:landscape:max-w-[34rem] sm:landscape:px-0 sm:landscape:pt-0">
          <p className="flex items-center gap-2.5 text-lg font-bold">
            <img src="/favicon.svg" alt="" className="size-9" />
            OpenStrike
          </p>
          <h1 className="mt-6 max-w-[15rem] text-[1.75rem] leading-[1.12] max-[359px]:text-2xl font-bold tracking-tight sm:max-w-sm sm:text-4xl lg:mt-8 lg:landscape:max-w-md xl:landscape:max-w-none xl:landscape:text-[3.25rem]">
            Encontre as falhas antes que alguém as explore.
          </h1>
          <p className="mt-5 hidden max-w-[27rem] text-lg leading-relaxed text-white/90 lg:landscape:block">
            O OpenStrike verifica sites e servidores autorizados, sem alterar nada neles, e entrega um relatório em português com a evidência, o motivo e
            a correção.
          </p>
          <dl className="mt-8 hidden max-w-[27rem] space-y-3 lg:landscape:block">
            {checks.map(([name, detail]) => (
              <div key={name} className="grid grid-cols-[5.5rem_1fr] border-t border-white/25 pt-3">
                <dt className="font-semibold">{name}</dt>
                <dd className="text-white/85">{detail}</dd>
              </div>
            ))}
          </dl>
        </section>

        <section className="w-full shrink-0 rounded-t-2xl bg-white px-5 pt-7 pb-8 shadow-2xl shadow-black/30 sm:rounded-2xl sm:p-8 sm:portrait:mx-auto sm:portrait:mb-10 sm:portrait:max-w-md sm:landscape:w-[22rem] xl:landscape:w-96">
          <h2 className="mb-5 text-2xl font-bold tracking-tight">Entrar</h2>
          <form onSubmit={submit} className="space-y-4">
            <Field label="E-mail" type="email" autoComplete="username" required autoFocus value={email} onChange={(e) => setEmail(e.target.value)} />
            <Field label="Senha" type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} />
            <ErrorText error={login.error} />
            <Button type="submit" className="w-full" disabled={login.isPending}>
              {login.isPending ? 'Entrando…' : 'Entrar'}
            </Button>
          </form>
          <p className="mt-6 text-sm text-soft">Esqueceu a senha? Peça uma nova a um administrador.</p>
        </section>
      </div>
    </main>
  )
}
