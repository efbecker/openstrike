import { LogOut } from 'lucide-react'
import { useQueryClient } from '@tanstack/react-query'
import { Link, NavLink, Route, Routes } from 'react-router'
import { api } from './api'
import { ButtonLink, Empty } from './components/ui'
import { Account } from './pages/Account'
import { Audit } from './pages/Audit'
import { Home } from './pages/Home'
import { NewScan } from './pages/NewScan'
import { ReportPage } from './pages/Report'
import { Scans } from './pages/Scans'
import { Settings } from './pages/Settings'
import { Targets } from './pages/Targets'
import { useUser } from './session'

export function App() {
  const user = useUser()
  const client = useQueryClient()
  const admin = user.role === 'admin'
  const links = [
    ['/', 'Painel'],
    ['/verificacoes', 'Verificações'],
    ['/alvos', 'Alvos'],
    ...(admin
      ? [
          ['/configuracoes', 'Configurações'],
          ['/auditoria', 'Auditoria'],
        ]
      : []),
  ] as [string, string][]

  async function leave() {
    await api('/auth/logout', 'POST').catch(() => undefined)
    client.clear()
    window.location.assign('/')
  }

  return (
    <>
      <header className="border-b border-line bg-white">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center gap-x-6 gap-y-1 px-4 py-2.5 sm:px-6">
          <Link to="/" className="flex items-center gap-2.5 font-bold">
            <img src="/favicon.svg" alt="" className="size-7" />
            OpenStrike
          </Link>
          <nav aria-label="Principal" className="order-last -mx-2 flex w-full gap-1 overflow-x-auto md:order-none md:mx-0 md:w-auto">
            {links.map(([to, label]) => (
              <NavLink
                key={to}
                to={to}
                end={to === '/'}
                className={({ isActive }) =>
                  `rounded-lg px-3 py-2 text-sm font-semibold whitespace-nowrap ${isActive ? 'bg-brand-tint text-brand-dark' : 'text-soft hover:text-ink'}`
                }
              >
                {label}
              </NavLink>
            ))}
          </nav>
          <div className="ml-auto flex items-center gap-1 text-sm">
            <Link to="/conta" className="max-w-40 truncate rounded-lg px-3 py-2 font-semibold hover:bg-page">
              {user.name}
            </Link>
            <button type="button" onClick={leave} aria-label="Sair" title="Sair" className="rounded-lg p-2.5 text-soft hover:bg-page">
              <LogOut className="size-4.5" aria-hidden />
            </button>
          </div>
        </div>
      </header>
      <main className="mx-auto max-w-6xl px-4 py-8 sm:px-6">
        <Routes>
          <Route index element={<Home />} />
          <Route path="verificacoes" element={<Scans />} />
          <Route path="verificacoes/nova" element={<NewScan />} />
          <Route path="verificacoes/:id" element={<ReportPage />} />
          <Route path="alvos" element={<Targets />} />
          <Route path="conta" element={<Account />} />
          {admin && <Route path="configuracoes" element={<Settings />} />}
          {admin && <Route path="auditoria" element={<Audit />} />}
          <Route
            path="*"
            element={
              <Empty title="Página não encontrada" action={<ButtonLink to="/">Ir para o painel</ButtonLink>}>
                O endereço pode ter mudado ou exigir perfil de administrador.
              </Empty>
            }
          />
        </Routes>
      </main>
    </>
  )
}
