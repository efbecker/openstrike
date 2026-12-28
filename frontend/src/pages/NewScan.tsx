import { useMutation, useQuery } from '@tanstack/react-query'
import { type FormEvent, useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router'
import { api, type Profile, type Scan, type Target } from '../api'
import { Button, ButtonLink, Check, Empty, ErrorText, Loading, PageTitle, Panel, Select } from '../components/ui'
import { profileLabel } from '../labels'
import { useUser } from '../session'

const profiles: { id: Profile; time: string; text: string }[] = [
  {
    id: 'quick',
    time: 'Menos de 1 minuto',
    text: 'Cabeçalhos, cookies, CORS, HTTPS, certificado, protocolos e cifras TLS, e os arquivos expostos mais graves.',
  },
  {
    id: 'discreet',
    time: 'De 1 a 3 minutos',
    text: 'Tudo do Rápido, mais 23 portas sensíveis e as esperadas do alvo, testadas devagar, uma de cada vez. Raramente dispara o firewall, mas não acha portas fora da lista.',
  },
  {
    id: 'web_full',
    time: 'Alguns minutos',
    text: 'Tudo do Rápido, mais backups e configurações expostos, listagem de pastas, falhas conhecidas de TLS e as 1.000 portas TCP mais comuns.',
  },
  {
    id: 'infra',
    time: 'De 3 a 10 minutos',
    text: 'Tudo do Completo, mas com todas as 65.535 portas TCP. Serve também para servidores sem site.',
  },
]

export function NewScan() {
  const user = useUser()
  const navigate = useNavigate()
  const [params] = useSearchParams()
  const [targetId, setTargetId] = useState(params.get('alvo') ?? '')
  const [profile, setProfile] = useState<Profile>('quick')
  const [confirmed, setConfirmed] = useState(false)
  const [useAi, setUseAi] = useState(true)
  const ai = useQuery({ queryKey: ['ai'], queryFn: () => api<{ available: boolean }>('/ai') })
  const available = ai.data?.available ?? false
  const targets = useQuery({ queryKey: ['targets'], queryFn: () => api<Target[]>('/targets') })
  const start = useMutation({
    mutationFn: () => api<Scan>('/scans', 'POST', { target_id: targetId, profile, authorization_confirmed: confirmed, use_ai: available && useAi }),
    onSuccess: (scan) => navigate(`/verificacoes/${scan.id}`),
  })
  if (targets.error) return <ErrorText error={targets.error} />
  if (!targets.data) return <Loading />
  const active = targets.data.filter((t) => t.is_active)
  const target = active.find((t) => t.id === targetId)
  if (active.length === 0)
    return (
      <Panel>
        <Empty title="Nenhum alvo autorizado" action={user.role === 'admin' && <ButtonLink to="/alvos">Autorizar um alvo</ButtonLink>}>
          Um administrador precisa autorizar o endereço antes da primeira verificação.
        </Empty>
      </Panel>
    )

  const submit = (event: FormEvent) => {
    event.preventDefault()
    start.mutate()
  }
  return (
    <div className="mx-auto max-w-2xl">
      <PageTitle title="Nova verificação">O OpenStrike só lê o que o servidor já responde. Ele não altera nada no alvo.</PageTitle>
      <form onSubmit={submit}>
        <Panel className="space-y-7">
          <div>
            <Select label="O que verificar" required value={target ? targetId : ''} onChange={(e) => { setTargetId(e.target.value); setConfirmed(false) }}>
              <option value="" disabled>
                Escolha um alvo autorizado
              </option>
              {active.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name === t.address ? t.name : `${t.name} (${t.address})`}
                </option>
              ))}
            </Select>
            {target?.include_subdomains && <p className="mt-1.5 text-sm text-soft">Redirecionamentos para subdomínios também serão seguidos.</p>}
          </div>
          <fieldset>
            <legend className="mb-1.5 text-sm font-semibold">Profundidade</legend>
            <div className="grid gap-3 sm:grid-cols-2">
              {profiles.map((p) => (
                <label
                  key={p.id}
                  className="cursor-pointer rounded-lg border border-line p-4 has-checked:border-brand has-checked:bg-brand-tint has-focus-visible:outline-2 has-focus-visible:outline-brand"
                >
                  <span className="flex items-center gap-2.5 font-bold">
                    <input type="radio" name="profile" checked={profile === p.id} onChange={() => setProfile(p.id)} className="size-4 accent-brand" />
                    {profileLabel[p.id]}
                  </span>
                  <span className="mt-1 block text-sm font-semibold text-soft">{p.time}</span>
                  <span className="mt-2 block text-sm">{p.text}</span>
                </label>
              ))}
            </div>
          </fieldset>
          {available ? (
            <Check checked={useAi} onChange={(e) => setUseAi(e.target.checked)}>
              <strong>Analisar com o Claude no final.</strong> Os achados e as evidências são enviados para a API da Anthropic. Senhas e tokens reconhecidos são mascarados antes.
            </Check>
          ) : (
            user.role === 'admin' &&
            ai.data && (
              <p className="text-sm text-soft">
                A análise por IA está desligada.{' '}
                <Link to="/configuracoes" className="font-semibold text-brand">
                  Ligar em Configurações
                </Link>
              </p>
            )
          )}
          {(profile === 'web_full' || profile === 'infra') && (
            <p className="text-sm text-soft">
              Testar muitas portas pode gerar alertas ou bloqueio no firewall do cliente ou no provedor, seja qual for a ferramenta. Avise os responsáveis e, se houver firewall ou IPS, peça para liberarem o IP do OpenStrike antes de começar.
            </p>
          )}
          <Check required checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)}>
            Confirmo que a verificação de <strong>{target?.address ?? 'este alvo'}</strong> está autorizada. Esta confirmação fica registrada em meu nome.
          </Check>
          <ErrorText error={start.error} />
          <Button type="submit" disabled={!target || !confirmed || start.isPending}>
            {start.isPending ? 'Iniciando…' : 'Iniciar verificação'}
          </Button>
        </Panel>
      </form>
    </div>
  )
}
