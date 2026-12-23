import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { type FormEvent, useState } from 'react'
import { Link } from 'react-router'
import { api, type Target } from '../api'
import { Button, ButtonLink, Check, Empty, ErrorText, Field, Loading, PageTitle, Panel, Score } from '../components/ui'
import { formatDate } from '../labels'
import { useUser } from '../session'

const portsHint = 'Separe por vírgula. As portas do próprio site já contam. Com a lista, o relatório avisa quando surgir uma porta nova.'
const parsePorts = (text: string) => {
  const ports = text.split(/[\s,;]+/).filter(Boolean).map(Number)
  return ports.length > 0 ? ports : null
}

export function Targets() {
  const admin = useUser().role === 'admin'
  const [adding, setAdding] = useState(false)
  const { data, error } = useQuery({ queryKey: ['targets'], queryFn: () => api<Target[]>('/targets') })
  if (error) return <ErrorText error={error} />
  if (!data) return <Loading />
  return (
    <>
      <PageTitle title="Alvos autorizados" action={admin && !adding && <Button onClick={() => setAdding(true)}>Autorizar alvo</Button>}>
        O OpenStrike só verifica os endereços desta lista.
      </PageTitle>
      {adding && <NewTarget onClose={() => setAdding(false)} />}
      {data.length === 0 && !adding && (
        <Panel>
          <Empty title="Nenhum alvo ainda">
            {admin ? 'Autorize o primeiro site ou servidor para começar.' : 'Peça a um administrador para autorizar o primeiro endereço.'}
          </Empty>
        </Panel>
      )}
      <ul className="space-y-3">
        {data.map((target) => (
          <TargetRow key={target.id} target={target} admin={admin} />
        ))}
      </ul>
    </>
  )
}

function NewTarget({ onClose }: { onClose: () => void }) {
  const client = useQueryClient()
  const [address, setAddress] = useState('')
  const [name, setName] = useState('')
  const [tags, setTags] = useState('')
  const [ports, setPorts] = useState('')
  const [note, setNote] = useState('')
  const [subdomains, setSubdomains] = useState(false)
  const [confirmed, setConfirmed] = useState(false)
  const create = useMutation({
    mutationFn: () =>
      api<Target>('/targets', 'POST', {
        address,
        name,
        tags: tags.split(',').map((t) => t.trim()).filter(Boolean),
        expected_ports: parsePorts(ports),
        include_subdomains: subdomains,
        authorization_note: note,
        authorization_confirmed: confirmed,
      }),
    onSuccess: async () => {
      await client.invalidateQueries({ queryKey: ['targets'] })
      client.invalidateQueries({ queryKey: ['dashboard'] })
      onClose()
    },
  })
  const submit = (event: FormEvent) => {
    event.preventDefault()
    create.mutate()
  }
  return (
    <Panel className="mb-6">
      <h2 className="mb-4 text-lg font-bold">Autorizar alvo</h2>
      <form onSubmit={submit} className="space-y-4">
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Endereço" required autoFocus placeholder="www.exemplo.com.br" hint="Domínio, IP ou URL. Inclua a porta se não for a padrão." value={address} onChange={(e) => setAddress(e.target.value)} />
          <Field label="Nome (opcional)" maxLength={120} placeholder="Portal do cliente" value={name} onChange={(e) => setName(e.target.value)} />
        </div>
        <Field label="Quem autorizou e por quê" required minLength={5} maxLength={2000} placeholder="Chamado 1234, aprovado pela equipe de infraestrutura" value={note} onChange={(e) => setNote(e.target.value)} />
        <Field label="Etiquetas (opcional)" placeholder="produção, externo" hint="Separe por vírgula." value={tags} onChange={(e) => setTags(e.target.value)} />
        <PortsField value={ports} onChange={setPorts} />
        <Check checked={subdomains} onChange={(e) => setSubdomains(e.target.checked)}>
          Seguir redirecionamentos para subdomínios, como de exemplo.com.br para www.exemplo.com.br
        </Check>
        <Check required checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)}>
          Confirmo que temos autorização para verificar este endereço.
        </Check>
        <ErrorText error={create.error} />
        <div className="flex gap-3">
          <Button type="submit" disabled={create.isPending || !confirmed}>
            Autorizar alvo
          </Button>
          <Button variant="secondary" onClick={onClose}>
            Cancelar
          </Button>
        </div>
      </form>
    </Panel>
  )
}

function PortsField({ value, onChange }: { value: string; onChange: (value: string) => void }) {
  return <Field label="Portas esperadas (opcional)" placeholder="22, 25, 993" pattern="[0-9\s,;]*" title="Só números, separados por vírgula" hint={portsHint} value={value} onChange={(e) => onChange(e.target.value)} />
}

function ExpectedPorts({ target, onClose }: { target: Target; onClose: () => void }) {
  const client = useQueryClient()
  const [ports, setPorts] = useState(target.expected_ports?.join(', ') ?? '')
  const save = useMutation({
    mutationFn: () => api(`/targets/${target.id}`, 'PATCH', { expected_ports: parsePorts(ports) }),
    onSuccess: async () => {
      await client.invalidateQueries({ queryKey: ['targets'] })
      onClose()
    },
  })
  const submit = (event: FormEvent) => {
    event.preventDefault()
    save.mutate()
  }
  return (
    <form onSubmit={submit} className="mt-4 space-y-3 border-t border-line pt-4">
      <PortsField value={ports} onChange={setPorts} />
      <ErrorText error={save.error} />
      <div className="flex gap-3">
        <Button type="submit" disabled={save.isPending}>
          Salvar portas
        </Button>
        <Button variant="secondary" onClick={onClose}>
          Cancelar
        </Button>
      </div>
    </form>
  )
}

function TargetRow({ target, admin }: { target: Target; admin: boolean }) {
  const client = useQueryClient()
  const [editing, setEditing] = useState(false)
  const toggle = useMutation({
    mutationFn: () => api(`/targets/${target.id}`, 'PATCH', { is_active: !target.is_active }),
    onSuccess: () => client.invalidateQueries({ queryKey: ['targets'] }),
  })
  return (
    <li className="rounded-xl border border-line bg-white p-4 sm:px-5">
      <div className="flex flex-wrap items-center gap-x-6 gap-y-3">
        <div className="min-w-0 flex-1 basis-60">
          <h2 className={`font-bold break-words ${target.is_active ? '' : 'text-soft'}`}>
            {target.name}
            {!target.is_active && ' (desativado)'}
          </h2>
          <p className="text-sm break-all text-soft">
            {target.address}
            {target.include_subdomains && ' e subdomínios'}
          </p>
          {target.tags.length > 0 && (
            <ul className="mt-1.5 flex flex-wrap gap-1.5">
              {target.tags.map((tag) => (
                <li key={tag} className="rounded bg-info-tint px-1.5 py-0.5 text-xs font-semibold text-info">
                  {tag}
                </li>
              ))}
            </ul>
          )}
        </div>
        {target.last_scan_id ? (
          <Link to={`/verificacoes/${target.last_scan_id}`} className="text-sm hover:underline">
            <Score value={target.last_score} />
            <span className="block text-soft">{formatDate(target.last_scan_at)}</span>
          </Link>
        ) : (
          <p className="text-sm text-soft">Ainda não verificado</p>
        )}
        <div className="flex gap-2">
          {target.is_active && <ButtonLink variant="secondary" to={`/verificacoes/nova?alvo=${target.id}`}>Verificar</ButtonLink>}
          {admin && !editing && (
            <Button variant="quiet" onClick={() => setEditing(true)}>
              Portas
            </Button>
          )}
          {admin && (
            <Button variant="quiet" disabled={toggle.isPending} onClick={() => toggle.mutate()}>
              {target.is_active ? 'Desativar' : 'Reativar'}
            </Button>
          )}
        </div>
      </div>
      <p className="mt-3 border-t border-line pt-3 text-sm break-words text-soft">
        Autorizado por {target.authorized_by?.name ?? 'usuário removido'} em {formatDate(target.authorized_at)}. {target.authorization_note}
        {target.expected_ports && <span className="block">Portas esperadas: {target.expected_ports.join(', ')}</span>}
      </p>
      {editing && <ExpectedPorts target={target} onClose={() => setEditing(false)} />}
      {toggle.error && <ErrorText error={toggle.error} />}
    </li>
  )
}
