import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { type FormEvent, useState } from 'react'
import { type AiConnection, type AiSettings, api } from '../api'
import { Button, Check, ErrorText, Field, Loading, Panel, Select, Success } from '../components/ui'

export function AiPanel() {
  const { data, error } = useQuery({ queryKey: ['ai-settings'], queryFn: () => api<AiSettings | null>('/ai/settings') })
  return (
    <Panel>
      <h2 className="text-lg font-bold">Análise por IA</h2>
      <p className="mt-1 mb-4 max-w-prose text-soft">
        O Claude lê os achados de cada verificação e escreve o resumo, as prioridades e a correção. O uso é cobrado na sua conta do{' '}
        <a href="https://platform.claude.com/settings/keys" target="_blank" rel="noreferrer" className="font-semibold text-brand">
          Claude Console
        </a>
        , onde você cria a chave de API.
      </p>
      <ErrorText error={error} />
      {data === undefined && !error && <Loading />}
      {data !== undefined && <AiForm key={data?.updated_at ?? 'new'} saved={data} />}
    </Panel>
  )
}

function AiForm({ saved }: { saved: AiSettings | null }) {
  const client = useQueryClient()
  const [key, setKey] = useState('')
  const [replacing, setReplacing] = useState(false)
  const [removing, setRemoving] = useState(false)
  const [model, setModel] = useState(saved?.model ?? '')
  const [active, setActive] = useState(saved?.is_active ?? true)
  const typing = !saved || replacing
  const newKey = typing && key.trim() ? key.trim() : undefined

  const refresh = () => Promise.all(['ai-settings', 'ai', 'scan'].map((name) => client.invalidateQueries({ queryKey: [name] })))
  const test = useMutation({
    mutationFn: () => api<AiConnection>('/ai/test', 'POST', { api_key: newKey, model: newKey ? undefined : model }),
    // Uma chave nova pode não ter acesso ao modelo que já estava escolhido.
    onSuccess: (result) => setModel((current) => (result.models.some((m) => m.id === current) ? current : result.model)),
  })
  const save = useMutation({ mutationFn: () => api('/ai/settings', 'PUT', { api_key: newKey, model, is_active: active }), onSuccess: refresh })
  const remove = useMutation({ mutationFn: () => api('/ai/settings', 'DELETE'), onSuccess: refresh })
  const busy = test.isPending || save.isPending || remove.isPending
  const models = test.data?.models ?? (saved ? [{ id: saved.model, name: saved.model }] : [])
  const changed = Boolean(newKey) || model !== saved?.model || active !== saved?.is_active

  const submit = (event: FormEvent) => {
    event.preventDefault()
    save.mutate()
  }
  return (
    <form onSubmit={submit} className="space-y-4">
      {typing ? (
        <Field
          label="Chave de API do Claude"
          type="password"
          autoComplete="off"
          spellCheck={false}
          required
          placeholder="sk-ant-…"
          hint="Ela é guardada criptografada e não aparece de novo depois de salva."
          value={key}
          onChange={(e) => {
            setKey(e.target.value)
            test.reset()
          }}
        />
      ) : (
        <div className="flex flex-wrap items-center justify-between gap-3">
          <p>
            <span className="block text-sm font-semibold">Chave de API do Claude</span>
            <code className="font-mono">sk-ant-••••{saved.key_last4}</code>
          </p>
          <div className="flex flex-wrap gap-1">
            <Button variant="quiet" disabled={busy} onClick={() => setReplacing(true)}>
              Trocar chave
            </Button>
            <Button variant="quiet" disabled={busy} onClick={() => (removing ? remove.mutate() : setRemoving(true))}>
              {removing ? 'Confirmar remoção' : 'Remover chave'}
            </Button>
          </div>
        </div>
      )}
      {models.length > 0 && (
        <div>
          <Select label="Modelo" value={model} onChange={(e) => setModel(e.target.value)}>
            {models.map((m) => (
              <option key={m.id} value={m.id}>
                {m.name}
              </option>
            ))}
          </Select>
          <p className="mt-1.5 text-sm text-soft">
            {test.data ? 'Sonnet é um bom padrão. Opus custa mais e ajuda em relatórios complexos.' : 'Para escolher outro modelo, teste a conexão.'}
          </p>
        </div>
      )}
      {saved && (
        <Check checked={active} onChange={(e) => setActive(e.target.checked)}>
          Permitir que a equipe use a análise por IA
        </Check>
      )}
      {test.isSuccess && <Success>Conexão funcionando. {saved && !changed ? '' : 'Confira o modelo e salve.'}</Success>}
      <ErrorText error={test.error ?? save.error ?? remove.error} />
      <div className="flex flex-wrap gap-3">
        <Button variant={typing && !test.isSuccess ? 'primary' : 'secondary'} disabled={busy || (typing && !newKey)} onClick={() => test.mutate()}>
          {test.isPending ? 'Testando…' : 'Testar conexão'}
        </Button>
        {(saved || test.isSuccess) && (
          <Button type="submit" variant={typing && !test.isSuccess ? 'secondary' : 'primary'} disabled={busy || !changed || !model || (typing && !newKey)}>
            {save.isPending ? 'Salvando…' : 'Salvar'}
          </Button>
        )}
        {replacing && (
          <Button variant="quiet" disabled={busy} onClick={() => { setReplacing(false); setKey(''); test.reset() }}>
            Manter a chave atual
          </Button>
        )}
      </div>
    </form>
  )
}
