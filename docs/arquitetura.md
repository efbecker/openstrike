# Arquitetura

```
Navegador ── HTTPS ──> Apache ──┬── arquivos estáticos (React)
                                └── /api ──> FastAPI ──> PostgreSQL <── worker ──┬──> alvo autorizado
                                                                                 └──> API do Claude (opcional)
```

A API nunca acessa um alvo durante um scan. Ela grava o pedido no banco e o worker, um processo separado, executa. Reiniciar a API não interrompe verificações.

## Pastas

```
backend/
  openstrike/
    api/            rotas HTTP e controle de acesso
    scanners/       http.py, tls.py e o cliente HTTP protegido
    catalog.py      textos de cada checagem: por que importa e como corrigir
    ai.py           conversa com a API do Claude: instruções, formato da resposta e erros
    analysis.py     fila das análises e montagem do que é enviado
    vault.py        criptografia da chave de API
    redact.py       mascara credenciais antes do envio
    netguard.py     proteção anti-SSRF
    scope.py        leitura do endereço e regra de escopo
    results.py      gravação do resultado e ciclo de vida dos achados
    scoring.py      cálculo do score
    worker.py       fila e execução
    models.py       tabelas
  migrations/       Alembic
frontend/src/       telas em pages/, componentes em components/
deploy/             instalador, Apache e systemd
```

## Banco

| Tabela | Conteúdo |
| --- | --- |
| `users`, `user_sessions` | Equipe e sessões. Do token de sessão, só o hash é guardado. |
| `allowed_networks` | Faixas internas liberadas por um administrador. |
| `targets` | Alvos autorizados, com quem autorizou e por quê. |
| `scans`, `scan_modules` | Pedido, fila, progresso, score e o que cada módulo conseguiu verificar. |
| `findings` | Identidade de um problema em um alvo e seu status. Vale entre verificações. |
| `finding_occurrences` | O problema como foi visto em um scan, com evidência e textos daquele momento. |
| `finding_events`, `finding_feedback` | Histórico de status e avaliações da equipe. |
| `ai_providers` | Modelo escolhido e chave de API criptografada. |
| `ai_analyses` | Análise da IA de cada scan, com estado, modelo e tokens usados. |
| `audit_logs` | Quem fez o quê, quando e de qual IP. |

## Decisões

**Um servidor, sem microsserviços.** O OpenStrike é uma aplicação só, instalada direto no Debian: um código, um banco e dois processos do systemd (API e worker). Não usa Docker, Redis nem serviço de fila. Novas funções entram como módulos deste mesmo código.

**Fila no PostgreSQL.** O worker pega o próximo scan com `FOR UPDATE SKIP LOCKED`. Um sinal a cada 2 segundos mostra que ele está vivo. Depois de 60 segundos sem sinal, o scan volta à fila uma vez. Na segunda falha, é encerrado com erro.

**Anti-SSRF.** Cada conexão resolve o nome, valida o IP e conecta no próprio IP validado, inclusive a cada redirecionamento. Loopback e metadados de nuvem só abrem se a faixa liberada estiver dentro deles, então liberar uma rede ampla não os expõe. Redirecionamento para fora do escopo não é seguido.

**Falha não é aprovação.** Cada módulo informa quais checagens concluiu. Um problema só é marcado como resolvido se a checagem dele rodou e não o encontrou. Se parte falhou, o relatório avisa que o score é parcial.

**Risco aceito persiste.** O status fica no achado, e não no scan. O achado reabre se a severidade aumentar.

**Score.** Começa em 100 e desconta por severidade, com um teto por grupo. Um problema crítico limita o score a 39 e um alto, a 69. Aceitar um risco não muda o score, porque o problema continua lá. A IA nunca participa do cálculo.

**Segredos do alvo.** Valores de cookies e o conteúdo de arquivos expostos não são guardados.

**A IA vem depois e fica à parte.** O scan termina e o relatório já aparece. A análise entra em outra fila, no mesmo worker, e é gravada em `ai_analyses`, sem tocar em achados, severidade, status ou score. Se o Claude falhar, o relatório continua completo e a análise pode ser pedida de novo.

**Resposta da IA validada.** O Claude responde em um formato fixo, conferido com Pydantic. Referências a achados que não existem são descartadas. O texto coletado do alvo é tratado como dado, e a tela mostra tudo como texto simples.

**O que sai do servidor.** Endereço e etiquetas do alvo, dados dos módulos, achados com evidência, observações e avaliações da equipe. Nomes, e-mails e a justificativa da autorização não são enviados. Credenciais reconhecidas são mascaradas, mas essa máscara não é uma garantia.

**Relatório para o cliente.** O navegador monta o HTML com os mesmos dados da tela (`frontend/src/client-report/`), então não há rota nova na API. O arquivo leva estilo e fonte embutidos, não tem JavaScript e traz uma CSP que bloqueia scripts e rede, porque parte do texto vem do alvo. Quem pediu a verificação, avaliações, comentários e histórico ficam de fora. A análise da IA pode ser retirada antes de baixar, porque ela é escrita a partir das observações da equipe.

**Chave de API.** Fica criptografada com Fernet. A chave que a abre está em `/etc/openstrike/openstrike.env`, fora do banco. A API devolve só os 4 últimos caracteres.

**A IA aprende pelo contexto.** Cada análise leva até 3 avaliações recentes da equipe por tipo de achado. Não há treinamento de modelo.

**TLS com sslyze.** O OpenSSL do Debian não fala mais protocolos antigos, então não serve para testá-los. O sslyze roda como processo separado, com argumentos em lista e tempo limite. Ele usa a licença AGPL-3.0: avalie isso antes de distribuir o OpenStrike ou oferecê-lo como serviço a terceiros.

**Sessão no servidor, e não JWT.** Logout, troca de senha e remoção de acesso valem na hora.
