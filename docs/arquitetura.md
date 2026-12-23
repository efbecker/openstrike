# Arquitetura

```
Navegador ── HTTPS ──> Apache ──┬── arquivos estáticos (React)
                                └── /api ──> FastAPI ──> PostgreSQL <── worker ──> alvo autorizado
```

A API nunca acessa um alvo durante um scan. Ela grava o pedido no banco e o worker, um processo separado, executa. Reiniciar a API não interrompe verificações.

## Pastas

```
backend/
  openstrike/
    api/            rotas HTTP e controle de acesso
    scanners/       http.py, tls.py e o cliente HTTP protegido
    catalog.py      textos de cada checagem: por que importa e como corrigir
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
| `audit_logs` | Quem fez o quê, quando e de qual IP. |

As tabelas de provedores e de análise de IA entram com a integração do Claude. A análise ficará separada da evidência.

## Decisões

**Um servidor, sem microsserviços.** O OpenStrike é uma aplicação só, instalada direto no Debian: um código, um banco e dois processos do systemd (API e worker). Não usa Docker, Redis nem serviço de fila. Novas funções entram como módulos deste mesmo código.

**Fila no PostgreSQL.** O worker pega o próximo scan com `FOR UPDATE SKIP LOCKED`. Um sinal a cada 2 segundos mostra que ele está vivo. Depois de 60 segundos sem sinal, o scan volta à fila uma vez. Na segunda falha, é encerrado com erro.

**Anti-SSRF.** Cada conexão resolve o nome, valida o IP e conecta no próprio IP validado, inclusive a cada redirecionamento. Loopback e metadados de nuvem só abrem se a faixa liberada estiver dentro deles, então liberar uma rede ampla não os expõe. Redirecionamento para fora do escopo não é seguido.

**Falha não é aprovação.** Cada módulo informa quais checagens concluiu. Um problema só é marcado como resolvido se a checagem dele rodou e não o encontrou. Se parte falhou, o relatório avisa que o score é parcial.

**Risco aceito persiste.** O status fica no achado, e não no scan. O achado reabre se a severidade aumentar.

**Score.** Começa em 100 e desconta por severidade, com um teto por grupo. Um problema crítico limita o score a 39 e um alto, a 69. Aceitar um risco não muda o score, porque o problema continua lá. A IA nunca participa do cálculo.

**Segredos do alvo.** Valores de cookies e o conteúdo de arquivos expostos não são guardados.

**TLS com sslyze.** O OpenSSL do Debian não fala mais protocolos antigos, então não serve para testá-los. O sslyze roda como processo separado, com argumentos em lista e tempo limite. Ele usa a licença AGPL-3.0: avalie isso antes de distribuir o OpenStrike ou oferecê-lo como serviço a terceiros.

**Sessão no servidor, e não JWT.** Logout, troca de senha e remoção de acesso valem na hora.
