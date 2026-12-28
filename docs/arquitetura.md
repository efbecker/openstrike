# Arquitetura

```
Navegador ── HTTPS ──> Apache ──┬── arquivos estáticos (React)
                                └── /api ──> FastAPI ──> PostgreSQL <── worker ──┬──> alvo autorizado
                                                                                 ├──> API do Claude (opcional)
                                                                                 └──> NVD e CISA KEV
```

A API nunca acessa um alvo durante um scan. Ela grava o pedido no banco e o worker, um processo separado, executa. Reiniciar a API não interrompe verificações.

## Pastas

```
backend/
  openstrike/
    api/            rotas HTTP e controle de acesso
    scanners/       http.py, tls.py, ports.py e o cliente HTTP protegido
    catalog.py      textos de cada checagem: por que importa e como corrigir
    cves.py         liga versões e testes a CVEs, com a NVD e a CISA KEV
    ai.py           conversa com a API do Claude: instruções, formato da resposta e erros
    analysis.py     fila das análises e montagem do que é enviado
    vault.py        criptografia da chave de API
    redact.py       mascara credenciais antes do envio
    cdn.py          reconhece CDN na frente do alvo, com a lista de serviços
    netguard.py     proteção anti-SSRF
    scope.py        leitura do endereço e regra de escopo
    comparison.py   compara um scan com o anterior do mesmo perfil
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
| `targets` | Alvos autorizados, com quem autorizou, por quê e quais portas são esperadas. |
| `scans`, `scan_modules` | Pedido, fila, progresso, score e o que cada módulo conseguiu verificar. |
| `findings` | Identidade de um problema em um alvo e seu status. Vale entre verificações. |
| `finding_occurrences` | O problema como foi visto em um scan, com evidência e textos daquele momento. |
| `finding_events`, `finding_feedback` | Histórico de status e avaliações da equipe. |
| `cve_cache` | Cópia de até 24 horas do que a NVD e a CISA KEV publicam. |
| `ai_providers` | Modelo escolhido e chave de API criptografada. |
| `ai_analyses` | Análise da IA de cada scan, com estado, modelo e tokens usados. |
| `audit_logs` | Quem fez o quê, quando e de qual IP. |

## Decisões

**Um servidor, sem microsserviços.** O OpenStrike é uma aplicação só, instalada direto no Debian: um código, um banco e dois processos do systemd (API e worker). Não usa Docker, Redis nem serviço de fila. Novas funções entram como módulos deste mesmo código.

**Fila no PostgreSQL.** O worker pega o próximo scan com `FOR UPDATE SKIP LOCKED`. Um sinal a cada 2 segundos mostra que ele está vivo. Depois de 60 segundos sem sinal, o scan volta à fila uma vez. Na segunda falha, é encerrado com erro.

**Anti-SSRF.** Cada conexão resolve o nome, valida o IP e conecta no próprio IP validado, inclusive a cada redirecionamento. Loopback e metadados de nuvem só abrem se a faixa liberada estiver dentro deles, então liberar uma rede ampla não os expõe. Redirecionamento para fora do escopo não é seguido.

**Falha não é aprovação.** Cada módulo informa quais checagens concluiu. Um problema só é marcado como resolvido se a checagem dele rodou e não o encontrou. Se parte falhou, o relatório avisa que o score é parcial.

**Comparação só entre iguais.** `comparison.py` compara o scan com o anterior do mesmo alvo e perfil, na hora de abrir o relatório, pela identidade do achado. Não há variação se um dos dois teve firewall, CDN ou módulo incompleto: sai o motivo. Um achado que sumiu só entra em "Resolvidos" se a checagem dele rodou (`checks_evaluated`) ou se o módulo confirmou aquele achado (`findings_cleared`). Senão, fica em "Sem confirmação", como quando o servidor passa a esconder a versão.

**Risco aceito persiste.** O status fica no achado, e não no scan. O achado reabre se a severidade aumentar.

**Score.** Começa em 100 e desconta por severidade, com um teto por grupo. Um problema crítico limita o score a 39 e um alto, a 69. Aceitar um risco não muda o score, porque o problema continua lá. A IA nunca participa do cálculo.

**Segredos do alvo.** Valores de cookies e o conteúdo de arquivos expostos não são guardados.

**A IA vem depois e fica à parte.** O scan termina e o relatório já aparece. A análise entra em outra fila, no mesmo worker, e é gravada em `ai_analyses`, sem tocar em achados, severidade, status ou score. Se o Claude falhar, o relatório continua completo e a análise pode ser pedida de novo.

**Resposta da IA validada.** O Claude responde em um formato fixo, conferido com Pydantic. Referências a achados que não existem são descartadas. O texto coletado do alvo é tratado como dado, e a tela mostra tudo como texto simples.

**O que sai do servidor.** Endereço, etiquetas e portas esperadas do alvo, dados dos módulos, achados com evidência, observações e avaliações da equipe. Nomes, e-mails e a justificativa da autorização não são enviados. Credenciais reconhecidas são mascaradas, mas essa máscara não é uma garantia.

**Relatório para o cliente.** O navegador monta o HTML com os mesmos dados da tela (`frontend/src/client-report/`), então não há rota nova na API. O arquivo leva estilo e fonte embutidos, não tem JavaScript e traz uma CSP que bloqueia scripts e rede, porque parte do texto vem do alvo. Quem pediu a verificação, avaliações, comentários e histórico ficam de fora. A análise da IA pode ser retirada antes de baixar, porque ela é escrita a partir das observações da equipe.

**Chave de API.** Fica criptografada com Fernet. A chave que a abre está em `/etc/openstrike/openstrike.env`, fora do banco. A API devolve só os 4 últimos caracteres.

**A IA aprende pelo contexto.** Cada análise leva até 3 avaliações recentes da equipe por tipo de achado. Não há treinamento de modelo.

**TLS com sslyze.** O OpenSSL do Debian não fala mais protocolos antigos, então não serve para testá-los. O sslyze roda como processo separado, com argumentos em lista e tempo limite. Ele usa a licença AGPL-3.0: avalie isso antes de distribuir o OpenStrike ou oferecê-lo como serviço a terceiros.

**Portas com nmap.** O nmap roda sem root, por conexão TCP comum (`-sT`), de 300 a 500 tentativas por segundo, sobre o IP que o NetGuard validou. Primeiro acha as portas abertas e depois identifica só os serviços delas. O que o serviço responde vale mais que o número da porta. Fica por último na verificação, para um bloqueio do alvo não atrapalhar os outros módulos.

**Porta que não responde não é porta fechada.** Se nenhuma porta responde, se quase todas parecem abertas ou se há sinal de bloqueio, o resultado é parcial e nada é dado como resolvido. Para achar esse sinal, até 20 portas que responderam e 200 que não responderam são testadas de novo, a 50 por segundo: se metade das primeiras se cala, ou se duas ou mais das outras respondem, há bloqueio, limite de conexões ou perda de pacotes. É uma amostra, então um bloqueio curto e parcial ainda pode escapar. O perfil Completo sempre testa de novo as portas de achados anteriores, para não dar por fechada uma porta que só o Infra testaria.

**Perfil Discreto.** Testa uma lista curta de portas (`LIGHT_PORTS`) com uma conexão TCP simples por vez, sem nmap e sem identificar serviços, com 1 segundo entre elas. Não esconde o OpenStrike: só evita o volume que faz um firewall bloquear. No fim, repete uma porta que respondeu, para saber se o silêncio das outras vale. Só conclui sobre as portas que testou.

**Interferência de firewall.** Cada módulo registra sinais (`Sign`) e `results.py` decide: basta um sinal forte, como o TLS cortado no meio, ou dois fracos, como portas que não se identificam. Com isso não há score, nada é dado como resolvido, e saem os achados que podem ter vindo do firewall (`tentative`). Um serviço que responde outra coisa no lugar do TLS não conta como sinal.

**CDN na borda.** `cdn.py` reconhece o serviço pelo nome no fim do CNAME ou por um cabeçalho que só ele usa. Nesse caso o módulo de portas não roda, em nenhum perfil: os IPs são de terceiros e não dizem nada sobre o cliente. Cabeçalhos genéricos, como Via e X-Cache, só geram uma observação, porque o cache pode estar no próprio servidor. Um CDN sem CNAME próprio nem cabeçalho conhecido não é percebido.

**CVE só com confiança.** Um CVE é "confirmado" apenas quando um teste mostra a falha, como no Heartbleed. Quando só a versão bate, é sempre "possível", com severidade baixa, ou média se estiver na CISA KEV. Não aparecem: programas sem versão completa, CVEs contestados, que dependem de outro componente ou sem versão corrigida, e nada por versão se o servidor mostra que usa pacotes de uma distribuição, porque Debian, Ubuntu e Red Hat corrigem falhas sem mudar a versão.

**CWE nos achados de configuração.** Um cabeçalho ausente não tem CVE, que identifica a falha de um programa. Nesses achados o relatório mostra o CWE, o tipo de fraqueza, definido em `catalog.py`. Onde nenhum CWE descreve bem o problema, não há referência. O ROBOT tem um CVE por fabricante, então aponta para o aviso oficial.

**Consulta à NVD.** O worker baixa a lista de CVEs do produto e compara a versão aqui, então a NVD não recebe nem o alvo nem a versão. As consultas saem uma por vez, a cada 6 segundos, e valem por 24 horas. Se a NVD cair, uma cópia de até 30 dias ainda serve; sem cópia, o resultado é parcial. Um achado de versão só é resolvido se a versão mudou ou a porta fechou. Esconder a versão não resolve.

**Licença do nmap.** A licença dele (NPSL) restringe o uso dentro de produtos comerciais. O OpenStrike não o distribui: o instalador usa o pacote do Debian. Avalie a licença antes de vender o sistema.

**Sessão no servidor, e não JWT.** Logout, troca de senha e remoção de acesso valem na hora.
