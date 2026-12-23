# OpenStrike

Auditoria defensiva de segurança para sites e servidores autorizados. O OpenStrike verifica o alvo sem alterar nada nele e entrega um relatório em português, com a evidência, o motivo e a correção pronta para copiar.

> Use somente em sistemas que você tem autorização para verificar.

## O que já funciona

- Login com perfis de administrador e analista, e trilha de auditoria.
- Alvos autorizados por um administrador. Redes internas ficam bloqueadas até serem liberadas.
- Verificação de **Web e HTTP**: cabeçalhos, cookies, CORS, métodos, HTTPS e arquivos expostos.
- Verificação de **TLS**: protocolos, cifras, certificado e falhas conhecidas, como Heartbleed e ROBOT.
- Progresso ao vivo, score de 0 a 100 e relatório com status de correção.
- **Relatório para o cliente** em um arquivo HTML único, que abre sem internet e não leva avaliações nem comentários da equipe.
- **Análise pelo Claude**, opcional: resumo executivo, prioridades, riscos combinados e correção para cada achado, separados da evidência.
- Avaliação da equipe em cada achado: útil, falso positivo ou correção errada. Ela serve de exemplo para as próximas análises.

Próximas etapas: DNS e e-mail, portas, auditoria de arquivos de configuração e outros provedores de IA.

## Instalar no Debian 13

```sh
sudo apt install -y curl
curl -fsSL https://raw.githubusercontent.com/efbecker/openstrike/main/deploy/get.sh |
  sudo bash -s -- --domain openstrike.suaempresa.com.br --admin-email voce@suaempresa.com.br
```

O instalador configura Apache, PostgreSQL, os serviços e a interface, e pede a senha do primeiro administrador. Sem `--cert` e `--key`, ele cria um certificado autoassinado, que serve só para o primeiro acesso.

| Tarefa | Comando |
| --- | --- |
| Atualizar | `curl -fsSL https://raw.githubusercontent.com/efbecker/openstrike/main/deploy/get.sh \| sudo bash` |
| Trocar o certificado | `curl -fsSL https://raw.githubusercontent.com/efbecker/openstrike/main/deploy/get.sh \| sudo bash -s -- --domain DOMINIO --cert /caminho/fullchain.pem --key /caminho/privkey.pem` |
| Criar administrador ou redefinir a senha | `sudo openstrike-admin create-admin --email EMAIL` |
| Ver logs | `journalctl -u openstrike -u openstrike-worker -f` |
| Backup do banco | `sudo -u postgres pg_dump -Fc openstrike > openstrike.dump` |

A configuração fica em `/etc/openstrike/openstrike.env`. O instalador cria ali a `OPENSTRIKE_ENCRYPTION_KEY`, que protege a chave de API salva no banco. Guarde uma cópia junto com o backup: sem ela, basta cadastrar a chave de API de novo. Se a empresa tem uma CA interna, informe o arquivo em `OPENSTRIKE_EXTRA_CA_FILE`.

### Repositório privado

O `curl` precisa de um token do GitHub com permissão de leitura (*Contents: Read-only*) neste repositório:

```sh
read -rsp 'Token: ' OPENSTRIKE_GITHUB_TOKEN && export OPENSTRIKE_GITHUB_TOKEN
printf 'header = "Authorization: Bearer %s"' "$OPENSTRIKE_GITHUB_TOKEN" |
  curl -fsSL --config - https://raw.githubusercontent.com/efbecker/openstrike/main/deploy/get.sh -o get.sh
sudo --preserve-env=OPENSTRIKE_GITHUB_TOKEN bash get.sh --domain DOMINIO --admin-email EMAIL
```

Para instalar a partir de uma cópia local do código, use `sudo ./deploy/install.sh` com as mesmas opções.

## Primeiro uso

1. Em **Configurações**, libere as redes internas que serão verificadas e adicione a equipe.
2. Em **Alvos**, autorize o endereço.
3. Em **Verificações**, clique em **Nova verificação**.

## Ligar o Claude

1. Crie uma chave de API no [Claude Console](https://platform.claude.com/settings/keys). O uso é cobrado por lá, separado da assinatura do Claude.
2. Em **Configurações**, na parte **Análise por IA**, cole a chave, clique em **Testar conexão**, escolha o modelo e salve.
3. Em **Nova verificação**, deixe marcada a opção de analisar com o Claude. Em relatórios antigos, use **Analisar com o Claude**.

O servidor precisa de saída HTTPS para `api.anthropic.com`. São enviados os achados, as evidências, o endereço do alvo e as avaliações da equipe. Senhas e tokens reconhecidos são mascarados antes. A IA não altera severidade, status nem score.

## Desenvolver

No Debian 13, tudo vem dos pacotes do sistema:

```sh
sudo apt install -y git nodejs npm postgresql python3-venv
sudo -u postgres createuser --createdb "$USER"
createdb openstrike && createdb openstrike_test

cd backend
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.lock && pip install -e '.[dev]'
export OPENSTRIKE_DATABASE_URL="postgresql+asyncpg:///openstrike?host=/var/run/postgresql"
export OPENSTRIKE_COOKIE_SECURE=false
export OPENSTRIKE_ENCRYPTION_KEY="$(openssl rand -base64 32 | tr '+/' '-_')"  # use a mesma nos dois terminais
alembic upgrade head
openstrike-admin create-admin --email voce@exemplo.com.br
uvicorn openstrike.main:app --reload    # em um terminal
openstrike-worker                       # em outro
pytest                                  # usa o banco openstrike_test

cd ../frontend && npm ci && npm run dev
```

Depois de mudar dependências do backend: `uv pip compile --universal --python-version 3.12 --generate-hashes pyproject.toml -o requirements.lock`.

A estrutura do código e as decisões estão em [docs/arquitetura.md](docs/arquitetura.md).
