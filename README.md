# OpenStrike

Auditoria defensiva de segurança para sites e servidores autorizados. O OpenStrike verifica o alvo sem alterar nada nele e entrega um relatório em português, com a evidência, o motivo e a correção pronta para copiar.

> Use somente em sistemas que você tem autorização para verificar.

## O que já funciona

- Login com perfis de administrador e analista, e trilha de auditoria.
- Alvos autorizados por um administrador. Redes internas ficam bloqueadas até serem liberadas.
- Verificação de **Web e HTTP**: cabeçalhos, cookies, CORS, métodos, HTTPS e arquivos expostos.
- Verificação de **TLS**: protocolos, cifras, certificado e falhas conhecidas, como Heartbleed e ROBOT.
- Progresso ao vivo, score de 0 a 100 e relatório com status de correção.
- Avaliação da equipe em cada achado: útil, falso positivo ou correção errada.

Próximas etapas: análise por IA com o Claude, DNS e e-mail, portas, auditoria de arquivos de configuração, outros provedores de IA e exportação.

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

A configuração fica em `/etc/openstrike/openstrike.env`. Se a empresa tem uma CA interna, informe o arquivo em `OPENSTRIKE_EXTRA_CA_FILE`.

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

## Desenvolver

Requer Python 3.12 ou mais novo, Node 20.19 ou mais novo, e PostgreSQL.

```sh
docker run -d --name openstrike-db -p 127.0.0.1:5433:5432 -e POSTGRES_PASSWORD=dev -e POSTGRES_DB=openstrike postgres:17
docker exec openstrike-db createdb -U postgres openstrike_test

cd backend
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.lock && pip install -e '.[dev]'
export OPENSTRIKE_DATABASE_URL=postgresql+asyncpg://postgres:dev@127.0.0.1:5433/openstrike
export OPENSTRIKE_COOKIE_SECURE=false
alembic upgrade head
openstrike-admin create-admin --email voce@exemplo.com.br
uvicorn openstrike.main:app --reload    # em um terminal
openstrike-worker                       # em outro
pytest                                  # usa o banco openstrike_test

cd ../frontend && npm ci && npm run dev
```

Depois de mudar dependências do backend: `uv pip compile --universal --python-version 3.12 --generate-hashes pyproject.toml -o requirements.lock`.

A estrutura do código e as decisões estão em [docs/arquitetura.md](docs/arquitetura.md).
