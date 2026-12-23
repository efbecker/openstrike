#!/usr/bin/env bash
# Instala ou atualiza o OpenStrike no Debian 13. Pode ser executado de novo sem perder dados.
set -euo pipefail

usage() {
    cat <<'TEXT'
Uso: install.sh --domain openstrike.exemplo.com.br --admin-email voce@exemplo.com.br [opções]

  --domain NOME        Endereço pelo qual a equipe vai acessar
  --admin-email EMAIL  Primeiro administrador (a senha é pedida na instalação)
  --cert ARQUIVO       Certificado TLS com a cadeia completa (PEM)
  --key ARQUIVO        Chave privada do certificado (PEM)

Sem --cert e --key, é criado um certificado autoassinado para o primeiro acesso.
Para atualizar uma instalação existente, execute sem opções.
TEXT
}

die() {
    echo "Erro: $*" >&2
    exit 1
}
step() { printf '\n==> %s\n' "$*"; }

DOMAIN='' ADMIN_EMAIL='' CERT='' KEY=''
while (($#)); do
    case "$1" in
        --domain | --admin-email | --cert | --key)
            (($# >= 2)) || die "falta o valor de $1"
            case "$1" in
                --domain) DOMAIN=$2 ;;
                --admin-email) ADMIN_EMAIL=$2 ;;
                --cert) CERT=$2 ;;
                --key) KEY=$2 ;;
            esac
            shift 2
            ;;
        -h | --help) usage; exit 0 ;;
        *) usage >&2; die "opção desconhecida: $1" ;;
    esac
done

SOURCE=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
APP=/opt/openstrike
CONFIG=/etc/openstrike
WEB=/var/www/openstrike
SITE=/etc/apache2/sites-available/openstrike.conf

((EUID == 0)) || die "execute como root (sudo)"
# shellcheck source=/dev/null
. /etc/os-release
[[ ${ID:-} == debian && ${VERSION_ID:-} == 13 ]] || die "este instalador foi feito para o Debian 13"
[[ -n $DOMAIN || -f $SITE ]] || { usage >&2; die "informe --domain na primeira instalação"; }
[[ -z $DOMAIN || $DOMAIN =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]] || die "domínio inválido: $DOMAIN"
[[ -n $CERT && -n $KEY || -z $CERT && -z $KEY ]] || die "use --cert e --key juntos"
[[ -z $CERT || -n $DOMAIN ]] || die "informe também --domain ao trocar o certificado"
for file in "$CERT" "$KEY"; do
    [[ -z $file || $file =~ ^/[A-Za-z0-9._/-]+$ && -r $file ]] || die "use o caminho completo de um arquivo legível: $file"
done

step "Instalando pacotes do Debian"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -qy --no-install-recommends \
    apache2 ca-certificates nmap nodejs npm openssl postgresql python3 python3-venv >/dev/null
systemctl enable --now postgresql apache2

step "Preparando usuário e pastas"
getent passwd openstrike >/dev/null || useradd --system --home-dir "$APP" --shell /usr/sbin/nologin openstrike
install -d -m 0755 "$APP" "$WEB"
install -d -m 0750 -g openstrike "$CONFIG"
if [[ ! -f $CONFIG/openstrike.env ]]; then
    install -m 0640 -g openstrike "$SOURCE/deploy/openstrike.env.example" "$CONFIG/openstrike.env"
fi
# Protege as chaves de API salvas no banco. Nunca é trocada, porque sem ela o que já foi salvo não abre mais.
if ! grep -q '^OPENSTRIKE_ENCRYPTION_KEY=' "$CONFIG/openstrike.env"; then
    printf '\n# Criptografa as chaves de API guardadas no banco. Guarde uma cópia fora do servidor e não troque.\nOPENSTRIKE_ENCRYPTION_KEY="%s"\n' \
        "$(openssl rand -base64 32 | tr '+/' '-_')" >>"$CONFIG/openstrike.env"
fi

step "Preparando o banco de dados"
# O acesso é pelo socket local, com o usuário do sistema (peer). Não existe senha de banco para vazar.
psql_admin() { runuser -u postgres -- psql -qtAX -v ON_ERROR_STOP=1 "$@"; }
[[ $(psql_admin -c "SELECT 1 FROM pg_roles WHERE rolname = 'openstrike'") == 1 ]] ||
    psql_admin -c "CREATE ROLE openstrike LOGIN"
[[ $(psql_admin -c "SELECT 1 FROM pg_database WHERE datname = 'openstrike'") == 1 ]] ||
    psql_admin -c "CREATE DATABASE openstrike OWNER openstrike ENCODING 'UTF8' TEMPLATE template0"

# Fora de /tmp, que em servidores endurecidos costuma ser montado com noexec.
BUILD=$(mktemp -d -p "$APP" build.XXXXXX)
trap 'rm -rf "$BUILD"' EXIT

step "Compilando a interface"
cp -R "$SOURCE/frontend" "$BUILD/frontend"
rm -rf "$BUILD/frontend/node_modules" "$BUILD/frontend/dist"
(cd "$BUILD/frontend" && npm ci --no-audit --no-fund --loglevel=error && npm run build --silent)

step "Instalando o backend"
cp -R "$SOURCE/backend" "$BUILD/backend"
rm -rf "$BUILD/backend/.venv"
# O ambiente novo é montado antes de parar o serviço, para a atualização ser rápida.
python3 -m venv "$APP/venv.new"
"$APP/venv.new/bin/pip" install -q --disable-pip-version-check --require-hashes -r "$BUILD/backend/requirements.lock"
"$APP/venv.new/bin/pip" install -q --disable-pip-version-check --no-deps "$BUILD/backend"

systemctl stop openstrike openstrike-worker 2>/dev/null || true
rm -rf "$APP/venv" "$APP/migrations"
mv "$APP/venv.new" "$APP/venv"
# Os executáveis do venv guardam o caminho completo de onde ele foi criado.
grep -rlIZ "$APP/venv.new" "$APP/venv/bin" | xargs -0r sed -i "s#$APP/venv.new#$APP/venv#g"
cp -R "$BUILD/backend/migrations" "$BUILD/backend/alembic.ini" "$APP/"

cat >/usr/local/sbin/openstrike-admin <<'TEXT'
#!/bin/sh
# Roda a administração do OpenStrike com o usuário e a configuração do serviço.
set -eu
[ "$(id -u)" = 0 ] || { echo "Execute como root (sudo)." >&2; exit 1; }
set -a
. /etc/openstrike/openstrike.env
set +a
cd /opt/openstrike
exec runuser -u openstrike -- /opt/openstrike/venv/bin/openstrike-admin "$@"
TEXT
chmod 0755 /usr/local/sbin/openstrike-admin

step "Atualizando o banco de dados"
(
    set -a
    # shellcheck source=/dev/null
    . "$CONFIG/openstrike.env"
    set +a
    cd "$APP"
    runuser -u openstrike -- "$APP/venv/bin/alembic" upgrade head
)

step "Publicando a interface"
find "$WEB" -mindepth 1 -delete
cp -R "$BUILD/frontend/dist/." "$WEB/"
chmod -R u=rwX,go=rX "$WEB" "$APP"

step "Configurando os serviços"
install -m 0644 "$SOURCE"/deploy/systemd/*.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --quiet openstrike openstrike-worker
systemctl restart openstrike openstrike-worker

if [[ -n $DOMAIN ]]; then
    if [[ -z $CERT ]]; then
        CERT=$CONFIG/tls/$DOMAIN.crt KEY=$CONFIG/tls/$DOMAIN.key
        if [[ ! -f $CERT ]]; then
            install -d -m 0700 "$CONFIG/tls"
            openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 397 \
                -subj "/CN=$DOMAIN" -addext "subjectAltName=DNS:$DOMAIN" -keyout "$KEY" -out "$CERT" 2>/dev/null
            chmod 0600 "$KEY"
        fi
        SELF_SIGNED=1
    fi
    sed -e "s#@DOMAIN@#$DOMAIN#g" -e "s#@CERT@#$CERT#g" -e "s#@KEY@#$KEY#g" \
        "$SOURCE/deploy/apache/openstrike.conf" >"$SITE"
fi
a2enmod -q headers http2 proxy proxy_http setenvif ssl >/dev/null
a2ensite -q openstrike >/dev/null
apache2ctl configtest
systemctl restart apache2

step "Conferindo"
for _ in $(seq 30); do
    if python3 -c 'import urllib.request as u; u.urlopen("http://127.0.0.1:8000/api/health", timeout=2)' 2>/dev/null; then
        HEALTHY=1
        break
    fi
    sleep 1
done
[[ -n ${HEALTHY:-} ]] || die "a API não respondeu. Veja: journalctl -u openstrike -n 50"
systemctl is-active --quiet openstrike-worker || die "o worker parou. Veja: journalctl -u openstrike-worker -n 50"

if [[ -n $ADMIN_EMAIL ]]; then
    step "Criando o administrador $ADMIN_EMAIL"
    openstrike-admin create-admin --email "$ADMIN_EMAIL"
fi

printf '\nOpenStrike pronto'
[[ -z $DOMAIN ]] || printf ': https://%s' "$DOMAIN"
printf '\n'
if [[ -n ${SELF_SIGNED:-} ]]; then
    echo "O certificado é autoassinado. Troque por um válido com --domain, --cert e --key antes de liberar para a equipe."
fi
