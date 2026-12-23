#!/usr/bin/env bash
# Baixa o OpenStrike e executa o instalador. As opções são repassadas para install.sh:
#   curl -fsSL https://raw.githubusercontent.com/efbecker/openstrike/main/deploy/get.sh |
#     sudo bash -s -- --domain openstrike.exemplo.com.br --admin-email voce@exemplo.com.br
#
# OPENSTRIKE_REF           branch, tag ou commit a instalar (padrão: main)
# OPENSTRIKE_GITHUB_TOKEN  token com leitura do repositório, só se ele for privado
set -euo pipefail

# Tudo fica em uma função: se o download do script for cortado no meio, nada é executado.
main() {
    local repo=efbecker/openstrike ref=${OPENSTRIKE_REF:-main} token=${OPENSTRIKE_GITHUB_TOKEN:-} url
    ((EUID == 0)) || { echo "Erro: execute como root (sudo)" >&2; exit 1; }
    [[ $ref =~ ^[A-Za-z0-9][A-Za-z0-9._/-]*$ ]] || { echo "Erro: OPENSTRIKE_REF inválido" >&2; exit 1; }
    unset OPENSTRIKE_GITHUB_TOKEN

    WORK=$(mktemp -d)
    trap 'rm -rf "$WORK"' EXIT
    echo "==> Baixando o OpenStrike ($ref)"
    if [[ -n $token ]]; then
        url=https://api.github.com/repos/$repo/tarball/$ref
        # O token vai pela entrada padrão para não aparecer na lista de processos.
        printf 'header = "Authorization: Bearer %s"\n' "$token" |
            curl -fsSL --retry 3 --config - -o "$WORK/openstrike.tar.gz" "$url"
    else
        url=https://github.com/$repo/archive/$ref.tar.gz
        curl -fsSL --retry 3 -o "$WORK/openstrike.tar.gz" "$url"
    fi || { echo "Erro: não foi possível baixar $url" >&2; exit 1; }
    mkdir "$WORK/src"
    tar -xzf "$WORK/openstrike.tar.gz" -C "$WORK/src" --strip-components=1 --no-same-owner
    # A entrada padrão é este script; a senha do administrador é lida direto do terminal.
    bash "$WORK/src/deploy/install.sh" "$@" </dev/null
}

main "$@"
