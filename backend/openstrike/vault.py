"""Criptografia das chaves de API em repouso. A chave mestra fica no servidor, fora do banco e dos backups dele."""

from cryptography.fernet import Fernet, InvalidToken

from .config import get_settings


class VaultError(Exception):
    """Mensagem pronta para mostrar a um administrador."""


def _fernet() -> Fernet:
    key = get_settings().encryption_key
    if key is None:
        raise VaultError("O servidor ainda não tem a chave de criptografia. Rode o instalador de novo para criá-la.")
    try:
        return Fernet(key.get_secret_value())
    except ValueError as exc:
        raise VaultError("OPENSTRIKE_ENCRYPTION_KEY é inválida. Confira /etc/openstrike/openstrike.env.") from exc


def encrypt(value: str) -> str:
    return _fernet().encrypt(value.encode()).decode()


def decrypt(value: str) -> str:
    try:
        return _fernet().decrypt(value.encode()).decode()
    except InvalidToken as exc:
        raise VaultError(
            "A chave de API salva não pode mais ser lida, porque a chave de criptografia do servidor mudou. "
            "Cadastre a chave de API de novo em Configurações."
        ) from exc
