"""Comandos de administração do servidor."""

import argparse
import asyncio
import getpass
import os
import sys

from pydantic import TypeAdapter, ValidationError
from sqlalchemy import select

from .db import engine, session_factory
from .models import AuditLog, User
from .schemas import Email, NewPassword
from .security import end_all_sessions, hash_password


async def _save_admin(email: str, name: str, password: str) -> None:
    async with session_factory()() as db, db.begin():
        user = await db.scalar(select(User).where(User.email == email))
        password_hash = await hash_password(password)
        if user is None:
            db.add(User(email=email, name=name, role="admin", password_hash=password_hash))
            action = "user.created"
        else:
            user.password_hash, user.role, user.is_active = password_hash, "admin", True
            user.must_change_password = False
            await end_all_sessions(db, user.id)
            action = "user.updated"
        db.add(AuditLog(action=action, subject=email, detail={"via": "linha de comando"}))
    await engine().dispose()
    print(f"Administrador {email} pronto.")


def main() -> None:
    parser = argparse.ArgumentParser(prog="openstrike-admin")
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("create-admin", help="Cria um administrador ou redefine a senha dele")
    create.add_argument("--email", required=True)
    create.add_argument("--name", default="Administrador")
    args = parser.parse_args()

    # A senha nunca vai na linha de comando, porque ficaria visível na lista de processos.
    password = os.environ.get("OPENSTRIKE_ADMIN_PASSWORD") or getpass.getpass("Senha (mínimo 12 caracteres): ")
    try:
        email = TypeAdapter(Email).validate_python(args.email)
        TypeAdapter(NewPassword).validate_python(password)
    except ValidationError:
        sys.exit("E-mail inválido ou senha fora do tamanho aceito (12 a 200 caracteres).")
    asyncio.run(_save_admin(email, args.name, password))


if __name__ == "__main__":
    main()
