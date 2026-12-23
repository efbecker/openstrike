import asyncio

from alembic import context
from sqlalchemy import Connection

from openstrike.db import engine
from openstrike.models import Base


def _run(connection: Connection) -> None:
    context.configure(connection=connection, target_metadata=Base.metadata, compare_server_default=True)
    with context.begin_transaction():
        context.run_migrations()


async def _online() -> None:
    async with engine().connect() as connection:
        await connection.run_sync(_run)
        await connection.commit()
    await engine().dispose()


if context.is_offline_mode():
    raise SystemExit("Modo offline não suportado: configure OPENSTRIKE_DATABASE_URL e rode online.")
asyncio.run(_online())
