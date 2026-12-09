from alembic import context

from scanner_common.config import get_settings
from scanner_common.db import make_engine
from scanner_common.models import Base

target_metadata = Base.metadata


def run_migrations_offline() -> None:
    context.configure(url=get_settings().database_url, target_metadata=target_metadata, literal_binds=True, render_as_batch=True)
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    engine = make_engine(get_settings().database_url)
    with engine.connect() as connection:
        sqlite = connection.dialect.name == "sqlite"
        if sqlite:
            # SQLite "batch" migrations rebuild a table (copy, DROP the old one, rename). With foreign keys
            # enforced, that DROP is an implicit DELETE that cascades: rebuilding `users` deleted every
            # user's exits and scans. Turn enforcement off for migrations (must happen outside a transaction).
            connection.exec_driver_sql("PRAGMA foreign_keys=OFF")
            connection.commit()
        context.configure(connection=connection, target_metadata=target_metadata, render_as_batch=True)
        with context.begin_transaction():
            context.run_migrations()
        if sqlite:
            bad = connection.exec_driver_sql("PRAGMA foreign_key_check").fetchall()
            connection.exec_driver_sql("PRAGMA foreign_keys=ON")
            connection.commit()
            if bad:
                raise RuntimeError(f"migration left {len(bad)} rows with broken foreign keys, e.g. {bad[:5]}")


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
