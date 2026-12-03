"""Engine/session wiring for the web app."""
from __future__ import annotations

from typing import Iterator

from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from scanner_common.db import make_engine, make_sessionmaker

_engine: Engine | None = None
_factory: sessionmaker[Session] | None = None


def init_db(url: str) -> None:
    global _engine, _factory
    _engine = make_engine(url)
    _factory = make_sessionmaker(_engine)


def engine() -> Engine:
    assert _engine is not None, "init_db() not called"
    return _engine


def session_factory() -> sessionmaker[Session]:
    assert _factory is not None, "init_db() not called"
    return _factory


def get_db() -> Iterator[Session]:
    db = session_factory()()
    try:
        yield db
    finally:
        db.rollback()  # anything not explicitly committed is discarded
        db.close()
