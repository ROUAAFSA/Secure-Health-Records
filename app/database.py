"""SQLAlchemy base class, engine/session setup, and the get_db() helper used everywhere."""
from flask import Flask, current_app
from sqlalchemy import create_engine, event
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker


class Base(DeclarativeBase):
    """Declarative base for all models."""
    pass


def get_db() -> Session:
    """New DB session. Use as:  with get_db() as db: ..."""
    return current_app.extensions["database_session"]()


def initialize_database(app: Flask) -> None:
    """Create the engine and session factory. SQLite: enable foreign keys, create tables, seed roles. MariaDB: schema comes from sql/schema.sql."""
    from . import models  # noqa: F401

    engine = create_engine(app.config["DATABASE_URL"], future=True, pool_pre_ping=True)
    if engine.dialect.name == "sqlite":

        @event.listens_for(engine, "connect")
        def _fk_on(dbapi_conn, _):  # SQLite ignores foreign keys unless asked
            """Turn on foreign-key enforcement for each new SQLite connection."""
            dbapi_conn.execute("PRAGMA foreign_keys=ON")

    app.extensions["database_engine"] = engine
    app.extensions["database_session"] = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)

    # MariaDB: schema is owned by sql/schema.sql and the app account has no DDL rights.
    # SQLite (local dev / tests): create tables automatically.
    if engine.dialect.name == "sqlite":
        Base.metadata.create_all(engine)
        with engine.begin() as conn:
            from sqlalchemy import text

            for name in ("patient", "doctor", "admin"):
                conn.execute(text("INSERT OR IGNORE INTO roles (name) VALUES (:n)"), {"n": name})
