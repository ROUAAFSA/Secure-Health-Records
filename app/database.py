from flask import Flask
from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker


class Base(DeclarativeBase):
    pass


def initialize_database(app: Flask) -> None:
    from . import models  # noqa: F401

    engine = create_engine(app.config["DATABASE_URL"], future=True)
    app.extensions["database_engine"] = engine
    app.extensions["database_session"] = sessionmaker(
        bind=engine,
        autoflush=False,
        expire_on_commit=False,
    )
    Base.metadata.create_all(engine)
