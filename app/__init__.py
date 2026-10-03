import os

from dotenv import load_dotenv
from flask import Flask, render_template


def create_app() -> Flask:
    load_dotenv()

    app = Flask(__name__, instance_relative_config=True)
    app.config.from_mapping(
        SECRET_KEY=os.getenv("SECRET_KEY", "local-development-key"),
        DATABASE_URL=os.getenv("DATABASE_URL", "sqlite:///health_records.db"),
    )

    @app.get("/")
    def index():
        return render_template("index.html")

    return app
