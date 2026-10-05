import os

from dotenv import load_dotenv
from flask import Flask, render_template
from flask_login import LoginManager
from sqlalchemy.orm import joinedload

from .auth import auth
from .database import initialize_database
from .models import User


def create_app(test_config: dict | None = None) -> Flask:
    load_dotenv()

    app = Flask(__name__, instance_relative_config=True)
    app.config.from_mapping(
        SECRET_KEY=os.getenv("SECRET_KEY", "local-development-key"),
        DATABASE_URL=os.getenv("DATABASE_URL", "sqlite:///health_records.db"),
    )
    if test_config is not None:
        app.config.update(test_config)
    initialize_database(app)
    login_manager = LoginManager()
    login_manager.login_view = "auth.login"
    login_manager.init_app(app)

    @login_manager.user_loader
    def load_user(user_id: str) -> User | None:
        with app.extensions["database_session"]() as session:
            return session.get(User, int(user_id), options=[joinedload(User.role)])

    app.register_blueprint(auth)

    @app.get("/")
    def index():
        return render_template("index.html")

    return app
