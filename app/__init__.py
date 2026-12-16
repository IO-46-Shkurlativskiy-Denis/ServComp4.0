from decimal import Decimal

import click
from flask import Flask
from flask_jwt_extended import JWTManager

from .auth import hash_password
from .config import Config
from .models import AccountModel, UserModel, db
from .routes import api_bp

jwt = JWTManager()


def create_app(config_class=Config) -> Flask:
    app = Flask(__name__)
    app.config.from_object(config_class)

    db.init_app(app)
    jwt.init_app(app)
    app.register_blueprint(api_bp)

    @app.cli.command("seed-users")
    def seed_users():
        """Створює тестових користувачів admin_user та auditor_user, якщо їх ще немає."""
        defaults = [
            ("admin_user", "AdminPassword123!", "admin", Decimal("1000.00")),
            ("auditor_user", "AuditorPassword123!", "auditor", Decimal("0.00")),
        ]
        created = 0
        for username, password, role, balance in defaults:
            existing = UserModel.query.filter_by(name=username).first()
            if existing:
                if existing.role != role:
                    existing.role = role
            else:
                user = UserModel(
                    name=username,
                    password_hash=hash_password(password),
                    role=role,
                )
                account = AccountModel(user=user, balance=balance)
                db.session.add(user)
                db.session.add(account)
                created += 1
        db.session.commit()
        click.echo(f"Seed complete. Created {created} user(s).")

    return app