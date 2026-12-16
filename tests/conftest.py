import pytest
from flask_jwt_extended import create_access_token

from app import create_app
from app.auth import hash_password
from app.models import AccountModel, UserModel, db


@pytest.fixture()
def app():
    class TestConfig:
        TESTING = True
        SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
        SQLALCHEMY_TRACK_MODIFICATIONS = False
        JWT_SECRET_KEY = "test-secret-key"

    flask_app = create_app(TestConfig)
    with flask_app.app_context():
        db.create_all()
        yield flask_app
        db.session.remove()
        db.drop_all()


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture()
def seed_users(app):
    with app.app_context():
        u1 = UserModel(name="alice", password_hash=hash_password("Pass123!"), role="user")
        u2 = UserModel(name="bob", password_hash=hash_password("Pass123!"), role="user")
        aud = UserModel(name="auditor_user", password_hash=hash_password("Pass123!"), role="auditor")
        adm = UserModel(name="admin_user", password_hash=hash_password("Pass123!"), role="admin")

        db.session.add_all([
            u1,
            u2,
            aud,
            adm,
            AccountModel(user=u1, balance=500.00),
            AccountModel(user=u2, balance=500.00),
            AccountModel(user=aud, balance=0.00),
            AccountModel(user=adm, balance=1000.00),
        ])
        db.session.commit()
        return {"user1_id": u1.id, "user2_id": u2.id, "auditor_id": aud.id, "admin_id": adm.id}


@pytest.fixture()
def user_jwt_header(app, seed_users):
    with app.app_context():
        token = create_access_token(
            identity=str(seed_users["user1_id"]),
            additional_claims={"roles": ["user"]},
        )
        return {"Authorization": f"Bearer {token}"}


@pytest.fixture()
def auditor_jwt_header(app, seed_users):
    with app.app_context():
        token = create_access_token(
            identity=str(seed_users["auditor_id"]),
            additional_claims={"roles": ["auditor"]},
        )
        return {"Authorization": f"Bearer {token}"}


@pytest.fixture()
def admin_jwt_header(app, seed_users):
    with app.app_context():
        token = create_access_token(
            identity=str(seed_users["admin_id"]),
            additional_claims={"roles": ["admin"]},
        )
        return {"Authorization": f"Bearer {token}"}