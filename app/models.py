from datetime import UTC, datetime
from decimal import Decimal

from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


class UserModel(db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), nullable=False, default="user")

    accounts = db.relationship(
        "AccountModel", backref="user", lazy=True, cascade="all, delete-orphan"
    )
    categories = db.relationship(
        "CategoryModel", backref="owner", lazy=True, cascade="all, delete-orphan"
    )
    records = db.relationship(
        "RecordModel", backref="user", lazy=True, cascade="all, delete-orphan"
    )


class AccountModel(db.Model):
    __tablename__ = "accounts"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    balance = db.Column(
        db.Numeric(12, 2), nullable=False, default=Decimal("0.00")
    )


class CategoryModel(db.Model):
    __tablename__ = "categories"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    # user_id = NULL -> глобальна категорія, видима усім
    # user_id = <id> -> персональна категорія, доступна лише власнику
    user_id = db.Column(
        db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=True
    )

    records = db.relationship("RecordModel", backref="category", lazy=True)

    @property
    def is_global(self) -> bool:
        return self.user_id is None


class RecordModel(db.Model):
    __tablename__ = "records"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    category_id = db.Column(
        db.Integer, db.ForeignKey("categories.id", ondelete="RESTRICT"), nullable=False
    )
    amount = db.Column(db.Numeric(12, 2), nullable=False)
    created_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )