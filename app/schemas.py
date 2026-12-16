from decimal import Decimal

from marshmallow import EXCLUDE, Schema, fields, validate

ALLOWED_ROLES = ("user", "auditor", "admin")


class UserCreateSchema(Schema):
    class Meta:
        unknown = EXCLUDE

    name = fields.Str(required=True, validate=validate.Length(min=1, max=100))
    password = fields.Str(required=True, load_only=True, validate=validate.Length(min=6, max=128))


class LoginSchema(Schema):
    class Meta:
        unknown = EXCLUDE

    name = fields.Str(required=True, validate=validate.Length(min=1, max=100))
    password = fields.Str(required=True, load_only=True, validate=validate.Length(min=1, max=128))


class RoleUpdateSchema(Schema):
    class Meta:
        unknown = EXCLUDE

    role = fields.Str(required=True, validate=validate.OneOf(ALLOWED_ROLES))


class CategoryCreateSchema(Schema):
    class Meta:
        unknown = EXCLUDE

    name = fields.Str(required=True, validate=validate.Length(min=1, max=100))
    user_id = fields.Int(allow_none=True, load_default=None)


class RecordCreateSchema(Schema):
    class Meta:
        unknown = EXCLUDE

    user_id = fields.Int(required=True, strict=True)
    category_id = fields.Int(required=True, strict=True)
    amount = fields.Decimal(
        required=True,
        as_string=False,
        places=2,
        validate=validate.Range(min=Decimal("0.01")),
    )