import pytest


def test_liveness_timestamp(client):
    response = client.get("/healthz/live")
    assert response.status_code == 200
    assert response.json["status"] == "alive"


@pytest.mark.freeze_time("2026-10-05 12:00:00")
def test_frozen_time_check(client):
    response = client.get("/healthz/live")
    assert response.json["timestamp"].startswith("2026-10-05T12:00:00")


def test_register_and_login_flow(client):
    reg = client.post("/register", json={"name": "charlie", "password": "StrongPassword123"})
    assert reg.status_code == 201
    assert reg.json["role"] == "user"

    login_res = client.post("/login", json={"name": "charlie", "password": "StrongPassword123"})
    assert login_res.status_code == 200
    assert "access_token" in login_res.json
    assert login_res.json["role"] == "user"


def test_rbac_forbidden_access(client, user_jwt_header, auditor_jwt_header, admin_jwt_header):
    # Звичайний user не може створити глобальну категорію
    r_user = client.post("/category/global", headers=user_jwt_header, json={"name": "Global"})
    assert r_user.status_code == 403
    assert r_user.json["error"] == "forbidden"

    # Auditor не може створювати записи витрат (read-only)
    r_aud = client.post(
        "/record",
        headers=auditor_jwt_header,
        json={"user_id": 1, "category_id": 1, "amount": 10.0},
    )
    assert r_aud.status_code == 403

    # Admin може створити глобальну категорію
    r_adm = client.post("/category/global", headers=admin_jwt_header, json={"name": "Global"})
    assert r_adm.status_code == 201


def test_user_cannot_access_other_user_returns_404(client, seed_users, user_jwt_header):
    other_id = seed_users["user2_id"]
    res = client.get(f"/user/{other_id}", headers=user_jwt_header)
    assert res.status_code == 404
    assert res.json["error"] == "not_found"