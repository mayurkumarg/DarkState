"""Authentication endpoint tests (signup / login / /auth/me)."""
import uuid


def _unique_email():
    return f"test_{uuid.uuid4().hex[:8]}@darkstate.local"


def test_signup_success(client):
    r = client.post("/auth/signup", json={
        "email": _unique_email(),
        "password": "StrongPass1!",
        "name": "Test User",
    })
    assert r.status_code == 200
    body = r.json()
    assert "token" in body
    assert "tenant_id" in body


def test_signup_duplicate_email(client):
    email = _unique_email()
    client.post("/auth/signup", json={"email": email, "password": "pass1", "name": "A"})
    r = client.post("/auth/signup", json={"email": email, "password": "pass2", "name": "B"})
    assert r.status_code == 400
    assert "already registered" in r.json()["detail"].lower()


def test_login_success(client):
    email = _unique_email()
    password = "LoginPass1!"
    client.post("/auth/signup", json={"email": email, "password": password, "name": "LoginUser"})

    r = client.post("/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200
    body = r.json()
    assert "token" in body
    assert body["email"] == email


def test_login_wrong_password(client):
    email = _unique_email()
    client.post("/auth/signup", json={"email": email, "password": "correct", "name": "U"})
    r = client.post("/auth/login", json={"email": email, "password": "wrong"})
    assert r.status_code == 401


def test_login_unknown_user(client):
    r = client.post("/auth/login", json={"email": "nobody@nowhere.io", "password": "x"})
    assert r.status_code == 401


def test_me_authenticated(client, auth_headers):
    r = client.get("/auth/me", headers=auth_headers)
    assert r.status_code == 200
    body = r.json()
    assert "email" in body


def test_me_unauthenticated(client):
    r = client.get("/auth/me")
    assert r.status_code == 401


def test_me_invalid_token(client):
    r = client.get("/auth/me", headers={"Authorization": "Bearer totally.invalid.token"})
    assert r.status_code == 401
