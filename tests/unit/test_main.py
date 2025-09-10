import pytest
from fastapi.testclient import TestClient
import app.main

client = TestClient(app.main.app)

# ------------------------
# Auth endpoint
# ------------------------

def test_auth_missing_bearer():
    r = client.get("/auth")
    assert r.status_code == 401
    assert "missing bearer" in r.text


def test_auth_invalid_token(monkeypatch):
    def fake_verify_jwt(_):
        raise ValueError("bad token")
    monkeypatch.setattr("app.main.verify_jwt", fake_verify_jwt)

    r = client.get("/auth", headers={"Authorization": "Bearer fake"})
    assert r.status_code == 401
    assert "invalid" in r.text


def test_auth_valid_token_with_roles(monkeypatch):
    fake_claims = {"preferred_username": "bob", "email": "bob@test.com", "realm_access": {"roles": ["product:read"]}}

    monkeypatch.setattr("app.main.verify_jwt", lambda t: fake_claims)
    monkeypatch.setattr("app.main.verify_roles", lambda c, required_roles=None: True)

    r = client.get("/auth", headers={"Authorization": "Bearer faketoken", "X-Forwarded-Uri": "/api/product"})
    assert r.status_code == 200
    assert r.headers["X-Authenticated-User"] == "bob"
    assert r.headers["X-Authenticated-Email"] == "bob@test.com"


def test_auth_valid_but_missing_role(monkeypatch):
    fake_claims = {"preferred_username": "bob", "email": "bob@test.com", "realm_access": {"roles": []}}
    monkeypatch.setattr("app.main.verify_jwt", lambda t: fake_claims)

    r = client.get("/auth", headers={"Authorization": "Bearer faketoken", "X-Forwarded-Uri": "/api/product"})
    assert r.status_code == 401
    assert "Missing role" in r.text


def test_auth_order_roles(monkeypatch):
    fake_claims = {"preferred_username": "alice", "email": "a@test.com", "realm_access": {"roles": ["order:read"]}}
    monkeypatch.setattr("app.main.verify_jwt", lambda t: fake_claims)
    monkeypatch.setattr("app.main.verify_roles", lambda c, required_roles=None: True)

    r = client.get("/auth", headers={"Authorization": "Bearer faketoken", "X-Forwarded-Uri": "/api/order"})
    assert r.status_code == 200
    assert r.headers["X-Authenticated-User"] == "alice"


def test_auth_customer_roles(monkeypatch):
    fake_claims = {"preferred_username": "carol", "email": "c@test.com", "realm_access": {"roles": ["customer:read"]}}
    monkeypatch.setattr("app.main.verify_jwt", lambda t: fake_claims)
    monkeypatch.setattr("app.main.verify_roles", lambda c, required_roles=None: True)

    r = client.get("/auth", headers={"Authorization": "Bearer faketoken", "X-Forwarded-Uri": "/api/customer"})
    assert r.status_code == 200
    assert r.headers["X-Authenticated-User"] == "carol"


def test_auth_with_no_forwarded_uri(monkeypatch):
    fake_claims = {"preferred_username": "dave", "email": "d@test.com"}
    monkeypatch.setattr("app.main.verify_jwt", lambda t: fake_claims)

    r = client.get("/auth", headers={"Authorization": "Bearer faketoken"})
    assert r.status_code == 200
    assert r.headers["X-Authenticated-User"] == "dave"


def test_auth_roles_exception(monkeypatch):
    fake_claims = {"preferred_username": "eve", "email": "eve@test.com"}
    monkeypatch.setattr("app.main.verify_jwt", lambda t: fake_claims)

    def fake_roles(*_, **__):
        raise Exception("boom")
    monkeypatch.setattr("app.main.verify_roles", fake_roles)

    r = client.get("/auth", headers={"Authorization": "Bearer faketoken", "X-Forwarded-Uri": "/api/product"})
    assert r.status_code == 401
    assert "invalid" in r.text

# ------------------------
# JWKS loading
# ------------------------

def test_load_jwks(monkeypatch):
    # Fake JWKS response
    fake_jwks = {"keys": [{"kid": "123", "use": "sig", "alg": "RS256"}]}
    class FakeResponse:
        def raise_for_status(self): pass
        def json(self): return fake_jwks

    monkeypatch.setattr("httpx.get", lambda *a, **kw: FakeResponse())
    keys = app.main.load_jwks(force=True)
    assert any(k["kid"] == "123" for k in keys)
