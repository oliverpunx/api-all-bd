"""Endpoints: POST /auth/login, /auth/refresh, /auth/logout, /auth/change-password; GET /auth/me"""
import time

import jwt
import pytest

from app.core.config import get_settings
from app.db.models import Role
from tests.conftest import API, PASSWORD, bearer, login, make_user


# ------------------------------------------------------------------ login
def test_login_success_returns_token_pair(client):
    make_user("ana")
    body = login(client, "ana")
    assert body["token_type"] == "bearer"
    assert body["expires_in"] == get_settings().access_token_ttl_seconds
    assert len(body["refresh_token"]) > 40
    claims = jwt.decode(body["access_token"], options={"verify_signature": False})
    assert {"sub", "exp", "iat", "jti", "iss", "aud", "type"} <= claims.keys()
    assert claims["type"] == "access"


def test_login_wrong_password_and_unknown_user_return_same_generic_error(client):
    make_user("ana")
    r1 = client.post(f"{API}/auth/login", json={"username": "ana", "password": "incorrecta"})
    r2 = client.post(f"{API}/auth/login", json={"username": "noexiste", "password": "incorrecta"})
    assert r1.status_code == r2.status_code == 401
    assert r1.json()["detail"] == r2.json()["detail"]
    assert r1.headers["content-type"].startswith("application/problem+json")


def test_login_inactive_user_rejected(client):
    make_user("ana", active=False)
    r = client.post(f"{API}/auth/login", json={"username": "ana", "password": PASSWORD})
    assert r.status_code == 401


def test_login_account_lockout_after_failed_attempts(client):
    make_user("ana")
    for _ in range(get_settings().max_failed_logins):
        client.post(f"{API}/auth/login", json={"username": "ana", "password": "mala"})
    # Incluso con la contraseña correcta, la cuenta está bloqueada
    r = client.post(f"{API}/auth/login", json={"username": "ana", "password": PASSWORD})
    assert r.status_code == 401


def test_login_rate_limited_per_username(client, monkeypatch):
    monkeypatch.setenv("DBG_RATE_LIMIT_LOGIN_PER_MINUTE", "3")
    get_settings.cache_clear()
    make_user("ana")
    codes = [client.post(f"{API}/auth/login", json={"username": "ana", "password": "x"}).status_code
             for _ in range(5)]
    assert codes[-1] == 429
    r = client.post(f"{API}/auth/login", json={"username": "ana", "password": "x"})
    assert "retry-after" in {k.lower() for k in r.headers}


@pytest.mark.parametrize("payload", [
    {"username": "ana"},
    {"username": "a' OR '1'='1", "password": "x"},
    {"username": "ana", "password": "x", "role": "admin"},  # mass assignment
    {"username": "ana", "password": "x" * 500},
])
def test_login_rejects_malformed_payloads(client, payload):
    assert client.post(f"{API}/auth/login", json=payload).status_code == 422


def test_validation_errors_do_not_echo_password(client):
    r = client.post(f"{API}/auth/login", json={"username": "ana", "password": "SuperSecreto" * 20})
    assert "SuperSecreto" not in r.text


# ------------------------------------------------------------------ tokens inválidos
def _forge(secret: str, **overrides) -> str:
    s = get_settings()
    now = int(time.time())
    payload = {"sub": "x" * 32, "role": "admin", "type": "access", "iss": s.jwt_issuer, "aud": s.jwt_audience,
               "iat": now, "nbf": now, "exp": now + 60, "jti": "j", "ver": 0} | overrides
    return jwt.encode(payload, secret, algorithm="HS256")


def test_rejects_token_signed_with_other_key(client):
    token = _forge("otra-clave-distinta-de-al-menos-32-bytes!!")
    assert client.get(f"{API}/auth/me", headers=bearer(token)).status_code == 401


def test_rejects_alg_none_token(client):
    u = make_user("ana")
    s = get_settings()
    token = jwt.encode({"sub": u.id, "type": "access", "iss": s.jwt_issuer, "aud": s.jwt_audience,
                        "iat": int(time.time()), "exp": int(time.time()) + 60}, None, algorithm="none")
    assert client.get(f"{API}/auth/me", headers=bearer(token)).status_code == 401


@pytest.mark.parametrize("override", [
    {"exp": int(time.time()) - 100},
    {"aud": "otra-audiencia"},
    {"iss": "otro-emisor"},
    {"type": "refresh"},
])
def test_rejects_expired_or_wrong_claims(client, override):
    u = make_user("ana")
    token = _forge(get_settings().jwt_secret.get_secret_value(), sub=u.id, **override)
    assert client.get(f"{API}/auth/me", headers=bearer(token)).status_code == 401


def test_rejects_missing_or_garbage_credentials(client):
    assert client.get(f"{API}/auth/me").status_code == 401
    assert client.get(f"{API}/auth/me", headers={"Authorization": "Bearer basura"}).status_code == 401
    assert client.get(f"{API}/auth/me", headers={"Authorization": "Basic YTpi"}).status_code == 401


def test_role_is_read_from_database_not_token(client):
    """Un token con role=admin forjado (pero bien firmado) no otorga privilegios: el rol viene de la BD."""
    u = make_user("ana", Role.reader)
    token = _forge(get_settings().jwt_secret.get_secret_value(), sub=u.id, role="admin")
    assert client.get(f"{API}/users", headers=bearer(token)).status_code == 403


# ------------------------------------------------------------------ me
def test_me_returns_profile_and_permissions(client, reader):
    r = client.get(f"{API}/auth/me", headers=reader[1])
    assert r.status_code == 200
    body = r.json()
    assert body["username"] == "reader" and body["role"] == "reader"
    assert "query:execute" in body["permissions"] and "users:manage" not in body["permissions"]
    assert "password_hash" not in body


# ------------------------------------------------------------------ refresh / logout
def test_refresh_rotates_tokens(client):
    make_user("ana")
    t1 = login(client, "ana")
    r = client.post(f"{API}/auth/refresh", json={"refresh_token": t1["refresh_token"]})
    assert r.status_code == 200
    t2 = r.json()
    assert t2["refresh_token"] != t1["refresh_token"]
    assert client.get(f"{API}/auth/me", headers=bearer(t2["access_token"])).status_code == 200


def test_refresh_reuse_revokes_whole_family(client):
    make_user("ana")
    t1 = login(client, "ana")
    t2 = client.post(f"{API}/auth/refresh", json={"refresh_token": t1["refresh_token"]}).json()
    # Reutilizar t1 (posible robo) => 401 y se revoca la familia, incluido t2
    assert client.post(f"{API}/auth/refresh", json={"refresh_token": t1["refresh_token"]}).status_code == 401
    assert client.post(f"{API}/auth/refresh", json={"refresh_token": t2["refresh_token"]}).status_code == 401


def test_refresh_with_invalid_token(client):
    r = client.post(f"{API}/auth/refresh", json={"refresh_token": "x" * 40})
    assert r.status_code == 401


def test_logout_revokes_refresh_token(client):
    make_user("ana")
    t = login(client, "ana")
    assert client.post(f"{API}/auth/logout", json={"refresh_token": t["refresh_token"]}).status_code == 204
    assert client.post(f"{API}/auth/refresh", json={"refresh_token": t["refresh_token"]}).status_code == 401
    # idempotente
    assert client.post(f"{API}/auth/logout", json={"refresh_token": t["refresh_token"]}).status_code == 204


# ------------------------------------------------------------------ change-password
def test_change_password_success_invalidates_old_sessions(client):
    make_user("ana")
    t = login(client, "ana")
    new = "Otra!Clave-Segura-99"
    r = client.post(f"{API}/auth/change-password", headers=bearer(t["access_token"]),
                    json={"current_password": PASSWORD, "new_password": new})
    assert r.status_code == 204
    assert client.get(f"{API}/auth/me", headers=bearer(t["access_token"])).status_code == 401
    assert client.post(f"{API}/auth/refresh", json={"refresh_token": t["refresh_token"]}).status_code == 401
    login(client, "ana", new)


def test_change_password_wrong_current(client):
    make_user("ana")
    t = login(client, "ana")
    r = client.post(f"{API}/auth/change-password", headers=bearer(t["access_token"]),
                    json={"current_password": "mala", "new_password": "Otra!Clave-Segura-99"})
    assert r.status_code == 401


@pytest.mark.parametrize("weak", ["corta1!", "todominusculasylargas", "Password123!Password", "ana-Clave!2026x"])
def test_change_password_enforces_policy(client, weak):
    make_user("ana")
    t = login(client, "ana")
    r = client.post(f"{API}/auth/change-password", headers=bearer(t["access_token"]),
                    json={"current_password": PASSWORD, "new_password": weak})
    assert r.status_code == 422
    assert r.json()["errors"]
