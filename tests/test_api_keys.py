"""Endpoints: GET/POST /api-keys, DELETE /api-keys/{id} y autenticación con X-API-Key"""
from datetime import timedelta

import pytest

from app.core.utils import now
from app.db.models import ApiKey
from app.db.session import session_factory
from tests.conftest import API

ALL = ["connections:read", "metadata:read", "query:execute"]
Q = {"source": {"table": "customers"}, "select": [{"column": "name"}], "limit": 1}


def _create(client, headers, scopes=None, **kw):
    r = client.post(f"{API}/api-keys", json={"name": "etl", "scopes": scopes or ALL} | kw, headers=headers)
    assert r.status_code == 201, r.text
    return r.json()


def test_create_key_returns_secret_once(client, analyst):
    k = _create(client, analyst[1])
    assert k["api_key"].startswith(f"dbg_{k['prefix']}_")
    assert k["expires_at"] is not None
    listed = client.get(f"{API}/api-keys", headers=analyst[1]).json()
    assert len(listed) == 1 and "api_key" not in listed[0] and "key_hash" not in listed[0]


def test_key_is_stored_hashed(client, analyst):
    k = _create(client, analyst[1])
    with session_factory() as db:
        stored = db.get(ApiKey, k["id"])
        assert k["api_key"] not in stored.key_hash and len(stored.key_hash) == 64


def test_authenticate_with_api_key_and_query(client, analyst, shop):
    k = _create(client, analyst[1])
    h = {"X-API-Key": k["api_key"]}
    me = client.get(f"{API}/auth/me", headers=h).json()
    assert me["auth_type"] == "api_key" and set(me["permissions"]) == set(ALL)
    r = client.post(f"{API}/connections/{shop['id']}/query", json=Q, headers=h)
    assert r.status_code == 200


@pytest.mark.parametrize("scopes", [["users:manage"], ["connections:create"], ["api_keys:manage"], ["audit:read"]])
def test_privileged_scopes_not_allowed(client, admin, scopes):
    r = client.post(f"{API}/api-keys", json={"name": "x", "scopes": scopes}, headers=admin[1])
    assert r.status_code == 422


def test_admin_key_cannot_manage_users_or_keys(client, admin):
    k = _create(client, admin[1])
    h = {"X-API-Key": k["api_key"]}
    assert client.get(f"{API}/users", headers=h).status_code == 403
    assert client.post(f"{API}/api-keys", json={"name": "x", "scopes": ALL}, headers=h).status_code == 403
    assert client.post(f"{API}/connections", json={"name": "z", "dialect": "sqlite", "database": "shop.db"},
                       headers=h).status_code == 403


def test_scope_restriction_enforced(client, analyst, shop):
    k = _create(client, analyst[1], scopes=["metadata:read"])
    h = {"X-API-Key": k["api_key"]}
    assert client.post(f"{API}/connections/{shop['id']}/query", json=Q, headers=h).status_code == 403
    assert client.get(f"{API}/connections/{shop['id']}/objects", headers=h).status_code == 200


def test_revoke_key(client, analyst):
    k = _create(client, analyst[1])
    assert client.delete(f"{API}/api-keys/{k['id']}", headers=analyst[1]).status_code == 204
    assert client.get(f"{API}/auth/me", headers={"X-API-Key": k["api_key"]}).status_code == 401
    assert client.delete(f"{API}/api-keys/{k['id']}", headers=analyst[1]).status_code == 204  # idempotente


def test_cannot_revoke_other_users_key_bola(client, analyst, analyst2):
    k = _create(client, analyst[1])
    assert client.delete(f"{API}/api-keys/{k['id']}", headers=analyst2[1]).status_code == 404


def test_expired_key_rejected(client, analyst):
    k = _create(client, analyst[1])
    with session_factory() as db:
        db.get(ApiKey, k["id"]).expires_at = now() - timedelta(seconds=1)
        db.commit()
    assert client.get(f"{API}/auth/me", headers={"X-API-Key": k["api_key"]}).status_code == 401


@pytest.mark.parametrize("value", ["dbg_xxx", "dbg_0123456789ab_" + "A" * 43, "", "' OR 1=1 --"])
def test_invalid_keys_rejected(client, value):
    assert client.get(f"{API}/auth/me", headers={"X-API-Key": value}).status_code == 401


def test_key_tampered_secret_rejected(client, analyst):
    k = _create(client, analyst[1])["api_key"]
    tampered = k[:-1] + ("A" if k[-1] != "A" else "B")
    assert client.get(f"{API}/auth/me", headers={"X-API-Key": tampered}).status_code == 401


def test_both_credentials_rejected(client, analyst):
    k = _create(client, analyst[1])
    h = analyst[1] | {"X-API-Key": k["api_key"]}
    assert client.get(f"{API}/auth/me", headers=h).status_code == 401


def test_expiration_bounds(client, analyst):
    r = client.post(f"{API}/api-keys", json={"name": "x", "scopes": ALL, "expires_in_days": 1000},
                    headers=analyst[1])
    assert r.status_code == 422
