"""Endpoint: GET /audit (sólo admin)"""
from tests.conftest import API


def test_admin_lists_audit_events(client, admin):
    client.post(f"{API}/auth/login", json={"username": "admin", "password": "mala"})
    r = client.get(f"{API}/audit", headers=admin[1])
    assert r.status_code == 200
    actions = {(e["action"], e["outcome"]) for e in r.json()["items"]}
    assert ("auth.login", "success") in actions and ("auth.login", "failure") in actions


def test_audit_filters(client, admin):
    client.post(f"{API}/auth/login", json={"username": "admin", "password": "mala"})
    r = client.get(f"{API}/audit", params={"outcome": "failure"}, headers=admin[1]).json()
    assert r["items"] and all(e["outcome"] == "failure" for e in r["items"])
    r = client.get(f"{API}/audit", params={"actor_id": admin[0].id, "action": "auth.login"}, headers=admin[1]).json()
    assert all(e["actor_id"] == admin[0].id for e in r["items"])
    assert client.get(f"{API}/audit", params={"action": "x'; DROP"}, headers=admin[1]).status_code == 422


def test_authorization_denials_are_audited(client, admin, reader):
    client.get(f"{API}/users", headers=reader[1])
    r = client.get(f"{API}/audit", params={"action": "authz.denied"}, headers=admin[1]).json()
    assert r["items"][0]["actor_id"] == reader[0].id


def test_audit_never_stores_secrets(client, admin):
    client.post(f"{API}/auth/login", json={"username": "admin", "password": "ClaveQueNoDebeAparecer!1"})
    assert "ClaveQueNoDebeAparecer" not in client.get(f"{API}/audit", headers=admin[1]).text


def test_non_admin_cannot_read_audit(client, analyst):
    assert client.get(f"{API}/audit", headers=analyst[1]).status_code == 403
