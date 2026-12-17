"""Endpoints: GET/POST /users, GET/PATCH/DELETE /users/{id} (sólo admin)"""
import pytest

from app.db.models import Role
from tests.conftest import API, PASSWORD, bearer, create_sqlite_conn, login, make_user

NEW = {"username": "nuevo", "password": "Clave!Muy-Segura-2026", "role": "analyst", "email": "n@aquagold.com.ec"}


def test_admin_creates_and_lists_users(client, admin):
    r = client.post(f"{API}/users", json=NEW, headers=admin[1])
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["role"] == "analyst" and "password" not in body and "password_hash" not in body
    lst = client.get(f"{API}/users", headers=admin[1]).json()
    assert lst["total"] == 2 and {u["username"] for u in lst["items"]} == {"admin", "nuevo"}


def test_list_users_filters_and_pagination(client, admin):
    make_user("r1", Role.reader)
    make_user("r2", Role.reader, active=False)
    r = client.get(f"{API}/users", params={"role": "reader", "is_active": True}, headers=admin[1]).json()
    assert [u["username"] for u in r["items"]] == ["r1"]
    r = client.get(f"{API}/users", params={"limit": 1, "offset": 1}, headers=admin[1]).json()
    assert len(r["items"]) == 1 and r["total"] == 3
    assert client.get(f"{API}/users", params={"limit": 10_000}, headers=admin[1]).status_code == 422


def test_created_user_can_login(client, admin):
    client.post(f"{API}/users", json=NEW, headers=admin[1])
    login(client, "nuevo", NEW["password"])


def test_duplicate_username_conflict_case_insensitive(client, admin):
    client.post(f"{API}/users", json=NEW, headers=admin[1])
    r = client.post(f"{API}/users", json=NEW | {"username": "NUEVO"}, headers=admin[1])
    assert r.status_code == 409


def test_create_user_weak_password(client, admin):
    r = client.post(f"{API}/users", json=NEW | {"password": "123456"}, headers=admin[1])
    assert r.status_code == 422


@pytest.mark.parametrize("extra", [{"is_admin": True}, {"failed_logins": 0}, {"password_hash": "x"}])
def test_create_user_rejects_unknown_fields_mass_assignment(client, admin, extra):
    assert client.post(f"{API}/users", json=NEW | extra, headers=admin[1]).status_code == 422


@pytest.mark.parametrize("fixture", ["analyst", "reader"])
def test_non_admin_forbidden(client, request, fixture):
    _, headers = request.getfixturevalue(fixture)
    assert client.get(f"{API}/users", headers=headers).status_code == 403
    assert client.post(f"{API}/users", json=NEW, headers=headers).status_code == 403


def test_get_user_and_not_found(client, admin):
    u = make_user("xuser")
    assert client.get(f"{API}/users/{u.id}", headers=admin[1]).json()["username"] == "xuser"
    assert client.get(f"{API}/users/{'0' * 32}", headers=admin[1]).status_code == 404
    assert client.get(f"{API}/users/../../etc", headers=admin[1]).status_code in (404, 422)


def test_update_role_and_deactivate_revokes_sessions(client, admin):
    u = make_user("xuser")
    t = login(client, "xuser")
    r = client.patch(f"{API}/users/{u.id}", json={"role": "analyst", "is_active": False}, headers=admin[1])
    assert r.status_code == 200 and r.json()["role"] == "analyst" and r.json()["is_active"] is False
    assert client.get(f"{API}/auth/me", headers=bearer(t["access_token"])).status_code == 401
    assert client.post(f"{API}/auth/refresh", json={"refresh_token": t["refresh_token"]}).status_code == 401


def test_admin_reset_password_unlocks(client, admin):
    u = make_user("xuser")
    new = "Nueva!Clave-Segura-1"
    assert client.patch(f"{API}/users/{u.id}", json={"password": new}, headers=admin[1]).status_code == 200
    login(client, "xuser", new)
    r = client.post(f"{API}/auth/login", json={"username": "xuser", "password": PASSWORD})
    assert r.status_code == 401


def test_admin_cannot_demote_or_deactivate_self(client, admin):
    uid = admin[0].id
    assert client.patch(f"{API}/users/{uid}", json={"role": "reader"}, headers=admin[1]).status_code == 422
    assert client.patch(f"{API}/users/{uid}", json={"is_active": False}, headers=admin[1]).status_code == 422
    assert client.delete(f"{API}/users/{uid}", headers=admin[1]).status_code == 422


def test_delete_user(client, admin):
    u = make_user("xuser")
    assert client.delete(f"{API}/users/{u.id}", headers=admin[1]).status_code == 204
    assert client.get(f"{API}/users/{u.id}", headers=admin[1]).status_code == 404


def test_delete_user_owning_connections_conflict(client, admin, analyst):
    create_sqlite_conn(client, analyst[1])
    assert client.delete(f"{API}/users/{analyst[0].id}", headers=admin[1]).status_code == 409
