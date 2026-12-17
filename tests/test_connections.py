"""Endpoints: /connections (CRUD), /connections/dialects, /connections/{id}/test, /connections/{id}/grants"""
import pytest

from app.core.config import get_settings
from app.core.security import decrypt_secret
from app.db.models import DbConnection
from app.db.session import session_factory
from tests.conftest import API, create_sqlite_conn

PG = {"name": "pg-prod", "dialect": "postgresql", "host": "10.20.30.40", "database": "erp",
      "username": "readonly", "password": "P@ss:w/rd?#&=", "options": {"sslmode": "require"},
      "default_schema": "public"}


# ------------------------------------------------------------------ dialects
def test_list_dialects(client, reader):
    r = client.get(f"{API}/connections/dialects", headers=reader[1])
    assert r.status_code == 200
    keys = {d["key"] for d in r.json()}
    assert {"postgresql", "mysql", "mariadb", "mssql", "oracle"} <= keys
    pg = next(d for d in r.json() if d["key"] == "postgresql")
    assert pg["default_port"] == 5432 and "verify-full" in pg["options"]["sslmode"]


def test_dialects_requires_auth(client):
    assert client.get(f"{API}/connections/dialects").status_code == 401


# ------------------------------------------------------------------ create
def test_create_postgres_connection_encrypts_password(client, analyst):
    r = client.post(f"{API}/connections", json=PG, headers=analyst[1])
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["port"] == 5432 and body["has_password"] is True
    assert "password" not in body and "password_enc" not in body
    assert PG["password"] not in r.text
    with session_factory() as db:
        c = db.get(DbConnection, body["id"])
        assert c.password_enc.startswith("v1:") and PG["password"] not in c.password_enc
        assert decrypt_secret(c.password_enc, c.id) == PG["password"]


def test_encrypted_password_bound_to_connection_id(client, analyst):
    """AES-GCM con AAD=id: copiar el secreto cifrado a otra conexión no permite descifrarlo."""
    body = client.post(f"{API}/connections", json=PG, headers=analyst[1]).json()
    with session_factory() as db:
        enc = db.get(DbConnection, body["id"]).password_enc
    with pytest.raises(Exception):  # noqa: B017
        decrypt_secret(enc, "0" * 32)


@pytest.mark.parametrize("dialect,port", [("mysql", 3306), ("mariadb", 3306), ("mssql", 1433), ("oracle", 1521)])
def test_create_each_supported_engine(client, analyst, dialect, port):
    payload = PG | {"name": f"c-{dialect}", "dialect": dialect, "options": {}}
    r = client.post(f"{API}/connections", json=payload, headers=analyst[1])
    assert r.status_code == 201, r.text
    assert r.json()["port"] == port


@pytest.mark.parametrize("host", [
    "169.254.169.254",          # metadata cloud
    "metadata.google.internal",
    "127.0.0.1", "localhost",   # loopback (deshabilitado por defecto)
    "0.0.0.0",
    "224.0.0.1",                # multicast
    "100.100.100.200",          # CGNAT / metadata Alibaba Cloud
    "[::1]",
    "host;rm -rf /", "http://evil.com", "evil.com/../x", "a" * 300,
])
def test_ssrf_and_malformed_hosts_rejected(client, analyst, host):
    r = client.post(f"{API}/connections", json=PG | {"host": host}, headers=analyst[1])
    assert r.status_code == 422, (host, r.text)


def test_private_networks_can_be_disabled(client, analyst, monkeypatch):
    monkeypatch.setenv("DBG_ALLOW_PRIVATE_NETWORKS", "false")
    get_settings.cache_clear()
    assert client.post(f"{API}/connections", json=PG, headers=analyst[1]).status_code == 422


def test_host_allowlist(client, analyst, monkeypatch):
    monkeypatch.setenv("DBG_DB_HOST_ALLOWLIST", '["10.20.0.0/16"]')
    get_settings.cache_clear()
    assert client.post(f"{API}/connections", json=PG, headers=analyst[1]).status_code == 201
    other = PG | {"name": "x", "host": "10.99.0.1"}
    assert client.post(f"{API}/connections", json=other, headers=analyst[1]).status_code == 422


@pytest.mark.parametrize("options", [
    {"sslmode": "disable; DROP TABLE x"},
    {"sslrootcert": "/etc/passwd"},          # opción fuera de la allowlist
    {"options": "-c log_statement=all"},
])
def test_driver_options_allowlist(client, analyst, options):
    r = client.post(f"{API}/connections", json=PG | {"options": options}, headers=analyst[1])
    assert r.status_code == 422


@pytest.mark.parametrize("database", ["../../etc/passwd", "/etc/passwd", "shop.db;", "..\\..\\x.db", "x.txt"])
def test_sqlite_path_traversal_rejected(client, analyst, database):
    r = client.post(f"{API}/connections", json={"name": "t", "dialect": "sqlite", "database": database},
                    headers=analyst[1])
    assert r.status_code == 422


def test_unknown_dialect_and_missing_fields(client, analyst):
    assert client.post(f"{API}/connections", json=PG | {"dialect": "mongodb"}, headers=analyst[1]).status_code == 422
    no_host = {k: v for k, v in PG.items() if k != "host"}
    assert client.post(f"{API}/connections", json=no_host, headers=analyst[1]).status_code == 422


def test_duplicate_name_conflict(client, analyst):
    client.post(f"{API}/connections", json=PG, headers=analyst[1])
    assert client.post(f"{API}/connections", json=PG | {"name": "PG-PROD"}, headers=analyst[1]).status_code == 409


def test_reader_cannot_create(client, reader):
    assert client.post(f"{API}/connections", json=PG, headers=reader[1]).status_code == 403


# ------------------------------------------------------------------ read / BOLA
def test_list_only_accessible_connections(client, analyst, analyst2, admin):
    create_sqlite_conn(client, analyst[1], name="a1")
    create_sqlite_conn(client, analyst2[1], name="a2")
    names = lambda h: {c["name"] for c in client.get(f"{API}/connections", headers=h).json()["items"]}  # noqa: E731
    assert names(analyst[1]) == {"a1"}
    assert names(analyst2[1]) == {"a2"}
    assert names(admin[1]) == {"a1", "a2"}


def test_get_other_users_connection_returns_404(client, analyst, analyst2):
    c = create_sqlite_conn(client, analyst[1])
    assert client.get(f"{API}/connections/{c['id']}", headers=analyst[1]).status_code == 200
    assert client.get(f"{API}/connections/{c['id']}", headers=analyst2[1]).status_code == 404
    assert client.get(f"{API}/connections/{'f' * 32}", headers=analyst[1]).status_code == 404


def test_invalid_id_format(client, analyst):
    assert client.get(f"{API}/connections/1 OR 1=1", headers=analyst[1]).status_code == 422


# ------------------------------------------------------------------ update / delete
def test_update_connection(client, analyst):
    c = client.post(f"{API}/connections", json=PG, headers=analyst[1]).json()
    r = client.patch(f"{API}/connections/{c['id']}", json={"description": "ERP", "port": 6432,
                                                           "password": "nueva"}, headers=analyst[1])
    assert r.status_code == 200 and r.json()["port"] == 6432 and r.json()["description"] == "ERP"
    with session_factory() as db:
        assert decrypt_secret(db.get(DbConnection, c["id"]).password_enc, c["id"]) == "nueva"


def test_update_revalidates_host(client, analyst):
    c = client.post(f"{API}/connections", json=PG, headers=analyst[1]).json()
    r = client.patch(f"{API}/connections/{c['id']}", json={"host": "169.254.169.254"}, headers=analyst[1])
    assert r.status_code == 422


def test_only_owner_or_admin_can_modify(client, analyst, analyst2, admin):
    c = create_sqlite_conn(client, analyst[1])
    client.post(f"{API}/connections/{c['id']}/grants", json={"user_id": analyst2[0].id}, headers=analyst[1])
    # analyst2 tiene acceso de lectura pero no puede modificar
    assert client.patch(f"{API}/connections/{c['id']}", json={"description": "x"},
                        headers=analyst2[1]).status_code == 403
    assert client.patch(f"{API}/connections/{c['id']}", json={"description": "x"},
                        headers=admin[1]).status_code == 200


def test_delete_connection(client, analyst):
    c = create_sqlite_conn(client, analyst[1])
    assert client.delete(f"{API}/connections/{c['id']}", headers=analyst[1]).status_code == 204
    assert client.get(f"{API}/connections/{c['id']}", headers=analyst[1]).status_code == 404


# ------------------------------------------------------------------ test connectivity
def test_test_connection_ok(client, analyst, shop):
    r = client.post(f"{API}/connections/{shop['id']}/test", headers=analyst[1])
    assert r.status_code == 200 and r.json()["ok"] is True


def test_test_connection_unreachable_returns_generic_502(client, analyst, monkeypatch):
    from sqlalchemy.exc import OperationalError

    import app.connectors.introspection as intro

    c = client.post(f"{API}/connections", json=PG, headers=analyst[1]).json()

    def boom(_conn):
        raise OperationalError("SELECT 1", {}, Exception('password authentication failed for user "readonly"'))

    monkeypatch.setattr(intro.engine_manager, "get", boom)
    r = client.post(f"{API}/connections/{c['id']}/test", headers=analyst[1])
    assert r.status_code == 502
    assert "readonly" not in r.text and "password" not in r.text.lower()


def test_test_connection_errors_are_uniform(client, analyst, monkeypatch):
    """Timeout y rechazo responden igual (502) para no servir de escáner de puertos internos."""
    from sqlalchemy.exc import OperationalError

    import app.connectors.introspection as intro

    c = client.post(f"{API}/connections", json=PG, headers=analyst[1]).json()
    monkeypatch.setattr(intro.engine_manager, "get",
                        lambda _c: (_ for _ in ()).throw(OperationalError("x", {}, Exception("connection timed out"))))
    assert client.post(f"{API}/connections/{c['id']}/test", headers=analyst[1]).status_code == 502


# ------------------------------------------------------------------ grants
def test_grant_lifecycle(client, analyst, reader):
    c = create_sqlite_conn(client, analyst[1])
    assert client.get(f"{API}/connections/{c['id']}", headers=reader[1]).status_code == 404
    r = client.post(f"{API}/connections/{c['id']}/grants", json={"user_id": reader[0].id}, headers=analyst[1])
    assert r.status_code == 201
    assert client.get(f"{API}/connections/{c['id']}", headers=reader[1]).status_code == 200
    assert len(client.get(f"{API}/connections/{c['id']}/grants", headers=analyst[1]).json()) == 1
    dup = client.post(f"{API}/connections/{c['id']}/grants", json={"user_id": reader[0].id}, headers=analyst[1])
    assert dup.status_code == 409
    assert client.delete(f"{API}/connections/{c['id']}/grants/{reader[0].id}", headers=analyst[1]).status_code == 204
    assert client.get(f"{API}/connections/{c['id']}", headers=reader[1]).status_code == 404


def test_grant_to_unknown_user_and_by_non_owner(client, analyst, analyst2):
    c = create_sqlite_conn(client, analyst[1])
    assert client.post(f"{API}/connections/{c['id']}/grants", json={"user_id": "0" * 32},
                       headers=analyst[1]).status_code == 404
    assert client.post(f"{API}/connections/{c['id']}/grants", json={"user_id": analyst2[0].id},
                       headers=analyst2[1]).status_code == 404


def test_changing_target_requires_password(client, analyst):
    """No se puede redirigir la contraseña almacenada a otro servidor sin volver a enviarla."""
    c = client.post(f"{API}/connections", json=PG, headers=analyst[1]).json()
    for change in ({"host": "10.99.99.99"}, {"port": 6543}, {"username": "otro"}, {"database": "otra"}):
        r = client.patch(f"{API}/connections/{c['id']}", json=change, headers=analyst[1])
        assert r.status_code == 422, change
    r = client.patch(f"{API}/connections/{c['id']}", json={"host": "10.99.99.99", "password": "x"},
                     headers=analyst[1])
    assert r.status_code == 200
    # cambios que no afectan el destino no requieren contraseña
    assert client.patch(f"{API}/connections/{c['id']}", json={"description": "d"},
                        headers=analyst[1]).status_code == 200


def test_grantee_sees_reduced_connection_view(client, analyst, reader):
    c = client.post(f"{API}/connections", json=PG, headers=analyst[1]).json()
    client.post(f"{API}/connections/{c['id']}/grants", json={"user_id": reader[0].id}, headers=analyst[1])
    body = client.get(f"{API}/connections/{c['id']}", headers=reader[1]).json()
    assert body["host"] is None and body["username"] is None and body["port"] is None
    assert body["options"] == {} and body["database"] == "***"
    owner = client.get(f"{API}/connections/{c['id']}", headers=analyst[1]).json()
    assert owner["host"] == "10.20.30.40"
