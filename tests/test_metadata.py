"""Endpoints: GET /connections/{id}/schemas, /objects, /objects/{name}"""
import pytest

from tests.conftest import API, create_sqlite_conn


def test_list_schemas(client, analyst, shop):
    r = client.get(f"{API}/connections/{shop['id']}/schemas", headers=analyst[1])
    assert r.status_code == 200 and "main" in r.json()


def test_list_objects_tables_and_views(client, analyst, shop):
    r = client.get(f"{API}/connections/{shop['id']}/objects", headers=analyst[1])
    assert r.status_code == 200
    objs = {o["name"]: o["type"] for o in r.json()}
    assert objs["customers"] == "table" and objs["orders"] == "table"
    assert objs["v_customer_totals"] == "view"


def test_describe_table_with_pk_and_fk(client, analyst, shop):
    r = client.get(f"{API}/connections/{shop['id']}/objects/orders", headers=analyst[1])
    assert r.status_code == 200
    body = r.json()
    cols = {c["name"]: c for c in body["columns"]}
    assert cols["id"]["primary_key"] is True
    assert body["foreign_keys"][0]["columns"] == ["customer_id"]
    assert body["foreign_keys"][0]["referred_columns"] == ["id"]


def test_describe_view(client, analyst, shop):
    r = client.get(f"{API}/connections/{shop['id']}/objects/v_customer_totals", headers=analyst[1])
    assert r.status_code == 200
    assert {c["name"] for c in r.json()["columns"]} == {"customer_id", "name", "total"}


def test_describe_unknown_object_404(client, analyst, shop):
    assert client.get(f"{API}/connections/{shop['id']}/objects/nope", headers=analyst[1]).status_code == 404


@pytest.mark.parametrize("name", ["orders;DROP TABLE x", "orders--", "1abc", "a.b.c"])
def test_describe_invalid_identifier_422(client, analyst, shop, name):
    r = client.get(f"{API}/connections/{shop['id']}/objects/{name}", headers=analyst[1])
    assert r.status_code in (404, 422)


def test_invalid_schema_param(client, analyst, shop):
    r = client.get(f"{API}/connections/{shop['id']}/objects", params={"schema": "x'; --"}, headers=analyst[1])
    assert r.status_code == 422


def test_allowed_objects_restricts_catalog(client, analyst):
    c = create_sqlite_conn(client, analyst[1], name="restricted", allowed_objects=["customers", "orders"])
    names = {o["name"] for o in client.get(f"{API}/connections/{c['id']}/objects", headers=analyst[1]).json()}
    assert names == {"customers", "orders"}
    # 'secrets' existe en la BD, pero no está permitido => 404 (no se revela su existencia)
    assert client.get(f"{API}/connections/{c['id']}/objects/secrets", headers=analyst[1]).status_code == 404


def test_metadata_requires_access_to_connection(client, analyst2, shop):
    assert client.get(f"{API}/connections/{shop['id']}/objects", headers=analyst2[1]).status_code == 404


def test_foreign_keys_to_forbidden_objects_are_hidden(client, analyst):
    c = create_sqlite_conn(client, analyst[1], name="only-orders", allowed_objects=["orders"])
    body = client.get(f"{API}/connections/{c['id']}/objects/orders", headers=analyst[1]).json()
    assert body["foreign_keys"] == [] and "customers" not in str(body)


def test_allowed_objects_is_case_sensitive(client, analyst):
    c = create_sqlite_conn(client, analyst[1], name="cs", allowed_objects=["Customers"])
    assert client.get(f"{API}/connections/{c['id']}/objects/customers", headers=analyst[1]).status_code == 404


def test_describe_uses_default_schema(client, analyst):
    """Regresión (e2e PostgreSQL): describe con default_schema y sin ?schema= debe resolver el esquema."""
    c = create_sqlite_conn(client, analyst[1], name="with-schema", default_schema="main")
    r = client.get(f"{API}/connections/{c['id']}/objects/orders", headers=analyst[1])
    assert r.status_code == 200 and r.json()["schema"] == "main"
    assert r.json()["foreign_keys"][0]["references"] == "main.customers"
