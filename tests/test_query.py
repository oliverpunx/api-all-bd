"""Endpoints: POST /connections/{id}/query y /connections/{id}/query/preview"""
import sqlite3

import pytest

from tests.conftest import _TARGETS, API, create_sqlite_conn


@pytest.fixture
def q(client, analyst, shop):
    def run(body, headers=None, expect=200):
        r = client.post(f"{API}/connections/{shop['id']}/query", json=body, headers=headers or analyst[1])
        assert r.status_code == expect, r.text
        return r.json()
    return run


# ------------------------------------------------------------------ básicos
def test_select_all_columns_default(q):
    r = q({"source": {"table": "customers"}, "order_by": [{"column": "id"}]})
    assert [c["name"] for c in r["columns"]] == ["id", "name", "country", "email"]
    assert r["row_count"] == 4 and r["rows"][0]["name"] == "Acme"
    assert r["truncated"] is False


def test_select_with_alias_and_arrays_output(q):
    r = q({"source": {"table": "customers", "alias": "c"},
           "select": [{"column": "c.name", "alias": "cliente"}], "order_by": [{"column": "cliente"}],
           "output": "arrays"})
    assert r["columns"][0]["name"] == "cliente"
    assert r["rows"][0] == ["100% Real_Co"]


def test_query_view(q):
    r = q({"source": {"table": "v_customer_totals"}, "order_by": [{"column": "total", "direction": "desc"}]})
    assert r["rows"][0]["name"] == "Globex" and r["rows"][0]["total"] == 580


# ------------------------------------------------------------------ filtros
@pytest.mark.parametrize("where,expected", [
    ({"column": "country", "op": "eq", "value": "EC"}, {"Acme", "Initech"}),
    ({"column": "country", "op": "ne", "value": "EC"}, {"Globex", "100% Real_Co"}),
    ({"column": "id", "op": "gt", "value": 2}, {"Initech", "100% Real_Co"}),
    ({"column": "id", "op": "lte", "value": 1}, {"Acme"}),
    ({"column": "id", "op": "in", "value": [1, 3]}, {"Acme", "Initech"}),
    ({"column": "id", "op": "not_in", "value": [1, 3]}, {"Globex", "100% Real_Co"}),
    ({"column": "id", "op": "between", "value": [2, 3]}, {"Globex", "Initech"}),
    ({"column": "name", "op": "like", "value": "%e%"}, {"Acme", "Globex", "Initech", "100% Real_Co"}),
    ({"column": "name", "op": "ilike", "value": "a%"}, {"Acme"}),
    ({"column": "name", "op": "starts_with", "value": "Glo"}, {"Globex"}),
    ({"column": "name", "op": "ends_with", "value": "tech"}, {"Initech"}),
    ({"column": "email", "op": "is_null"}, {"Initech"}),
    ({"column": "email", "op": "is_not_null"}, {"Acme", "Globex", "100% Real_Co"}),
    ({"or": [{"column": "id", "op": "eq", "value": 1}, {"column": "id", "op": "eq", "value": 2}]}, {"Acme", "Globex"}),
    ({"and": [{"column": "country", "op": "eq", "value": "EC"},
              {"not": {"column": "name", "op": "eq", "value": "Acme"}}]}, {"Initech"}),
])
def test_filter_operators(q, where, expected):
    r = q({"source": {"table": "customers"}, "select": [{"column": "name"}], "where": where})
    assert {row["name"] for row in r["rows"]} == expected


def test_contains_escapes_wildcards(q):
    """'%' y '_' en contains se tratan como literales: sólo coincide '100% Real_Co'."""
    r = q({"source": {"table": "customers"}, "select": [{"column": "name"}],
           "where": {"column": "name", "op": "contains", "value": "0% Real_"}})
    assert [x["name"] for x in r["rows"]] == ["100% Real_Co"]
    r = q({"source": {"table": "customers"}, "select": [{"column": "name"}],
           "where": {"column": "name", "op": "contains", "value": "%"}})
    assert len(r["rows"]) == 1


def test_compare_against_other_column(q):
    r = q({"source": {"table": "orders", "alias": "o"},
           "joins": [{"table": "customers", "alias": "c", "on": [{"left": "o.customer_id", "right": "c.id"}]}],
           "select": [{"column": "o.id"}],
           "where": {"column": "o.customer_id", "op": "eq", "value_column": "c.id"}})
    assert r["row_count"] == 5


@pytest.mark.parametrize("cond", [
    {"column": "id", "op": "in", "value": []},
    {"column": "id", "op": "between", "value": [1]},
    {"column": "id", "op": "eq"},
    {"column": "email", "op": "is_null", "value": 1},
    {"column": "name", "op": "like", "value": 5},
    {"column": "id", "op": "regex", "value": ".*"},
    {"column": "id", "op": "eq", "value": {"$gt": 1}},
])
def test_invalid_conditions_422(q, cond):
    q({"source": {"table": "customers"}, "where": cond}, expect=422)


# ------------------------------------------------------------------ joins y agregados
def test_inner_join(q):
    r = q({"source": {"table": "orders", "alias": "o"},
           "joins": [{"type": "inner", "table": "customers", "alias": "c",
                      "on": [{"left": "o.customer_id", "right": "c.id"}]}],
           "select": [{"column": "o.id", "alias": "order_id"}, {"column": "c.name", "alias": "cliente"}],
           "where": {"column": "c.country", "op": "eq", "value": "PE"},
           "order_by": [{"column": "order_id"}]})
    assert [(x["order_id"], x["cliente"]) for x in r["rows"]] == [(3, "Globex"), (5, "Globex")]


def test_left_join_keeps_unmatched(q):
    r = q({"source": {"table": "customers", "alias": "c"},
           "joins": [{"type": "left", "table": "orders", "alias": "o",
                      "on": [{"left": "c.id", "right": "o.customer_id"}]}],
           "select": [{"column": "c.name"}],
           "where": {"column": "o.id", "op": "is_null"}})
    assert [x["name"] for x in r["rows"]] == ["100% Real_Co"]


def test_three_table_join_with_aggregates_group_having(q):
    r = q({"source": {"table": "orders", "alias": "o"},
           "joins": [{"table": "customers", "alias": "c", "on": [{"left": "o.customer_id", "right": "c.id"}]}],
           "select": [{"column": "c.name", "alias": "cliente"},
                      {"column": "o.total", "agg": "sum", "alias": "total"},
                      {"column": "*", "agg": "count", "alias": "pedidos"},
                      {"column": "o.status", "agg": "count_distinct", "alias": "estados"}],
           "group_by": ["c.name"],
           "having": {"column": "o.total", "agg": "sum", "op": "gt", "value": 100},
           "order_by": [{"column": "total", "direction": "desc"}]})
    assert r["rows"] == [{"cliente": "Globex", "total": 580, "pedidos": 2, "estados": 2},
                         {"cliente": "Acme", "total": 350, "pedidos": 2, "estados": 1}]


def test_distinct(q):
    r = q({"source": {"table": "orders"}, "select": [{"column": "status"}], "distinct": True,
           "order_by": [{"column": "status"}]})
    assert [x["status"] for x in r["rows"]] == ["PAID", "PENDING", "SHIPPED"]


def test_non_grouped_column_rejected(q):
    q({"source": {"table": "orders"}, "select": [{"column": "status"}, {"column": "total", "agg": "sum"}]},
      expect=422)


def test_aggregate_in_where_rejected(q):
    q({"source": {"table": "orders"}, "where": {"column": "total", "agg": "sum", "op": "gt", "value": 1}},
      expect=422)


def test_having_without_group_rejected(q):
    q({"source": {"table": "orders"}, "having": {"column": "total", "agg": "sum", "op": "gt", "value": 1}},
      expect=422)


def test_full_join_supported_on_sqlite(q):
    r = q({"source": {"table": "customers", "alias": "c"},
           "joins": [{"type": "full", "table": "orders", "alias": "o",
                      "on": [{"left": "c.id", "right": "o.customer_id"}]}],
           "select": [{"column": "c.id", "agg": "count", "alias": "n"}]})
    assert r["rows"][0]["n"] == 6


# ------------------------------------------------------------------ resolución de identificadores
@pytest.mark.parametrize("body", [
    {"source": {"table": "nope"}},
    {"source": {"table": "customers"}, "select": [{"column": "nope"}]},
    {"source": {"table": "customers", "alias": "c"}, "select": [{"column": "x.name"}]},
])
def test_unknown_objects(q, body):
    r = q(body, expect=404 if body["source"]["table"] == "nope" else 422)
    assert "detail" in r


def test_ambiguous_column_requires_alias(q):
    q({"source": {"table": "orders", "alias": "o"},
       "joins": [{"table": "customers", "alias": "c", "on": [{"left": "o.customer_id", "right": "c.id"}]}],
       "select": [{"column": "id"}]}, expect=422)


def test_duplicate_alias_and_output_names(q):
    q({"source": {"table": "orders", "alias": "x"},
       "joins": [{"table": "customers", "alias": "x", "on": [{"left": "x.id", "right": "x.id"}]}]}, expect=422)
    q({"source": {"table": "orders", "alias": "o"},
       "joins": [{"table": "customers", "alias": "c", "on": [{"left": "o.customer_id", "right": "c.id"}]}],
       "select": [{"column": "o.id"}, {"column": "c.id"}]}, expect=422)


# ------------------------------------------------------------------ inyección SQL
@pytest.mark.parametrize("payload", [
    {"source": {"table": "customers; DROP TABLE customers"}},
    {"source": {"table": "customers", "schema": "main--"}},
    {"source": {"table": "customers", "alias": "c WHERE 1=1"}},
    {"source": {"table": "customers"}, "select": [{"column": "name) FROM secrets --"}]},
    {"source": {"table": "customers"}, "select": [{"column": "name", "alias": "x\"; DROP"}]},
    {"source": {"table": "customers"}, "order_by": [{"column": "id", "direction": "desc; DROP TABLE x"}]},
    {"source": {"table": "customers"}, "order_by": [{"column": "(SELECT 1)"}]},
    {"source": {"table": "customers"}, "select": [{"column": "name", "agg": "pg_sleep"}]},
    {"source": {"table": "customers"}, "sql": "SELECT * FROM secrets"},
])
def test_injection_in_identifiers_rejected(q, payload):
    q(payload, expect=422)


@pytest.mark.parametrize("value", [
    "' OR '1'='1", "1; DROP TABLE customers; --", "x' UNION SELECT token FROM secrets --",
])
def test_injection_in_values_is_inert(q, value):
    r = q({"source": {"table": "customers"}, "where": {"column": "name", "op": "eq", "value": value}})
    assert r["row_count"] == 0
    # la tabla sigue intacta
    assert q({"source": {"table": "customers"}})["row_count"] == 4


def test_session_is_read_only(analyst, shop):
    """Defensa en profundidad: aunque el DSL sólo genera SELECT, la conexión SQLite se abre en modo ro."""
    from sqlalchemy import text
    from sqlalchemy.exc import OperationalError

    from app.connectors.registry import engine_manager
    from app.db.models import DbConnection
    from app.db.session import session_factory

    with session_factory() as db:
        conn = db.get(DbConnection, shop["id"])
    with pytest.raises(OperationalError), engine_manager.get(conn).connect() as c:
        c.execute(text("DELETE FROM customers"))
    assert sqlite3.connect(_TARGETS / "shop.db").execute("SELECT COUNT(*) FROM customers").fetchone()[0] == 4


# ------------------------------------------------------------------ límites
def test_limit_and_truncated_flag(q):
    r = q({"source": {"table": "orders"}, "limit": 2, "order_by": [{"column": "id"}]})
    assert r["row_count"] == 2 and r["truncated"] is True and r["limit"] == 2


def test_server_max_limit_caps_request(q):
    r = q({"source": {"table": "orders"}, "limit": 1_000_000})
    assert r["limit"] == 50  # DBG_QUERY_MAX_LIMIT en tests


def test_offset_pagination(q):
    r = q({"source": {"table": "orders"}, "select": [{"column": "id"}], "order_by": [{"column": "id"}],
           "limit": 2, "offset": 2})
    assert [x["id"] for x in r["rows"]] == [3, 4]


def test_offset_requires_order_by(q):
    q({"source": {"table": "orders"}, "offset": 1}, expect=422)


def test_too_many_joins(q):
    join = {"table": "customers", "on": [{"left": "orders.customer_id", "right": "customers.id"}]}
    joins = [join | {"alias": f"c{i}"} for i in range(9)]
    for j in joins:
        j["on"] = [{"left": "orders.customer_id", "right": f"{j['alias']}.id"}]
    q({"source": {"table": "orders"}, "joins": joins}, expect=422)


def test_filter_depth_limit(q):
    f = {"column": "id", "op": "eq", "value": 1}
    for _ in range(7):
        f = {"and": [f]}
    q({"source": {"table": "customers"}, "where": f}, expect=422)


def test_too_many_in_values(q):
    q({"source": {"table": "customers"}, "where": {"column": "id", "op": "in", "value": list(range(501))}},
      expect=422)


def test_query_rate_limit(client, analyst, shop, monkeypatch):
    from app.core.config import get_settings
    monkeypatch.setenv("DBG_RATE_LIMIT_QUERY_PER_MINUTE", "2")
    get_settings.cache_clear()
    body = {"source": {"table": "customers"}}
    codes = [client.post(f"{API}/connections/{shop['id']}/query", json=body, headers=analyst[1]).status_code
             for _ in range(3)]
    assert codes == [200, 200, 429]


# ------------------------------------------------------------------ autorización
def test_query_requires_access(client, analyst2, shop):
    r = client.post(f"{API}/connections/{shop['id']}/query", json={"source": {"table": "customers"}},
                    headers=analyst2[1])
    assert r.status_code == 404


def test_reader_with_grant_can_query(client, analyst, reader, shop):
    client.post(f"{API}/connections/{shop['id']}/grants", json={"user_id": reader[0].id}, headers=analyst[1])
    r = client.post(f"{API}/connections/{shop['id']}/query", json={"source": {"table": "customers"}},
                    headers=reader[1])
    assert r.status_code == 200


def test_allowed_objects_blocks_joins_to_forbidden_tables(client, analyst):
    c = create_sqlite_conn(client, analyst[1], name="restricted", allowed_objects=["customers"])
    body = {"source": {"table": "customers", "alias": "c"},
            "joins": [{"table": "secrets", "alias": "s", "on": [{"left": "c.id", "right": "s.id"}]}]}
    r = client.post(f"{API}/connections/{c['id']}/query", json=body, headers=analyst[1])
    assert r.status_code == 404 and "top-secret" not in r.text


def test_query_is_audited(client, analyst, admin, shop):
    client.post(f"{API}/connections/{shop['id']}/query", json={"source": {"table": "customers"}}, headers=analyst[1])
    logs = client.get(f"{API}/audit", params={"action": "query.execute"}, headers=admin[1]).json()["items"]
    assert logs and logs[0]["details"]["tables"] == ["customers"] and logs[0]["details"]["rows"] == 4


# ------------------------------------------------------------------ preview
def test_preview_returns_sql_without_values(client, analyst, shop):
    body = {"source": {"table": "customers"}, "where": {"column": "name", "op": "eq", "value": "secreto-valor"}}
    r = client.post(f"{API}/connections/{shop['id']}/query/preview", json=body, headers=analyst[1])
    assert r.status_code == 200
    out = r.json()
    assert out["sql"].upper().startswith("SELECT") and "secreto-valor" not in r.text
    assert out["dialect"] == "sqlite" and out["parameters"]


def test_response_size_budget_truncates(client, analyst, shop, monkeypatch):
    from app.core.config import get_settings
    monkeypatch.setenv("DBG_QUERY_MAX_RESPONSE_BYTES", "120")
    get_settings.cache_clear()
    r = client.post(f"{API}/connections/{shop['id']}/query", json={"source": {"table": "customers"}},
                    headers=analyst[1]).json()
    assert r["truncated"] is True and 0 < r["row_count"] < 4


def test_concurrent_query_limit(client, analyst, shop):
    from app.core.config import get_settings
    from app.core.rate_limit import concurrency
    s = get_settings()
    for _ in range(s.query_max_concurrent_per_user):
        assert concurrency.acquire(analyst[0].id, s.query_max_concurrent_per_user, s.query_max_concurrent_global)
    r = client.post(f"{API}/connections/{shop['id']}/query", json={"source": {"table": "customers"}},
                    headers=analyst[1])
    assert r.status_code == 429
    concurrency.release(analyst[0].id)
    r = client.post(f"{API}/connections/{shop['id']}/query", json={"source": {"table": "customers"}},
                    headers=analyst[1])
    assert r.status_code == 200


def test_preview_is_audited(client, analyst, admin, shop):
    client.post(f"{API}/connections/{shop['id']}/query/preview", json={"source": {"table": "customers"}},
                headers=analyst[1])
    logs = client.get(f"{API}/audit", params={"action": "query.preview"}, headers=admin[1]).json()["items"]
    assert len(logs) == 1
