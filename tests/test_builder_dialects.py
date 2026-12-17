"""Compilación del DSL para cada motor soportado (sin conexión real): PostgreSQL, MySQL, MariaDB,
SQL Server y Oracle. Verifica SQL portable, parametrizado y con paginación propia de cada motor."""
import pytest
from sqlalchemy import Column, ForeignKey, Integer, MetaData, Numeric, String, Table
from sqlalchemy.dialects import mssql, mysql, oracle, postgresql

import app.query.builder as builder_mod
from app.core.errors import Unprocessable
from app.db.models import DbConnection
from app.query.builder import QueryBuilder
from app.query.schemas import QueryRequest

md = MetaData()
customers = Table("customers", md, Column("id", Integer, primary_key=True), Column("name", String(100)),
                  Column("country", String(2)), schema="sales")
orders = Table("orders", md, Column("id", Integer, primary_key=True),
               Column("customer_id", Integer, ForeignKey("sales.customers.id")),
               Column("total", Numeric(10, 2)), Column("status", String(10)), schema="sales")
TABLES = {"customers": customers, "orders": orders}

def _mssql_2019():
    d = mssql.dialect()
    d.server_version_info = (15, 0)
    d._supports_offset_fetch = True  # lo detecta SQLAlchemy al conectar a SQL Server >= 2012
    return d


DIALECTS = {
    "postgresql": postgresql.dialect(),
    "mysql": mysql.dialect(),
    "mariadb": mysql.dialect(is_mariadb=True),
    "mssql": _mssql_2019(),
    "oracle": oracle.dialect(),
}

BODY = {
    "source": {"table": "orders", "schema": "sales", "alias": "o"},
    "joins": [{"type": "left", "table": "customers", "schema": "sales", "alias": "c",
               "on": [{"left": "o.customer_id", "right": "c.id"}]}],
    "select": [{"column": "c.name", "alias": "cliente"}, {"column": "o.total", "agg": "sum", "alias": "total"}],
    "where": {"and": [{"column": "c.country", "op": "in", "value": ["EC", "PE"]},
                      {"column": "c.name", "op": "contains", "value": "50%_off"}]},
    "group_by": ["c.name"],
    "having": {"column": "o.total", "agg": "sum", "op": "gte", "value": 100},
    "order_by": [{"column": "total", "direction": "desc"}],
    "limit": 10,
    "offset": 20,
}


@pytest.fixture(autouse=True)
def _fake_reflection(monkeypatch):
    def fake(conn, schema, name):
        t = TABLES.get(name.lower())
        if t is None:
            from app.core.errors import NotFound
            raise NotFound("x")
        return t
    monkeypatch.setattr(builder_mod, "reflect_table", fake)


def compile_for(dialect: str, body=BODY):
    conn = DbConnection(id="c" * 32, dialect=dialect, database="db", default_schema="sales")
    built = QueryBuilder(conn, QueryRequest.model_validate(body)).build()
    compiled = built.statement.compile(dialect=DIALECTS[dialect])
    return str(compiled), compiled.params, built


@pytest.mark.parametrize("dialect", list(DIALECTS))
def test_compiles_parameterized_select_for_every_engine(dialect):
    sql, params, built = compile_for(dialect)
    up = sql.upper()
    assert up.lstrip().startswith("SELECT")
    for forbidden in ("INSERT", "UPDATE ", "DELETE", "DROP", "ALTER", ";"):
        assert forbidden not in up
    # Los valores nunca se interpolan en el SQL
    assert "50%" not in sql and "'EC'" not in sql
    assert "EC" in str(params.values()) or any(v == ["EC", "PE"] for v in params.values())
    assert "LEFT OUTER JOIN" in up and "GROUP BY" in up and "HAVING" in up
    assert built.limit == 10 and built.tables == ["sales.orders", "sales.customers"]


@pytest.mark.parametrize("dialect,marker", [
    ("postgresql", "LIMIT"), ("mysql", "LIMIT"), ("mariadb", "LIMIT"),
    ("mssql", "OFFSET"), ("oracle", "FETCH"),
])
def test_engine_specific_pagination(dialect, marker):
    sql, _, _ = compile_for(dialect)
    assert marker in sql.upper()


@pytest.mark.parametrize("dialect,quote", [("postgresql", '"'), ("mysql", "`"), ("mssql", "["), ("oracle", '"')])
def test_reserved_word_identifiers_are_quoted(dialect, quote, monkeypatch):
    weird = Table("order", MetaData(), Column("select", Integer), Column("from", String))
    monkeypatch.setitem(TABLES, "order", weird)
    sql, _, _ = compile_for(dialect, {"source": {"table": "order"}, "select": [{"column": "select"}]})
    assert quote in sql


@pytest.mark.parametrize("dialect", ["mysql", "mariadb"])
def test_full_join_rejected_on_mysql(dialect):
    body = BODY | {"joins": [BODY["joins"][0] | {"type": "full"}]}
    with pytest.raises(Unprocessable):
        compile_for(dialect, body)


@pytest.mark.parametrize("dialect", ["mssql", "mysql"])
def test_nulls_ordering_rejected_where_unsupported(dialect):
    body = {"source": {"table": "customers"}, "order_by": [{"column": "name", "nulls": "last"}]}
    with pytest.raises(Unprocessable):
        compile_for(dialect, body)


def test_nulls_ordering_postgres():
    body = {"source": {"table": "customers"}, "order_by": [{"column": "name", "nulls": "last"}]}
    sql, _, _ = compile_for("postgresql", body)
    assert "NULLS LAST" in sql.upper()


def test_like_wildcards_escaped_for_contains():
    sql, params, _ = compile_for("postgresql")
    assert "ESCAPE" in sql.upper()
    assert any(isinstance(v, str) and "50/%/_off" in v for v in params.values())


# ------------------------------------------------------------------ conversión de tipos (regresión e2e PostgreSQL)
from sqlalchemy import Date, DateTime  # noqa: E402

events = Table("events", md, Column("id", Integer, primary_key=True), Column("day", Date),
               Column("at", DateTime), Column("amount", Numeric(12, 2)), schema="sales")
TABLES["events"] = events


def test_json_strings_coerced_to_column_types():
    import datetime as dt
    from decimal import Decimal
    body = {"source": {"table": "events"},
            "where": {"and": [{"column": "day", "op": "between", "value": ["2026-01-01", "2026-12-31"]},
                              {"column": "at", "op": "gte", "value": "2026-03-01T08:00:00"},
                              {"column": "amount", "op": "gt", "value": "10.50"},
                              {"column": "id", "op": "in", "value": ["1", 2]}]}}
    sql, params, _ = compile_for("postgresql", body)
    assert "::DATE" in sql or "::date" in sql.lower()
    values = list(params.values())
    assert dt.date(2026, 1, 1) in values and dt.datetime(2026, 3, 1, 8) in values
    assert Decimal("10.50") in values and [1, 2] in values


@pytest.mark.parametrize("cond", [
    {"column": "day", "op": "eq", "value": "31/12/2026"},
    {"column": "id", "op": "eq", "value": "uno"},
    {"column": "id", "op": "eq", "value": 1.5},
    {"column": "amount", "op": "gt", "value": "mucho"},
])
def test_invalid_values_for_column_type(cond):
    with pytest.raises(Unprocessable):
        compile_for("postgresql", {"source": {"table": "events"}, "where": cond})
