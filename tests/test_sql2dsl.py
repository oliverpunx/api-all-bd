"""Conversor SQL -> DSL (tools/sql2dsl.py).

La prueba clave es de ida y vuelta: la misma consulta SQL se ejecuta directo en SQLite y, convertida a DSL,
a través de la API; ambos resultados deben coincidir fila por fila.
"""
import json
import sqlite3

import pytest

from tests.conftest import _TARGETS, API
from tools.sql2dsl import main, sql_to_dsl, validate


def dsl(sql, dialect="oracle", **kw):
    r = sql_to_dsl(sql, dialect, **kw)
    assert r.ok, r.errors
    assert validate(r.dsl) == []
    return r.dsl


# ------------------------------------------------------------------ traducción por cláusula
def test_full_oracle_query():
    d = dsl("""
        SELECT c.NOMBRE AS cliente, SUM(f.total) AS total, COUNT(*) AS n, COUNT(DISTINCT f.estado) estados
        FROM ventas.facturas f
        JOIN ventas.clientes c ON f.id_cliente = c.id_cliente
        LEFT JOIN ventas.vendedores v ON v.id = f.id_vendedor AND v.zona >= f.zona
        WHERE f.fecha BETWEEN DATE '2026-01-01' AND TO_DATE('30/06/2026','DD/MM/YYYY')
          AND (c.pais = 'EC' OR f.total > 10000)
        GROUP BY c.nombre
        HAVING SUM(f.total) > 5000
        ORDER BY total DESC
        FETCH FIRST 20 ROWS ONLY""")
    assert d["source"] == {"table": "facturas", "schema": "ventas", "alias": "f"}
    assert d["joins"][0] == {"table": "clientes", "schema": "ventas", "alias": "c", "type": "inner",
                             "on": [{"left": "f.id_cliente", "op": "eq", "right": "c.id_cliente"}]}
    assert d["joins"][1]["type"] == "left" and d["joins"][1]["on"][1] == {"left": "v.zona", "op": "gte",
                                                                          "right": "f.zona"}
    assert d["select"] == [{"column": "c.nombre", "alias": "cliente"},
                           {"column": "f.total", "agg": "sum", "alias": "total"},
                           {"column": "*", "agg": "count", "alias": "n"},
                           {"column": "f.estado", "agg": "count_distinct", "alias": "estados"}]
    assert d["where"]["and"][0] == {"column": "f.fecha", "op": "between", "value": ["2026-01-01", "2026-06-30"]}
    assert d["where"]["and"][1] == {"or": [{"column": "c.pais", "op": "eq", "value": "EC"},
                                           {"column": "f.total", "op": "gt", "value": 10000}]}
    assert d["group_by"] == ["c.nombre"]
    assert d["having"] == {"column": "f.total", "agg": "sum", "op": "gt", "value": 5000}
    assert d["order_by"] == [{"column": "total", "direction": "desc"}] and d["limit"] == 20


@pytest.mark.parametrize("where,expected", [
    ("a = 1", {"column": "a", "op": "eq", "value": 1}),
    ("a <> 'x'", {"column": "a", "op": "ne", "value": "x"}),
    ("a != 2.5", {"column": "a", "op": "ne", "value": 2.5}),
    ("a >= -3", {"column": "a", "op": "gte", "value": -3}),
    ("100 < a", {"column": "a", "op": "gt", "value": 100}),          # literal a la izquierda
    ("a IN (1, 2)", {"column": "a", "op": "in", "value": [1, 2]}),
    ("a NOT IN ('x')", {"column": "a", "op": "not_in", "value": ["x"]}),
    ("a LIKE 'A%'", {"column": "a", "op": "like", "value": "A%"}),
    ("a NOT LIKE '%z'", {"column": "a", "op": "not_like", "value": "%z"}),
    ("a IS NULL", {"column": "a", "op": "is_null"}),
    ("a IS NOT NULL", {"column": "a", "op": "is_not_null"}),
    ("t.a = t.b", {"column": "t.a", "op": "eq", "value_column": "t.b"}),
    ("NOT (a = 1)", {"not": {"column": "a", "op": "eq", "value": 1}}),
    ("a = CAST('2026-02-01' AS DATE)", {"column": "a", "op": "eq", "value": "2026-02-01"}),
    ("a = TIMESTAMP '2026-02-01 10:30:00'", {"column": "a", "op": "eq", "value": "2026-02-01T10:30:00"}),
    ("a = 12345678901234567.89", {"column": "a", "op": "eq", "value": "12345678901234567.89"}),
])
def test_where_operators(where, expected):
    assert dsl(f"SELECT a FROM t WHERE {where}")["where"] == expected


def test_ilike_postgres_and_booleans():
    assert dsl("SELECT a FROM t WHERE a ILIKE 'x%' AND ok = TRUE", "postgresql")["where"]["and"] == [
        {"column": "a", "op": "ilike", "value": "x%"}, {"column": "ok", "op": "eq", "value": True}]


def test_nested_and_or_flattened():
    d = dsl("SELECT a FROM t WHERE a = 1 AND b = 2 AND (c = 3 OR d = 4 OR e = 5)")
    assert len(d["where"]["and"]) == 3 and len(d["where"]["and"][2]["or"]) == 3


@pytest.mark.parametrize("sql,dialect,limit,offset", [
    ("SELECT a FROM t ORDER BY a OFFSET 10 ROWS FETCH NEXT 5 ROWS ONLY", "oracle", 5, 10),
    ("SELECT a FROM t ORDER BY a LIMIT 7 OFFSET 3", "postgresql", 7, 3),
    ("SELECT a FROM t ORDER BY a LIMIT 3, 7", "mysql", 7, 3),
    ("SELECT TOP 9 a FROM t", "mssql", 9, None),
])
def test_pagination_per_dialect(sql, dialect, limit, offset):
    d = dsl(sql, dialect)
    assert d["limit"] == limit and d.get("offset") == offset


def test_order_by_position_aggregate_and_nulls():
    d = dsl("SELECT c, SUM(x) AS total FROM t GROUP BY c ORDER BY 2 DESC NULLS LAST, SUM(x), c NULLS FIRST")
    assert d["order_by"] == [{"column": "total", "direction": "desc", "nulls": "last"},
                             {"column": "total", "direction": "asc"},
                             {"column": "c", "direction": "asc", "nulls": "first"}]


def test_default_nulls_not_emitted():
    assert "nulls" not in dsl("SELECT a FROM t ORDER BY a DESC NULLS FIRST")["order_by"][0]  # default Oracle


def test_distinct_and_select_star():
    d = dsl("SELECT DISTINCT * FROM ventas.clientes")
    assert d["distinct"] is True and "select" not in d


def test_select_star_with_join_warns():
    r = sql_to_dsl("SELECT * FROM a JOIN b ON a.id = b.id")
    assert r.ok and any("SELECT *" in w for w in r.warnings)


def test_inner_join_literal_condition_moved_to_where():
    r = sql_to_dsl("SELECT a.x FROM a JOIN b ON a.id = b.id AND b.tipo = 'S' WHERE a.x > 1")
    assert r.ok and r.warnings
    assert r.dsl["where"] == {"and": [{"column": "a.x", "op": "gt", "value": 1},
                                      {"column": "b.tipo", "op": "eq", "value": "S"}]}


def test_case_handling():
    assert dsl("SELECT NOMBRE FROM VENTAS.CLIENTES")["source"] == {"table": "clientes", "schema": "ventas"}
    assert dsl('SELECT "Nombre" FROM "Ventas"."Clientes"')["source"] == {"table": "Clientes", "schema": "Ventas"}
    assert dsl("SELECT Nombre FROM Clientes", "mssql")["select"] == [{"column": "Nombre"}]
    assert dsl("SELECT Nombre FROM Clientes", "mssql", lowercase=True)["select"] == [{"column": "nombre"}]


# ------------------------------------------------------------------ no traducible: errores claros
@pytest.mark.parametrize("sql,fragment", [
    ("SELECT a FROM t RIGHT JOIN u ON u.a = t.a", "RIGHT JOIN"),
    ("SELECT a FROM t CROSS JOIN u", "CROSS"),
    ("SELECT a FROM t JOIN u USING (id)", "USING"),
    ("SELECT a FROM t LEFT JOIN u ON u.a = t.a AND u.b = 1", "LEFT JOIN"),
    ("SELECT UPPER(a) FROM t", "SELECT"),
    ("SELECT a * 2 FROM t", "SELECT"),
    ("SELECT CASE WHEN a > 1 THEN 'x' END FROM t", "SELECT"),
    ("SELECT ROW_NUMBER() OVER (ORDER BY a) FROM t", "ventana"),
    ("SELECT t.* FROM t", "alias.*"),
    ("SELECT a FROM t WHERE a IN (SELECT b FROM u)", "subconsulta"),
    ("SELECT a FROM (SELECT a FROM t) x", "Subconsultas"),
    ("WITH x AS (SELECT 1 AS a FROM dual) SELECT a FROM x", "WITH"),
    ("SELECT a FROM t UNION SELECT a FROM u", "UNION"),
    ("SELECT a FROM t WHERE ROWNUM <= 10", "ROWNUM"),
    ("SELECT a FROM t WHERE UPPER(a) = 'X'", "columna"),
    ("SELECT a FROM t WHERE a = NULL", "IS NULL"),
    ("SELECT a FROM t WHERE a = SYSDATE", "literales"),
    ("SELECT a FROM t GROUP BY 1", "posición"),
    ("SELECT a FROM t OFFSET 5 ROWS", "ORDER BY"),
    ("DELETE FROM t", "SELECT"),
    ("UPDATE t SET a = 1", "SELECT"),
    ("SELECT a FROM t; SELECT b FROM u", "una sentencia"),
    ("SELEC a FRM t", "SQL inválido"),
])
def test_unsupported_reports_reason(sql, fragment):
    r = sql_to_dsl(sql)
    assert not r.ok
    assert any(fragment.lower() in e.lower() for e in r.errors), r.errors


def test_all_problems_reported_at_once():
    r = sql_to_dsl("SELECT UPPER(a), t.* FROM t RIGHT JOIN u ON u.a = t.a")
    assert len(r.errors) == 3


def test_unknown_dialect():
    with pytest.raises(ValueError):
        sql_to_dsl("SELECT 1 FROM t", "db2")


# ------------------------------------------------------------------ CLI
def test_cli_ok_and_options(tmp_path, capsys):
    f = tmp_path / "q.sql"
    f.write_text("SELECT nombre FROM clientes WHERE pais = 'EC'", encoding="utf-8")
    assert main([str(f), "-d", "oracle", "--limit", "50", "--output", "arrays", "--compact"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["limit"] == 50 and out["output"] == "arrays"


def test_cli_unsupported_exit_code(tmp_path, capsys):
    f = tmp_path / "q.sql"
    f.write_text("SELECT a FROM t RIGHT JOIN u ON u.a = t.a", encoding="utf-8")
    assert main([str(f)]) == 2
    assert "NO TRADUCIBLE" in capsys.readouterr().err


def test_cli_invalid_dsl_exit_code(tmp_path, capsys):
    """Un identificador con espacios se traduce, pero el DSL lo rechaza: se informa con código 3."""
    f = tmp_path / "q.sql"
    f.write_text('SELECT "mi columna" FROM t', encoding="utf-8")
    assert main([str(f)]) == 3
    assert "DSL INVÁLIDO" in capsys.readouterr().err


def test_cli_api_requires_token(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("DBG_TOKEN", raising=False)
    f = tmp_path / "q.sql"
    f.write_text("SELECT a FROM t", encoding="utf-8")
    assert main([str(f), "--api", "http://localhost:1", "--connection", "x"]) == 4


def test_preview_rejects_non_http_scheme():
    from tools.sql2dsl import preview_on_api
    with pytest.raises(ValueError):
        preview_on_api({"source": {"table": "t"}}, "file:///etc", "x", "tok")


def test_cli_preview_against_running_api(client, analyst, shop, tmp_path, monkeypatch, capsys):
    """--api usa POST /query/preview; aquí se enruta la llamada HTTP al TestClient."""
    import tools.sql2dsl as mod

    def fake(dsl_body, api, connection, token):
        r = client.post(f"{API}/connections/{connection}/query/preview", json=dsl_body,
                        headers={"Authorization": f"Bearer {token}"})
        return r.json()
    monkeypatch.setattr(mod, "preview_on_api", fake)
    monkeypatch.setenv("DBG_TOKEN", analyst[1]["Authorization"].split()[1])
    f = tmp_path / "q.sql"
    f.write_text("SELECT name FROM customers WHERE country = 'EC'", encoding="utf-8")
    assert main([str(f), "-d", "sqlite", "--api", "http://testserver", "--connection", shop["id"]]) == 0
    assert "SQL generado por la API (sqlite)" in capsys.readouterr().err


# ------------------------------------------------------------------ ida y vuelta: SQL directo == DSL vía API
ROUND_TRIP = [
    "SELECT name, country FROM customers WHERE country = 'EC' ORDER BY name",
    "SELECT o.id, c.name AS cliente, o.total FROM orders o JOIN customers c ON o.customer_id = c.id "
    "WHERE o.status IN ('PAID', 'SHIPPED') AND o.total >= 100 ORDER BY o.id",
    "SELECT c.name AS cliente, SUM(o.total) AS total, COUNT(*) AS pedidos FROM orders o "
    "JOIN customers c ON o.customer_id = c.id GROUP BY c.name HAVING SUM(o.total) > 100 ORDER BY 2 DESC",
    "SELECT c.name FROM customers c LEFT JOIN orders o ON c.id = o.customer_id WHERE o.id IS NULL",
    "SELECT DISTINCT status FROM orders ORDER BY status",
    "SELECT id, name FROM customers WHERE name LIKE '%e%' AND NOT (country = 'PE') ORDER BY id LIMIT 2 OFFSET 1",
    "SELECT id FROM orders WHERE created_at BETWEEN '2026-02-01' AND '2026-03-31' OR total > 400 ORDER BY id",
    "SELECT name FROM customers WHERE email IS NOT NULL AND country NOT IN ('CO') ORDER BY name DESC",
]


@pytest.mark.parametrize("sql", ROUND_TRIP)
def test_round_trip_same_rows_as_direct_sql(client, analyst, shop, sql):
    expected = sqlite3.connect(_TARGETS / "shop.db").execute(sql).fetchall()
    body = dsl(sql, "sqlite") | {"output": "arrays"}
    r = client.post(f"{API}/connections/{shop['id']}/query", json=body, headers=analyst[1])
    assert r.status_code == 200, r.text
    got = [tuple(row) for row in r.json()["rows"]]
    norm = lambda rows: [tuple(float(v) if isinstance(v, int | float) else v for v in row) for row in rows]  # noqa: E731
    assert norm(got) == norm(expected)
