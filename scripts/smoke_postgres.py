"""Smoke test end-to-end contra un PostgreSQL real (ver README, sección Tests).

Variables: API_URL, API_USER, API_PASSWORD, PG_HOST, PG_PORT, PG_DB, PG_USER, PG_PASSWORD.
Requiere en la BD destino el esquema 'ventas' con clientes, facturas, v_totales y "Secretos" (ver scripts/seed_postgres.sql).
"""

import json
import os

import httpx

B = os.environ.get("API_URL", "http://localhost:8000")
A = B + "/api/v1"
PG = {
    k: os.environ.get(k, d)
    for k, d in [
        ("PG_HOST", "127.0.0.1"),
        ("PG_PORT", "5432"),
        ("PG_DB", "shop"),
        ("PG_USER", "api_ro"),
        ("PG_PASSWORD", ""),
    ]
}
c = httpx.Client(timeout=30)


def show(label, r, keys=None):
    body = r.json() if r.headers.get("content-type", "").startswith("application") and r.content else r.text
    if keys and isinstance(body, dict):
        body = {k: body.get(k) for k in keys}
    print(f"[{r.status_code}] {label}: {json.dumps(body, ensure_ascii=False)[:300]}")
    return r


tok = c.post(
    f"{A}/auth/login", json={"username": os.environ["API_USER"], "password": os.environ["API_PASSWORD"]}
).json()["access_token"]
H = {"Authorization": f"Bearer {tok}"}
r = show(
    "crear conexión PG",
    c.post(
        f"{A}/connections",
        headers=H,
        json={
            "name": "pg-shop",
            "dialect": "postgresql",
            "host": PG["PG_HOST"],
            "port": int(PG["PG_PORT"]),
            "database": PG["PG_DB"],
            "username": PG["PG_USER"],
            "password": PG["PG_PASSWORD"],
            "default_schema": "ventas",
            "allowed_objects": ["ventas.clientes", "ventas.facturas", "ventas.v_totales"],
        },
    ),
    ["id", "has_password", "port"],
)
cid = r.json()["id"]
show("test", c.post(f"{A}/connections/{cid}/test", headers=H))
show("schemas", c.get(f"{A}/connections/{cid}/schemas", headers=H))
show("objects", c.get(f"{A}/connections/{cid}/objects", headers=H))
show("describe facturas", c.get(f"{A}/connections/{cid}/objects/facturas", headers=H))
show("objeto no permitido (Secretos)", c.get(f"{A}/connections/{cid}/objects/Secretos", headers=H))
q = {
    "source": {"table": "facturas", "alias": "f"},
    "joins": [{"table": "clientes", "alias": "c", "on": [{"left": "f.cliente_id", "right": "c.id"}]}],
    "select": [
        {"column": "c.nombre", "alias": "cliente"},
        {"column": "f.total", "agg": "sum", "alias": "total"},
        {"column": "*", "agg": "count", "alias": "n"},
    ],
    "where": {
        "and": [
            {"column": "f.fecha", "op": "between", "value": ["2026-01-01", "2026-12-31"]},
            {"column": "c.pais", "op": "in", "value": ["EC", "PE"]},
        ]
    },
    "group_by": ["c.nombre"],
    "having": {"column": "f.total", "agg": "sum", "op": "gt", "value": 50},
    "order_by": [{"column": "total", "direction": "desc", "nulls": "last"}],
    "limit": 10,
}
show("query join+agg", c.post(f"{A}/connections/{cid}/query", headers=H, json=q))
show("preview", c.post(f"{A}/connections/{cid}/query/preview", headers=H, json=q), ["sql", "parameters"])
show(
    "vista",
    c.post(
        f"{A}/connections/{cid}/query",
        headers=H,
        json={"source": {"table": "v_totales"}, "order_by": [{"column": "nombre"}]},
    ),
    ["rows"],
)
show(
    "paginación",
    c.post(
        f"{A}/connections/{cid}/query",
        headers=H,
        json={
            "source": {"table": "facturas"},
            "select": [{"column": "id"}],
            "order_by": [{"column": "id"}],
            "limit": 2,
            "offset": 1,
        },
    ),
    ["rows", "truncated"],
)
show(
    "inyección en valor",
    c.post(
        f"{A}/connections/{cid}/query",
        headers=H,
        json={
            "source": {"table": "clientes"},
            "where": {"column": "nombre", "op": "eq", "value": "x' OR 1=1; DROP TABLE ventas.clientes; --"},
        },
    ),
    ["row_count"],
)
show(
    "inyección en identificador",
    c.post(f"{A}/connections/{cid}/query", headers=H, json={"source": {"table": "clientes; DROP TABLE x"}}),
    ["detail"],
)
show(
    "tabla fuera de allowlist en join",
    c.post(
        f"{A}/connections/{cid}/query",
        headers=H,
        json={
            "source": {"table": "clientes", "alias": "c"},
            "joins": [{"table": "Secretos", "alias": "s", "on": [{"left": "c.id", "right": "s.id"}]}],
        },
    ),
    ["status", "detail"],
)
# credencial incorrecta => 502 genérico
r2 = c.post(
    f"{A}/connections",
    headers=H,
    json={
        "name": "pg-bad",
        "dialect": "postgresql",
        "host": PG["PG_HOST"],
        "port": int(PG["PG_PORT"]),
        "database": PG["PG_DB"],
        "username": PG["PG_USER"],
        "password": "mala",
    },
).json()
show("test credencial incorrecta", c.post(f"{A}/connections/{r2['id']}/test", headers=H))
show(
    "puerto cerrado",
    c.post(
        f"{A}/connections/{c.post(f'{A}/connections', headers=H, json={'name': 'pg-closed', 'dialect': 'postgresql', 'host': PG['PG_HOST'], 'port': 1, 'database': 'shop', 'username': 'u', 'password': 'p'}).json()['id']}/test",
        headers=H,
    ),
)
r = c.get(f"{B}/docs")
print(f"[{r.status_code}] /docs swagger disponible")
print(
    "cabeceras:",
    {
        k: v
        for k, v in c.get(f"{B}/health/live").headers.items()
        if k in ("x-frame-options", "content-security-policy", "x-request-id", "server")
    },
)
