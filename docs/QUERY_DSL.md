# DSL de consultas (JSON)

El cliente **describe** la consulta; el servidor la valida contra el catálogo real de la base de datos y la
compila a SQL del motor destino (PostgreSQL, MySQL, MariaDB, SQL Server, Oracle) con **parámetros enlazados**.
No existe ninguna forma de enviar SQL: la inyección SQL queda eliminada por diseño.

> ¿Ya tiene la consulta en SQL? Conviértala con `python tools/sql2dsl.py consulta.sql -d oracle` (ver [SQL2DSL.md](SQL2DSL.md)).

## Estructura

```jsonc
{
  "source":   { "table": "orders", "schema": "sales", "alias": "o" },   // obligatorio
  "joins":    [ /* Join */ ],             // opcional, máx. DBG_QUERY_MAX_JOINS (8)
  "select":   [ /* SelectItem */ ],       // vacío = todas las columnas de source
  "distinct": false,
  "where":    /* Filter */,
  "group_by": [ "c.country" ],
  "having":   /* Filter (admite agg) */,
  "order_by": [ { "column": "total", "direction": "desc", "nulls": "last" } ],
  "limit":    100,                        // tope del servidor: DBG_QUERY_MAX_LIMIT
  "offset":   0,                          // requiere order_by
  "output":   "objects"                   // "objects" | "arrays"
}
```

### Identificadores
- Tablas, esquemas, alias y columnas: `^[letra|_][letras|dígitos|_|$|#]*`, ≤ 128 caracteres (Unicode permitido: `año`, `descripción`).
- Columnas: `columna` o `alias.columna`. Si una columna existe en varias tablas del join debe calificarse (si no → `422 Columna ambigua`).
- La comparación es *case-insensitive* contra el catálogo; el motor recibe el nombre real correctamente citado (palabras reservadas como `order` o `select` funcionan).
- Identificadores con espacios no están soportados (cree una vista con alias si los necesita).

### `TableRef` / `Join`
```json
{ "table": "customers", "schema": "sales", "alias": "c",
  "type": "inner",                 // inner | left | full   (full no disponible en MySQL/MariaDB)
  "on": [ { "left": "o.customer_id", "op": "eq", "right": "c.id" } ] }   // 1–5 condiciones (AND)
```
Operadores de `on`: `eq, ne, gt, gte, lt, lte`. Para un RIGHT JOIN invierta el orden de las tablas y use `left`.

### `SelectItem`
```json
{ "column": "o.total", "agg": "sum", "alias": "total" }
{ "column": "*", "agg": "count", "alias": "n" }
```
Agregados: `count`, `count_distinct`, `sum`, `avg`, `min`, `max`. Si hay agregados, toda columna no agregada debe estar en `group_by`.
Los nombres de columna del resultado deben ser únicos (use `alias`).

### `Filter`
Una condición o un grupo lógico, anidables hasta `DBG_QUERY_MAX_FILTER_DEPTH` (5) niveles y `DBG_QUERY_MAX_CONDITIONS` (50) condiciones.

```jsonc
{ "column": "o.status", "op": "in", "value": ["PAID", "SHIPPED"] }
{ "and": [ Filter, ... ] }
{ "or":  [ Filter, ... ] }
{ "not": Filter }
{ "column": "o.shipped_at", "op": "gt", "value_column": "o.created_at" }   // columna vs columna
```

| op | value | SQL equivalente |
|---|---|---|
| `eq`, `ne`, `gt`, `gte`, `lt`, `lte` | escalar | `=`, `<>`, `>`, `>=`, `<`, `<=` |
| `in`, `not_in` | lista no vacía (≤ 500) | `IN (...)` / `NOT IN (...)` |
| `between` | `[desde, hasta]` | `BETWEEN :a AND :b` |
| `like`, `not_like` | texto con comodines `%` `_` | `LIKE` |
| `ilike` | texto | `LIKE` insensible a mayúsculas (`lower()` donde no exista `ILIKE`) |
| `starts_with`, `ends_with`, `contains` | texto **literal** (los `%`/`_` se escapan) | `LIKE 'x%' ESCAPE '/'` |
| `is_null`, `is_not_null` | — | `IS NULL` / `IS NOT NULL` |

Escalares admitidos: texto (≤ 4000), entero, decimal, booleano. Los valores se **convierten al tipo real de la columna** antes de enlazarse: fechas/horas como texto ISO-8601 (`"2026-03-31"`, `"2026-03-31T12:00:00"`), decimales como número o texto (`"10.50"` → `Decimal`), enteros, booleanos y UUID. Un valor no convertible (p. ej. `"31/12/2026"` en una columna DATE) responde `422`.

`having` acepta el campo `agg` en las condiciones: `{"column":"o.total","agg":"sum","op":"gt","value":1000}`.

### `order_by`
`column` puede ser `alias.columna` o un **alias definido en `select`**. `direction`: `asc|desc`. `nulls`: `first|last` (no soportado en SQL Server ni MySQL/MariaDB).

## Respuesta

```json
{
  "columns":   [{"name": "cliente", "type": "VARCHAR(100)"}],
  "rows":      [{"cliente": "Acme"}],
  "row_count": 1,
  "truncated": false,
  "limit": 100, "offset": 0, "elapsed_ms": 7.2
}
```
Serialización: fechas → ISO-8601; `Decimal` → número (o texto si supera 15 dígitos significativos, para no perder precisión); binarios → base64; UUID → texto. Celdas de texto se truncan a 64 KiB.

## Ejemplos

**1. Filtro simple con paginación**
```json
{"source":{"table":"clientes"},"select":[{"column":"id"},{"column":"nombre"}],
 "where":{"column":"pais","op":"eq","value":"EC"},
 "order_by":[{"column":"id"}],"limit":50,"offset":100}
```

**2. Tres tablas con LEFT JOIN**
```json
{"source":{"table":"facturas","alias":"f"},
 "joins":[{"table":"clientes","alias":"c","on":[{"left":"f.cliente_id","right":"c.id"}]},
          {"type":"left","table":"vendedores","alias":"v","on":[{"left":"f.vendedor_id","right":"v.id"}]}],
 "select":[{"column":"f.numero"},{"column":"c.nombre","alias":"cliente"},{"column":"v.nombre","alias":"vendedor"}],
 "where":{"and":[{"column":"f.fecha","op":"gte","value":"2026-01-01"},
                 {"or":[{"column":"c.pais","op":"eq","value":"EC"},{"column":"f.total","op":"gt","value":10000}]}]}}
```

**3. Agregación con HAVING**
```json
{"source":{"table":"facturas","alias":"f"},
 "joins":[{"table":"clientes","alias":"c","on":[{"left":"f.cliente_id","right":"c.id"}]}],
 "select":[{"column":"c.pais"},{"column":"f.total","agg":"sum","alias":"ventas"},
           {"column":"*","agg":"count","alias":"facturas"}],
 "group_by":["c.pais"],
 "having":{"column":"f.total","agg":"sum","op":"gt","value":50000},
 "order_by":[{"column":"ventas","direction":"desc"}]}
```

**4. Consultar una vista**
```json
{"source":{"table":"v_resumen_produccion","schema":"reportes"},"limit":500}
```

## Límites del servidor (configurables)

| Variable | Defecto |
|---|---|
| `DBG_QUERY_DEFAULT_LIMIT` / `DBG_QUERY_MAX_LIMIT` | 100 / 5000 filas |
| `DBG_QUERY_MAX_JOINS` | 8 |
| `DBG_QUERY_MAX_SELECT` | 100 columnas |
| `DBG_QUERY_MAX_CONDITIONS` / `..._FILTER_DEPTH` | 50 / 5 |
| `DBG_QUERY_MAX_IN_VALUES` | 500 |
| `DBG_STATEMENT_TIMEOUT_SECONDS` | 30 s (aplicado por el motor) |
| `DBG_RATE_LIMIT_QUERY_PER_MINUTE` | 60 por usuario |
| `DBG_QUERY_MAX_RESPONSE_BYTES` | 10 MiB por respuesta (luego `truncated=true`) |
| `DBG_QUERY_MAX_CONCURRENT_PER_USER` / `_GLOBAL` | 4 / 20 consultas simultáneas |
