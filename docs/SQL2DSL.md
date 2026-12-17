# Conversor SQL → DSL JSON (`tools/sql2dsl.py`)

Traduce una consulta `SELECT` escrita en SQL al DSL JSON que acepta `POST /api/v1/connections/{id}/query`.
Corre **en el equipo del usuario**: la API nunca recibe SQL, así que el conversor no abre ninguna vía de inyección.

## Instalación

```bash
pip install sqlglot==30.23.0      # única dependencia (incluida en requirements-dev.txt)
```

## Uso

```bash
# Desde un archivo
python tools/sql2dsl.py consulta.sql --dialect oracle > consulta.json

# Desde la entrada estándar
echo "SELECT nombre FROM ventas.clientes WHERE pais = 'EC'" | python tools/sql2dsl.py - -d oracle

# Traducir y ver el SQL que generaría la API (sin ejecutarlo); el token va en una variable de entorno
export DBG_TOKEN="<access_token>"
python tools/sql2dsl.py consulta.sql -d oracle --api http://servidor:8000 --connection <id_conexion>

# Traducir y ejecutar en un solo paso
python tools/sql2dsl.py consulta.sql -d oracle --compact | \
  curl -s -X POST $API/connections/$CID/query -H "Authorization: Bearer $DBG_TOKEN" \
       -H 'Content-Type: application/json' -d @-
```

| Opción | Efecto |
|---|---|
| `-d, --dialect` | `oracle` (defecto), `postgresql`, `mysql`, `mariadb`, `mssql`, `sqlite` |
| `--lowercase` / `--preserve-case` | Pasa a minúsculas los identificadores sin comillas. Por defecto, activo en Oracle |
| `--limit N` | Agrega o reemplaza el `limit` |
| `--output arrays` | Filas como listas en la respuesta |
| `--compact` | JSON en una línea (para usar con `curl -d @-`) |
| `--api URL --connection ID` | Llama a `/query/preview` y muestra el SQL generado por la API (token en `DBG_TOKEN`) |

Códigos de salida: `0` traducido · `2` hay partes no traducibles (se listan todas) · `3` el JSON no pasa la
validación del DSL · `4` error llamando a la API. El JSON va a la salida estándar; avisos y errores, a la salida de error.

## Ejemplo

```sql
SELECT c.NOMBRE AS cliente, SUM(f.total) AS total, COUNT(*) AS facturas
FROM ventas.facturas f
JOIN ventas.clientes c ON f.id_cliente = c.id_cliente AND c.activo = 'S'
WHERE f.fecha BETWEEN DATE '2026-01-01' AND TO_DATE('30/06/2026','DD/MM/YYYY')
  AND (c.pais = 'EC' OR 10000 < f.total)
GROUP BY c.nombre
HAVING SUM(f.total) > 5000
ORDER BY 2 DESC NULLS LAST
FETCH FIRST 20 ROWS ONLY;
```

Salida (resumida):

```json
{
  "source": {"table": "facturas", "schema": "ventas", "alias": "f"},
  "joins": [{"table": "clientes", "schema": "ventas", "alias": "c", "type": "inner",
             "on": [{"left": "f.id_cliente", "op": "eq", "right": "c.id_cliente"}]}],
  "select": [{"column": "c.nombre", "alias": "cliente"},
             {"column": "f.total", "agg": "sum", "alias": "total"},
             {"column": "*", "agg": "count", "alias": "facturas"}],
  "where": {"and": [
    {"column": "f.fecha", "op": "between", "value": ["2026-01-01", "2026-06-30"]},
    {"or": [{"column": "c.pais", "op": "eq", "value": "EC"}, {"column": "f.total", "op": "gt", "value": 10000}]},
    {"column": "c.activo", "op": "eq", "value": "S"}]},
  "group_by": ["c.nombre"],
  "having": {"column": "f.total", "agg": "sum", "op": "gt", "value": 5000},
  "order_by": [{"column": "total", "direction": "desc", "nulls": "last"}],
  "limit": 20
}
```

```
AVISO: Condición del ON de clientes movida a WHERE (equivalente en INNER JOIN): `c.activo = 'S'`
```

## Qué hace automáticamente

- `TO_DATE('30/06/2026','DD/MM/YYYY')`, `DATE '…'`, `TIMESTAMP '…'` y `CAST('…' AS DATE)` se pasan a fecha ISO.
- `100 < total` se invierte a `total > 100`.
- `ORDER BY 2` y `ORDER BY SUM(x)` se resuelven al alias de la columna correspondiente del `SELECT`.
- `NULLS FIRST/LAST` sólo se emite cuando difiere del orden por defecto del motor de origen.
- Condiciones con literales en el `ON` de un `INNER JOIN` se mueven a `WHERE` (es equivalente) y se avisa.
- Las paginaciones `FETCH FIRST`, `OFFSET … ROWS`, `LIMIT`, `LIMIT a, b` (MySQL) y `TOP` (SQL Server) se traducen a `limit`/`offset`.
- Decimales de más de 15 dígitos se envían como texto para no perder precisión.

## Qué no traduce (y qué hacer)

El conversor revisa toda la consulta y lista **todos** los problemas de una vez:

| No soportado | Alternativa |
|---|---|
| `RIGHT JOIN` | Invierta el orden de las tablas y use `LEFT JOIN` |
| `CROSS`/`NATURAL JOIN`, `JOIN … USING` | Escriba `JOIN … ON a.col = b.col` |
| Literales en el `ON` de un `LEFT`/`FULL JOIN` | Cree una vista |
| Funciones o cálculos en columnas (`UPPER`, `NVL`, `TO_CHAR`, `a*b`, `CASE`) | Cree una vista con la columna calculada |
| Subconsultas, `IN (SELECT …)`, `WITH`, `UNION` | Cree una vista o use `JOIN` |
| Funciones de ventana (`ROW_NUMBER() OVER …`) | Cree una vista |
| `ROWNUM` | `FETCH FIRST n ROWS ONLY` |
| `alias.*`, `GROUP BY 1` | Liste las columnas por nombre |
| Valores no literales (`SYSDATE`, `CURRENT_DATE`) | Envíe la fecha como literal ISO |

## Verificación

`tests/test_sql2dsl.py` (68 tests) cubre cada operador, la paginación de cada dialecto, los casos no soportados
y una prueba de **ida y vuelta**: 8 consultas SQL se ejecutan directo en SQLite y, convertidas a DSL, a través de la
API; los resultados deben coincidir fila por fila.
