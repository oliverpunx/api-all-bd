# Referencia de la API — DB Gateway v1

Base URL: `https://<host>/api/v1` (los probes de salud están en la raíz: `/health/*`).
Especificación OpenAPI interactiva: `/docs` (Swagger) y `/redoc` — deshabilitadas en producción por defecto.

## Convenciones

| Aspecto | Regla |
|---|---|
| Formato | JSON (`Content-Type: application/json` obligatorio en POST/PATCH; si no → `415`) |
| Tamaño máximo de cuerpo | 1 MiB (`DBG_MAX_BODY_BYTES`) → `413` |
| Autenticación | `Authorization: Bearer <jwt>` **o** `X-API-Key: dbg_<prefijo>_<secreto>` (nunca ambas) |
| IDs | 32 caracteres hexadecimales |
| Paginación | `limit` / `offset` → respuesta `{items, total, limit, offset}` |
| Trazabilidad | Cabecera `X-Request-ID` en toda respuesta (puede enviar la suya: `[A-Za-z0-9-_.]{8,64}`) |
| Campos desconocidos | Rechazados con `422` (protección contra *mass assignment*) |

### Formato de error (RFC 9457)

```json
{
  "type": "https://dbgateway/errors/validation_error",
  "title": "Error de validación",
  "status": 422,
  "detail": "Columna desconocida: o.totl",
  "code": "validation_error",
  "instance": "/api/v1/connections/9f.../query",
  "request_id": "5c1e0e6b7a3f4c4e9a1d2b3c4d5e6f70"
}
```

| Código | Significado |
|---|---|
| 400 | Host no permitido / cabeceras inválidas |
| 401 | Sin credenciales o credenciales inválidas (mensaje siempre genérico) |
| 403 | Autenticado pero sin permiso para la operación |
| 404 | El recurso no existe **o no tiene acceso** (no se revela la diferencia) |
| 409 | Conflicto (nombre duplicado, recurso en uso) |
| 413 / 415 | Cuerpo demasiado grande / tipo de contenido no soportado |
| 422 | Validación del esquema, del DSL o de la política (contraseñas, red, opciones) |
| 429 | Rate limit excedido o demasiadas consultas simultáneas — ver cabecera `Retry-After` |
| 502 / 504 | La BD destino falló / no respondió a tiempo (sin detalles del driver) |

### Roles y permisos

| Permiso | admin | analyst | reader | API key (scope) |
|---|:-:|:-:|:-:|:-:|
| `users:manage` | ✔ | | | ✘ |
| `connections:manage_all` | ✔ | | | ✘ |
| `connections:create` | ✔ | ✔ | | ✘ |
| `connections:read` | ✔ | ✔ | ✔ | ✔ |
| `metadata:read` | ✔ | ✔ | ✔ | ✔ |
| `query:execute` | ✔ | ✔ | ✔ | ✔ |
| `audit:read` | ✔ | | | ✘ |
| `api_keys:manage` | ✔ | ✔ | ✔ | ✘ (sólo JWT) |

Además del permiso, el acceso a una **conexión** concreta requiere ser su propietario, tener un *grant*, o ser admin.

---

## 1. Autenticación

### `POST /auth/login`
Inicia sesión. Rate limit por IP y por usuario; bloqueo temporal tras `DBG_MAX_FAILED_LOGINS` fallos.

```bash
curl -X POST $API/auth/login -H 'Content-Type: application/json' \
     -d '{"username":"mlopez","password":"********"}'
```
**200**
```json
{"access_token":"eyJ...","token_type":"bearer","expires_in":900,
 "refresh_token":"Qm9...","refresh_expires_in":604800}
```
Errores: `401` (genérico), `422`, `429`.

### `POST /auth/refresh`
Intercambia un refresh token por un par nuevo (rotación). Reusar un refresh token ya rotado revoca toda la sesión.
```json
{"refresh_token": "Qm9..."}
```
**200** igual que login · **401** inválido/expirado/reutilizado.

### `POST /auth/logout`
Revoca el refresh token y su familia. Cuerpo igual que `/refresh`. **204** siempre (idempotente).

### `GET /auth/me`
Perfil y permisos efectivos de la credencial usada (JWT o API key).
```json
{"id":"…","username":"mlopez","email":null,"role":"analyst","is_active":true,
 "created_at":"2026-10-14T20:00:00Z","permissions":["connections:create","…"],"auth_type":"jwt"}
```

### `POST /auth/change-password` (sólo JWT)
```json
{"current_password":"…","new_password":"…"}
```
**204**. Revoca todos los refresh tokens e invalida access tokens anteriores. **401** contraseña actual incorrecta · **422** política.

**Política de contraseñas**: ≥ 12 caracteres, ≤ 128, al menos 3 de {minúsculas, mayúsculas, dígitos, símbolos}, sin palabras comunes ni el nombre de usuario.

---

## 2. API Keys (requiere JWT)

### `GET /api-keys`
Lista sus API keys (sin secreto).

### `POST /api-keys`
```json
{"name":"etl-powerbi","scopes":["metadata:read","query:execute"],"expires_in_days":90}
```
**201** — el campo `api_key` se muestra **una sola vez**:
```json
{"id":"…","name":"etl-powerbi","prefix":"3fa9c1d2e4b5","scopes":["metadata:read","query:execute"],
 "expires_at":"2027-01-12T…","revoked_at":null,"last_used_at":null,"created_at":"…",
 "api_key":"dbg_3fa9c1d2e4b5_x8F…"}
```
Scopes válidos: `connections:read`, `metadata:read`, `query:execute`. Máx. 20 keys activas por usuario. Expiración 1–365 días.

### `DELETE /api-keys/{key_id}`
Revoca la key. **204** (idempotente) · **404** si no es suya.

Uso:
```bash
curl $API/connections -H "X-API-Key: dbg_3fa9c1d2e4b5_x8F…"
```

---

## 3. Usuarios (admin)

| Método | Ruta | Descripción |
|---|---|---|
| GET | `/users?role=&is_active=&limit=&offset=` | Lista paginada |
| POST | `/users` | Crear `{"username","password","role","email"?}` → **201** |
| GET | `/users/{id}` | Obtener |
| PATCH | `/users/{id}` | `{"email"?, "role"?, "is_active"?, "password"?}` — desactivar o cambiar contraseña revoca sesiones |
| DELETE | `/users/{id}` | **204**; **409** si posee conexiones |

Reglas: username `^[A-Za-z0-9_.-]{3,64}$`, único (case-insensitive). Un admin no puede degradarse, desactivarse ni eliminarse a sí mismo.

---

## 4. Conexiones

### `GET /connections/dialects`
Motores soportados y opciones permitidas por motor:

| key | Motor | Puerto | Opciones permitidas |
|---|---|---|---|
| `postgresql` | PostgreSQL (psycopg 3) | 5432 | `sslmode` (disable…verify-full), `application_name` |
| `mysql` | MySQL (PyMySQL) | 3306 | `ssl` (true/false), `ssl_verify` |
| `mariadb` | MariaDB (PyMySQL) | 3306 | `ssl`, `ssl_verify` |
| `mssql` | SQL Server (pyodbc + ODBC 18) | 1433 | `odbc_driver`, `encrypt` (yes/no/strict), `trust_server_certificate`, `application_intent` |
| `oracle` | Oracle (python-oracledb thin) | 1521 | `connect_mode` (`service_name` \| `sid`) |

### `POST /connections` (analyst/admin, JWT)
```json
{
  "name": "erp-produccion",
  "description": "ERP Aquagold (réplica de lectura)",
  "dialect": "postgresql",
  "host": "10.10.5.20",
  "port": 5432,
  "database": "erp",
  "username": "api_readonly",
  "password": "********",
  "options": {"sslmode": "verify-full"},
  "default_schema": "public",
  "allowed_objects": ["public.clientes", "public.facturas", "ventas.*"]
}
```
**201** → `ConnectionOut` (incluye `has_password`, nunca la contraseña).
- Para Oracle, `database` es el *service name* (o SID con `connect_mode=sid`).
- `allowed_objects`: allowlist de tablas/vistas consultables (`tabla`, `esquema.tabla`, `esquema.*`), **sensible a mayúsculas**; `null` = todas las que el usuario de BD pueda ver. Las claves foráneas hacia objetos no permitidos se ocultan en `/objects/{name}`.
- Errores: **409** nombre duplicado · **422** host bloqueado por política de red, opción no permitida, campos faltantes.

### `GET /connections` · `GET /connections/{id}`
Sólo conexiones propias, concedidas, o todas si es admin. Un usuario con *grant* (no propietario) recibe una vista reducida:
`host`, `port`, `username` = `null`, `database` = `"***"`, `options` = `{}`.

### `PATCH /connections/{id}` (propietario o admin)
Actualización parcial; revalida todo e invalida el pool. Enviar `password` la reemplaza.
Si cambia `host`, `port`, `username`, `database` u `options` de una conexión con contraseña, **debe reenviar `password`** (si no → `422`); así la credencial almacenada nunca se envía a un servidor distinto.

### `DELETE /connections/{id}` (propietario o admin) → **204**

### `POST /connections/{id}/test`
Ejecuta `SELECT 1`. **200** `{"ok":true,"latency_ms":12.3,"server_version":"16.4"}` · **502** uniforme ante cualquier fallo (no distingue timeout de rechazo, para no servir de escáner de puertos). Rate limit 10/min.

### Grants (propietario o admin)
| Método | Ruta | Cuerpo |
|---|---|---|
| GET | `/connections/{id}/grants` | — |
| POST | `/connections/{id}/grants` | `{"user_id":"…"}` → **201** |
| DELETE | `/connections/{id}/grants/{user_id}` | → **204** |

---

## 5. Metadatos

| Método | Ruta | Respuesta |
|---|---|---|
| GET | `/connections/{id}/schemas` | `["public","ventas"]` |
| GET | `/connections/{id}/objects?schema=ventas` | `[{"schema":"ventas","name":"facturas","type":"table"}, …]` |
| GET | `/connections/{id}/objects/{name}?schema=ventas` | columnas + claves foráneas |

```json
{
  "schema": "ventas", "name": "facturas",
  "columns": [{"name":"id","type":"INTEGER","nullable":false,"primary_key":true},
              {"name":"cliente_id","type":"INTEGER","nullable":false,"primary_key":false}],
  "foreign_keys": [{"columns":["cliente_id"],"references":"ventas.clientes","referred_columns":["id"]}]
}
```
Los resultados se cachean `DBG_METADATA_CACHE_TTL_SECONDS` (300 s). Objetos fuera de `allowed_objects` responden **404**.

---

## 6. Consultas

### `POST /connections/{id}/query`
Cuerpo: DSL JSON (detalle completo en [QUERY_DSL.md](QUERY_DSL.md)).

```bash
curl -X POST $API/connections/$CID/query -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{
  "source": {"table": "facturas", "schema": "ventas", "alias": "f"},
  "joins": [{"type": "inner", "table": "clientes", "schema": "ventas", "alias": "c",
             "on": [{"left": "f.cliente_id", "right": "c.id"}]}],
  "select": [{"column": "c.nombre", "alias": "cliente"},
             {"column": "f.total", "agg": "sum", "alias": "total"}],
  "where": {"column": "f.fecha", "op": "between", "value": ["2026-01-01", "2026-06-30"]},
  "group_by": ["c.nombre"],
  "order_by": [{"column": "total", "direction": "desc"}],
  "limit": 20
}'
```
**200**
```json
{
  "columns": [{"name":"cliente","type":"VARCHAR(100)"},{"name":"total","type":"NUMERIC(14, 2)"}],
  "rows": [{"cliente":"Acme","total":125430.5}],
  "row_count": 1, "truncated": false, "limit": 20, "offset": 0, "elapsed_ms": 18.4
}
```
- `output: "arrays"` devuelve filas como listas (más compacto).
- `truncated: true` ⇒ hay más filas (o se alcanzó el tope de 10 MiB por respuesta); pagine con `offset` (requiere `order_by`).
- Máximo 4 consultas simultáneas por usuario y 20 globales (`429` si se excede).
- Errores: **404** conexión/objeto · **422** DSL inválido, columna desconocida/ambigua, límites excedidos · **429** · **502/504**.

### `POST /connections/{id}/query/preview`
Mismo cuerpo; devuelve el SQL generado **sin ejecutarlo** y sin valores:
```json
{"sql":"SELECT c.nombre AS cliente, sum(f.total) AS total FROM ventas.facturas AS f JOIN … LIMIT %(param_1)s",
 "parameters":{"fecha_1":"str","fecha_2":"str","param_1":"int"},"dialect":"postgresql","limit":20}
```

---

## 7. Auditoría (admin)

### `GET /audit?action=&actor_id=&outcome=&since=&until=&limit=&offset=`
```json
{"items":[{"id":42,"ts":"…","actor_id":"…","actor_type":"jwt","action":"query.execute",
           "resource":"connection:9f…","outcome":"success","ip":"10.0.0.8","request_id":"…",
           "details":{"tables":["ventas.facturas","ventas.clientes"],"rows":20,"elapsed_ms":18.4}}],
 "total":1,"limit":100,"offset":0}
```
Acciones registradas: `auth.login`, `auth.failure`, `auth.lockout`, `auth.refresh`, `auth.refresh_reuse`, `auth.logout`,
`auth.change_password`, `authz.denied`, `user.*`, `api_key.*`, `connection.*`, `query.execute`, `query.preview`.

---

## 8. Salud

| Ruta | Auth | Descripción |
|---|---|---|
| `GET /health/live` | No | Proceso vivo → `{"status":"ok","version":"1.0.0"}` |
| `GET /health/ready` | No | Verifica la BD interna → **200** o **503** |
