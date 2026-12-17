# DB Gateway API

API REST en **Python + FastAPI** para conectarse de forma segura y normalizada a **PostgreSQL, MySQL, MariaDB,
SQL Server y Oracle**, y consultar una o varias tablas/vistas mediante un **DSL JSON** (sin SQL crudo).
Diseñada siguiendo **OWASP API Security Top 10 (2023)** y **OWASP Top 10 (2021)**.

## Características

- **Un único contrato** para todos los motores: registrar conexión → explorar metadatos → consultar con DSL.
- **Consultas multi-tabla**: joins `inner/left/full`, filtros anidados, agregados, `group_by`/`having`, orden y paginación.
- **Autenticación dual**: JWT (usuarios) + API keys con scopes (integraciones).
- **RBAC** (`admin`, `analyst`, `reader`) + autorización por objeto (propietario/grants) + allowlist de tablas por conexión.
- **Defensa en profundidad**: anti-inyección por diseño, anti-SSRF, sesiones de BD sólo lectura con timeout,
  rate limiting, límites de complejidad, cifrado AES-256-GCM de credenciales, auditoría persistente.
- **339 tests** (94 % de cobertura), incluidos ataques de inyección, BOLA, SSRF, manipulación de tokens, etc.

## Estructura

```
app/
├── main.py                 # app factory, middlewares, routers
├── cli.py                  # generate-secrets, create-admin
├── core/                   # config, security (Argon2/JWT/AES), permisos, errores, rate limit, logging, auditoría
├── middleware/security.py  # cabeceras OWASP, request-id, límite de cuerpo, content-type
├── db/                     # BD interna de metadatos (usuarios, conexiones, grants, API keys, auditoría)
├── connectors/             # registro de motores, validación de red (SSRF), introspección
├── query/                  # DSL (schemas), compilador DSL→SQLAlchemy Core, ejecutor
├── schemas/api.py          # modelos de entrada/salida
└── api/
    ├── deps.py             # autenticación, autorización, rate limit
    └── routes/             # auth, api_keys, users, connections, metadata, query, system
tests/                      # un archivo de tests por grupo de endpoints + unitarios por motor
docs/                       # API.md, QUERY_DSL.md, SECURITY.md, SQL2DSL.md, openapi.json
tools/sql2dsl.py            # conversor SQL -> DSL JSON (se ejecuta en el equipo del usuario)
```

## Puesta en marcha

```bash
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt

cp .env.example .env
python -m app.cli generate-secrets                       # pegue la salida en .env
python -m app.cli create-admin --username admin          # pide la contraseña

uvicorn app.main:app --reload --no-server-header
# Swagger: http://localhost:8000/docs
```

Con Docker:
```bash
docker compose up -d --build
docker compose exec api python -m app.cli create-admin --username admin
```

> **SQL Server** requiere el driver *ODBC Driver 18 for SQL Server* en el host (incluido en la imagen Docker).
> **Oracle** usa `python-oracledb` en modo *thin* (no requiere Instant Client).

## Flujo de uso (resumen)

```bash
API=http://localhost:8000/api/v1
TOKEN=$(curl -s -X POST $API/auth/login -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"..."}' | jq -r .access_token)

# 1. Registrar una conexión
CID=$(curl -s -X POST $API/connections -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{
  "name":"erp","dialect":"mssql","host":"10.10.5.30","database":"ERP","username":"api_ro","password":"...",
  "options":{"encrypt":"yes","trust_server_certificate":"no"},"default_schema":"dbo"}' | jq -r .id)

# 2. Probar y explorar
curl -s -X POST $API/connections/$CID/test -H "Authorization: Bearer $TOKEN"
curl -s $API/connections/$CID/objects -H "Authorization: Bearer $TOKEN"

# 3. Consultar
curl -s -X POST $API/connections/$CID/query -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{
  "source":{"table":"Facturas","alias":"f"},
  "joins":[{"table":"Clientes","alias":"c","on":[{"left":"f.ClienteId","right":"c.Id"}]}],
  "select":[{"column":"c.Nombre"},{"column":"f.Total","agg":"sum","alias":"total"}],
  "group_by":["c.Nombre"],"order_by":[{"column":"total","direction":"desc"}],"limit":10}'
```

## Tests y calidad

```bash
pytest --cov=app             # 339 tests
ruff check .                 # lint (incluye reglas de seguridad flake8-bandit)
bandit -r app -c pyproject.toml
pip-audit -r requirements.txt
```

Los tests usan SQLite como BD interna y como BD destino (abierta en modo sólo lectura). La generación de SQL para
PostgreSQL, MySQL, MariaDB, SQL Server y Oracle se verifica compilando el DSL con cada dialecto
(`tests/test_builder_dialects.py`). Para pruebas de integración contra motores reales:
`docker compose --profile targets up -d`.

**Prueba end-to-end contra PostgreSQL 16 real** (`scripts/smoke_postgres.py` + `scripts/seed_postgres.sql`): verificada
conexión con contraseña con caracteres especiales, exploración de metadatos, join + agregados + having, vistas,
paginación, conversión de fechas, bloqueo de objetos fuera de la allowlist, inyección inerte, errores genéricos,
sesión de sólo lectura (`cannot execute DELETE in a read-only transaction`) y `statement_timeout` efectivo.

| Archivo | Endpoints / área |
|---|---|
| `test_auth.py` | `/auth/login`, `/refresh`, `/logout`, `/me`, `/change-password` |
| `test_api_keys.py` | `/api-keys` y autenticación `X-API-Key` |
| `test_users.py` | `/users` |
| `test_connections.py` | `/connections`, `/dialects`, `/test`, `/grants` |
| `test_metadata.py` | `/schemas`, `/objects`, `/objects/{name}` |
| `test_query.py` | `/query`, `/query/preview` |
| `test_audit.py` | `/audit` |
| `test_health.py` | `/health/live`, `/health/ready` |
| `test_builder_dialects.py` | Compilación del DSL por motor |
| `test_registry.py` | Parámetros de conexión, timeouts, sólo-lectura, SSRF, secretos |
| `test_security_middleware.py` | Cabeceras, límites, content-type, hosts, errores, logs |
| `test_cli.py` | CLI administrativa |
| `test_sql2dsl.py` | Conversor SQL → DSL, incluida ida y vuelta contra la API |

## Documentación

- [docs/API.md](docs/API.md) — referencia de cada endpoint, códigos de error y ejemplos.
- [docs/QUERY_DSL.md](docs/QUERY_DSL.md) — especificación del DSL de consultas.
- [docs/SECURITY.md](docs/SECURITY.md) — mapeo OWASP, recomendaciones de despliegue y limitaciones.
- [docs/SQL2DSL.md](docs/SQL2DSL.md) — conversor SQL → DSL JSON (`tools/sql2dsl.py`), uso local.
- `docs/openapi.json` — especificación OpenAPI 3.1 exportada.
