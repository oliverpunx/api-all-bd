# Seguridad — mapeo OWASP

Este documento resume cómo la API mitiga los riesgos de **OWASP API Security Top 10 (2023)** y
**OWASP Top 10 (2021)**, con referencia al código y a los tests que lo verifican.

## OWASP API Security Top 10 — 2023

| Riesgo | Mitigación | Código | Tests |
|---|---|---|---|
| **API1 Broken Object Level Authorization** | Toda conexión se carga vía `get_accessible_connection` (propietario, grant o admin). Sin acceso ⇒ `404` (no revela existencia). API keys sólo revocables por su dueño. | `api/deps.py` | `test_connections.py::test_get_other_users_connection_returns_404`, `test_api_keys.py::test_cannot_revoke_other_users_key_bola` |
| **API2 Broken Authentication** | Argon2id, JWT HS256 con `alg` fijo y claims obligatorios (`exp,iat,nbf,iss,aud,jti`), access 15 min, refresh opaco rotativo con revocación atómica y detección de reutilización, bloqueo de cuenta con contador atómico, rate limit de login, mensajes genéricos, comparación en tiempo constante, `token_version` que invalida todos los JWT al cambiar/resetear la contraseña o desactivar al usuario. | `core/security.py`, `routes/auth.py` | `test_auth.py` (alg none, firma, expirado, aud/iss, reutilización, lockout) |
| **API3 Broken Object Property Level Authorization** | Esquemas de entrada `extra="forbid"` (anti *mass assignment*); salidas explícitas sin hashes ni secretos (`has_password` en lugar de la contraseña); usuarios con *grant* ven una vista reducida de la conexión (sin host/puerto/usuario/opciones); cambiar el destino de una conexión exige reenviar la contraseña (evita redirigir la credencial almacenada a un servidor del atacante); claves foráneas hacia objetos fuera de `allowed_objects` no se exponen. | `schemas/api.py` | `test_users.py::test_create_user_rejects_unknown_fields_mass_assignment` |
| **API4 Unrestricted Resource Consumption** | Rate limit por IP/usuario/endpoint; **límite de consultas simultáneas** por usuario (4) y global (20, menor que el threadpool: un destino colgado no deja sin hilos al login); límite de cuerpo 1 MiB (también en *chunked*); tope de filas y de **bytes por respuesta** (10 MiB) con lectura por lotes/cursor de servidor; límites de joins/condiciones/profundidad/IN; `statement_timeout` en el motor + timeouts de cliente (MySQL/SQL Server/Oracle) y keepalives TCP (PostgreSQL); pool acotado; truncado de celdas. | `core/rate_limit.py`, `middleware/security.py`, `query/builder.py`, `connectors/registry.py` | `test_query.py::test_too_many_joins`, `test_security_middleware.py::test_chunked_body_too_large_413` |
| **API5 Broken Function Level Authorization** | RBAC por permisos (`require(Perm.X)`); operaciones de credenciales sólo con JWT; API keys restringidas a scopes de lectura; rol leído de la BD, no del token. | `core/permissions.py`, `api/deps.py` | `test_auth.py::test_role_is_read_from_database_not_token`, `test_api_keys.py::test_admin_key_cannot_manage_users_or_keys` |
| **API6 Unrestricted Access to Sensitive Business Flows** | Rate limit en login/refresh/test de conexión/consultas; máximo de API keys por usuario. | rutas | `test_auth.py::test_login_rate_limited_per_username` |
| **API7 Server Side Request Forgery** | No se aceptan URLs de conexión; host validado (sintaxis, DNS, IP): sólo IPs globales o privadas RFC1918/ULA (si se permiten); bloqueo permanente de link-local/metadata cloud (169.254.169.254, 100.100.100.200), CGNAT, multicast, no especificada; loopback configurable; allowlist de CIDR/hostnames; **revalidación DNS antes de cada conexión física** del pool (anti *DNS rebinding*); `/test` devuelve un error uniforme para no servir como escáner de puertos. | `connectors/network.py` | `test_connections.py::test_ssrf_and_malformed_hosts_rejected`, `test_registry.py::test_dns_resolving_to_metadata_ip_blocked` |
| **API8 Security Misconfiguration** | Cabeceras OWASP (CSP, nosniff, DENY, HSTS en prod, no-store), sin cabecera `Server`, TrustedHost, CORS por allowlist sin credenciales, `/docs` deshabilitado en producción, validación de fortaleza de secretos al arrancar, errores RFC 9457 sin trazas. | `main.py`, `middleware/security.py`, `core/config.py` | `test_security_middleware.py` |
| **API9 Improper Inventory Management** | Versionado `/api/v1`, OpenAPI generado y documentación de cada endpoint. | `main.py`, `docs/API.md` | `test_security_middleware.py::test_openapi_docs_available_in_non_production` |
| **API10 Unsafe Consumption of APIs** | Los errores de drivers de BD no se propagan al cliente (502/504 genéricos); los valores devueltos por la BD se serializan de forma controlada. | `connectors/introspection.py::translate_db_error`, `query/executor.py` | `test_connections.py::test_test_connection_unreachable_returns_generic_502` |

## OWASP Top 10 — 2021 (complementario)

| Riesgo | Mitigación |
|---|---|
| **A01 Broken Access Control** | Ver API1/API5. `allowed_objects` por conexión limita tablas/vistas consultables, incluso en joins. |
| **A02 Cryptographic Failures** | Contraseñas de BD cifradas con **AES-256-GCM** (AAD = id de conexión: el secreto no puede trasladarse a otra conexión). API keys y refresh tokens almacenados como HMAC-SHA256 con *pepper*. TLS configurable por motor (`sslmode`, `encrypt`, `ssl`). |
| **A03 Injection** | **Sin SQL del cliente.** DSL → SQLAlchemy Core con *bind parameters*; identificadores validados por patrón y contra el catálogo reflejado; `LIKE` con auto-escape; opciones de driver por allowlist; `URL.create` escapa credenciales; MySQL sin *multi-statements* y con `local_infile` deshabilitado; nombres SQLite sin rutas. |
| **A04 Insecure Design** | Defensa en profundidad: sesión de BD **sólo lectura** (PostgreSQL `default_transaction_read_only`, MySQL `TRANSACTION READ ONLY`, SQL Server `ApplicationIntent=ReadOnly`, rollback explícito). Recomendación de usuario de BD con sólo `SELECT`. |
| **A05 Security Misconfiguration** | Ver API8. Contenedor no-root, FS de sólo lectura, `cap_drop: ALL`, `no-new-privileges`. |
| **A06 Vulnerable Components** | Dependencias fijadas en `requirements.txt`; ejecute `pip-audit -r requirements.txt` en CI. |
| **A07 Identification & Authentication Failures** | Ver API2. Política de contraseñas NIST 800-63B (longitud, sin palabras comunes, sin username). Hash ficticio para igualar tiempos cuando el usuario no existe. |
| **A08 Software & Data Integrity** | JWT firmados, algoritmo fijo en el servidor; cifrado autenticado (GCM) detecta manipulación de secretos. |
| **A09 Logging & Monitoring Failures** | Auditoría persistente de logins, fallos, bloqueos, denegaciones, cambios y consultas (tablas, filas, duración), con `request_id`. Logs JSON con redacción de secretos y neutralización de CR/LF (CWE-117). |
| **A10 SSRF** | Ver API7. |

## Recomendaciones de despliegue

1. **Secretos**: genere con `python -m app.cli generate-secrets` y guárdelos en un gestor (Vault, AWS/Azure Key Vault). Rotar `DBG_JWT_SECRET` invalida todas las sesiones; rotar `DBG_ENCRYPTION_KEY` requiere re-cifrar las contraseñas de conexiones.
2. **TLS**: termine TLS en un proxy inverso (Nginx/Traefik/ALB) y active `DBG_FORCE_HTTPS=true`. Si confía en `X-Forwarded-For`, active `DBG_TRUST_PROXY_HEADERS=true` sólo detrás de ese proxy y ajuste `DBG_TRUSTED_PROXY_COUNT` al número de proxies (se toma la IP desde la derecha).
3. **Usuarios de BD destino**: cree un usuario exclusivo con `SELECT` sobre las tablas/vistas necesarias (nunca `sa`, `root`, `postgres`, `SYSTEM`). Use `allowed_objects` como segunda barrera.
4. **Red**: defina `DBG_DB_HOST_ALLOWLIST` con los CIDR de sus servidores de BD.
5. **Múltiples réplicas**: el rate limiter y el limitador de concurrencia incluidos son en memoria por proceso. Con varios workers/pods, implemente `RateLimiterBackend` sobre Redis o aplique rate limiting también en el API gateway/WAF.
6. **BD de metadatos**: use PostgreSQL en producción, con backups cifrados; la tabla `audit_logs` debe tener retención acorde a su política.
7. **WAF**: ubique la API detrás de un WAF con reglas OWASP CRS para defensa adicional.
8. **CI**: `ruff check . && bandit -r app && pip-audit -r requirements.txt && pytest --cov=app`.

## Revisión de seguridad independiente

Tras la implementación se realizó una revisión adversarial del código. No se encontraron vías de inyección SQL.
Se corrigieron y cubrieron con tests de regresión: DNS rebinding, rango CGNAT en el filtro SSRF, condición de
carrera en el contador de bloqueo, agotamiento de hilos por destinos colgados, reenvío de credenciales al cambiar
el host, consumo de memoria por respuesta, confianza en la IP más a la izquierda de `X-Forwarded-For`, fuga de
nombres vía claves foráneas, allowlist case-insensitive y sobreexposición de datos de conexión a usuarios con grant.

## Limitaciones conocidas

- Validación DNS anti-SSRF: se revalida antes de cada conexión física, pero el driver vuelve a resolver el nombre
  milisegundos después (ventana TOCTOU mínima). Para eliminarla por completo use `DBG_DB_HOST_ALLOWLIST` con CIDRs o registre IPs en lugar de hostnames.
- PostgreSQL no ofrece timeout de lectura del lado del cliente en libpq: un servidor malicioso que nunca responde
  retiene un hilo hasta que caen los keepalives TCP. El límite de concurrencia por usuario/global acota el impacto.
- Bloqueo de cuenta: un atacante que conozca un username puede bloquearlo temporalmente (15 min) con intentos
  fallidos. Es el compromiso habitual de ASVS 2.2; combine con rate limiting en el WAF y alertas sobre `auth.lockout`.
- `allowed_objects` se compara de forma exacta (sensible a mayúsculas), usando los nombres tal como los reporta SQLAlchemy
  (en Oracle, nombres no citados en minúscula).
- La sesión sólo-lectura en Oracle depende de los privilegios del usuario de BD (Oracle no ofrece un modo de sesión equivalente sin `SET TRANSACTION` por transacción); el DSL de todas formas sólo genera `SELECT`.
