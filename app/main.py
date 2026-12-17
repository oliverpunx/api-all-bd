"""Punto de entrada de la aplicación FastAPI."""
from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.httpsredirect import HTTPSRedirectMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware

from app import __version__
from app.api.routes import api_keys, auth, connections, metadata, query, system, users
from app.connectors.registry import engine_manager
from app.core.config import get_settings
from app.core.errors import register_exception_handlers
from app.core.logging import configure_logging
from app.db.session import init_db
from app.middleware.security import SecurityMiddleware

DESCRIPTION = """
API REST para conectarse de forma **segura y normalizada** a PostgreSQL, MySQL, MariaDB, SQL Server y Oracle,
y consultar una o varias tablas/vistas mediante un **DSL JSON** (sin SQL crudo).

### Autenticación
* **JWT (Bearer)**: `POST /api/v1/auth/login` → `Authorization: Bearer <access_token>`.
* **API Key**: cabecera `X-API-Key: dbg_<prefijo>_<secreto>` (sólo scopes de lectura/consulta).

### Errores
Todas las respuestas de error siguen **RFC 9457** (`application/problem+json`) e incluyen `request_id`.

Documentación detallada: `docs/API.md`, `docs/QUERY_DSL.md`, `docs/SECURITY.md`.
"""

TAGS = [
    {"name": "Autenticación", "description": "Login, renovación y revocación de tokens."},
    {"name": "API Keys", "description": "Credenciales para integraciones máquina a máquina."},
    {"name": "Usuarios (admin)", "description": "Gestión de usuarios y roles."},
    {"name": "Conexiones", "description": "Registro de BDs destino y permisos de acceso."},
    {"name": "Metadatos", "description": "Exploración de esquemas, tablas, vistas y columnas."},
    {"name": "Consultas", "description": "Ejecución de consultas mediante DSL JSON."},
    {"name": "Auditoría (admin)", "description": "Registro de eventos de seguridad."},
    {"name": "Salud", "description": "Probes de liveness/readiness."},
]


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    init_db()
    yield
    engine_manager.dispose_all()


def create_app() -> FastAPI:
    s = get_settings()
    configure_logging(s.log_level)
    docs = s.docs_enabled and not s.is_production or (s.is_production and s.docs_in_production)

    app = FastAPI(
        title=s.app_name,
        version=__version__,
        description=DESCRIPTION,
        openapi_tags=TAGS,
        docs_url="/docs" if docs else None,
        redoc_url="/redoc" if docs else None,
        openapi_url="/openapi.json" if docs else None,
        lifespan=lifespan,
        swagger_ui_parameters={"persistAuthorization": False, "displayRequestDuration": True},
    )

    register_exception_handlers(app)

    # Orden: el último añadido es el más externo.
    if s.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=s.cors_origins,
            allow_credentials=False,
            allow_methods=["GET", "POST", "PATCH", "DELETE"],
            allow_headers=["Authorization", "X-API-Key", "Content-Type", "X-Request-ID"],
            expose_headers=["X-Request-ID", "Retry-After"],
            max_age=600,
        )
    app.add_middleware(SecurityMiddleware, max_body_bytes=s.max_body_bytes, hsts=s.force_https or s.is_production)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=s.allowed_hosts)
    if s.force_https:
        app.add_middleware(HTTPSRedirectMiddleware)

    for r in (auth.router, api_keys.router, users.router, connections.router, metadata.router,
              query.router, system.audit_router):
        app.include_router(r, prefix=s.api_prefix)
    app.include_router(system.health_router)
    return app


app = create_app()
