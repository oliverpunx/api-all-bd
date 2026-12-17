"""Registro de motores soportados y gestión segura de engines SQLAlchemy.

Cada motor declara: driver, puerto por defecto, opciones permitidas (allowlist estricta) y cómo
aplicar timeouts y modo sólo-lectura. Nunca se acepta una URL de conexión cruda del cliente:
se construye con `URL.create`, que escapa credenciales y evita inyección de parámetros del driver.
"""
from __future__ import annotations

import re
import sqlite3
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sqlalchemy import create_engine, event
from sqlalchemy.engine import URL, Engine

from app.connectors.network import validate_target
from app.core.config import get_settings
from app.core.errors import Unprocessable
from app.core.security import decrypt_secret
from app.db.models import DbConnection


@dataclass(frozen=True)
class OptionSpec:
    allowed: frozenset[str] | None = None  # None => validado por regex
    pattern: str | None = None


@dataclass(frozen=True)
class DialectSpec:
    key: str
    label: str
    driver: str
    default_port: int | None
    options: dict[str, OptionSpec] = field(default_factory=dict)
    network: bool = True


_YESNO = frozenset({"yes", "no"})
_APPNAME = OptionSpec(pattern=r"^[A-Za-z0-9 _.\-]{1,64}$")

DIALECTS: dict[str, DialectSpec] = {
    "postgresql": DialectSpec(
        "postgresql", "PostgreSQL", "postgresql+psycopg", 5432,
        {
            "sslmode": OptionSpec(frozenset({"disable", "allow", "prefer", "require", "verify-ca", "verify-full"})),
            "application_name": _APPNAME,
        },
    ),
    "mysql": DialectSpec(
        "mysql", "MySQL", "mysql+pymysql", 3306,
        {"ssl": OptionSpec(frozenset({"true", "false"})), "ssl_verify": OptionSpec(frozenset({"true", "false"}))},
    ),
    "mariadb": DialectSpec(
        "mariadb", "MariaDB", "mariadb+pymysql", 3306,
        {"ssl": OptionSpec(frozenset({"true", "false"})), "ssl_verify": OptionSpec(frozenset({"true", "false"}))},
    ),
    "mssql": DialectSpec(
        "mssql", "Microsoft SQL Server", "mssql+pyodbc", 1433,
        {
            "odbc_driver": OptionSpec(frozenset({"ODBC Driver 18 for SQL Server", "ODBC Driver 17 for SQL Server"})),
            "encrypt": OptionSpec(frozenset({"yes", "no", "strict"})),
            "trust_server_certificate": OptionSpec(_YESNO),
            "application_intent": OptionSpec(frozenset({"ReadOnly", "ReadWrite"})),
        },
    ),
    "oracle": DialectSpec(
        "oracle", "Oracle Database", "oracle+oracledb", 1521,
        {"connect_mode": OptionSpec(frozenset({"service_name", "sid"}))},
    ),
    # Sólo desarrollo/test (DBG_ALLOW_SQLITE_TARGETS=true). Se abre en modo read-only.
    "sqlite": DialectSpec("sqlite", "SQLite (dev/test)", "sqlite+pysqlite", None, {}, network=False),
}

_SQLITE_NAME_RE = re.compile(r"^[A-Za-z0-9_\-]{1,64}\.(db|sqlite|sqlite3)$")


def supported_dialects() -> list[DialectSpec]:
    s = get_settings()
    return [d for d in DIALECTS.values() if d.network or s.allow_sqlite_targets]


def get_dialect(key: str) -> DialectSpec:
    spec = DIALECTS.get(key)
    if spec is None or (not spec.network and not get_settings().allow_sqlite_targets):
        raise Unprocessable(f"Motor no soportado: {key}")
    return spec


def validate_options(spec: DialectSpec, options: dict[str, Any]) -> dict[str, str]:
    clean: dict[str, str] = {}
    for k, v in (options or {}).items():
        opt = spec.options.get(k)
        if opt is None:
            raise Unprocessable(f"Opción no permitida para {spec.label}: {k}")
        sv = str(v).lower() if isinstance(v, bool) else str(v)
        if opt.allowed is not None and sv not in opt.allowed:
            raise Unprocessable(f"Valor no permitido para la opción {k}")
        if opt.pattern is not None and not re.match(opt.pattern, sv):
            raise Unprocessable(f"Valor inválido para la opción {k}")
        clean[k] = sv
    return clean


def sqlite_path(database: str) -> Path:
    if not _SQLITE_NAME_RE.match(database):
        raise Unprocessable("Nombre de archivo SQLite inválido (sólo nombre, sin rutas)")
    base = Path(get_settings().sqlite_target_dir).resolve()
    path = (base / database).resolve()
    if base not in path.parents:  # defensa contra path traversal
        raise Unprocessable("Ruta SQLite inválida")
    return path


# ---------------------------------------------------------------- construcción de engine
@dataclass
class EngineParams:
    url: URL
    connect_args: dict[str, Any]
    on_connect: Callable[[Any], None] | None = None
    creator: Callable[[], Any] | None = None


def build_engine_params(conn: DbConnection, password: str | None) -> EngineParams:
    s = get_settings()
    spec = get_dialect(conn.dialect)
    opts = validate_options(spec, conn.options or {})
    timeout_ms = s.statement_timeout_seconds * 1000

    if spec.key == "sqlite":
        path = sqlite_path(conn.database)
        if not path.is_file():
            raise Unprocessable("El archivo SQLite no existe")
        uri = f"{path.as_uri()}?mode=ro"  # modo sólo lectura a nivel de archivo

        def _creator() -> Any:
            return sqlite3.connect(uri, uri=True, check_same_thread=False)

        return EngineParams(URL.create(spec.driver), {}, creator=_creator)

    assert conn.host and conn.port
    host = validate_target(conn.host, conn.port)  # se revalida en cada creación (mitiga DNS rebinding)

    if spec.key == "postgresql":
        query = {k: v for k, v in opts.items()}
        url = URL.create(spec.driver, username=conn.username, password=password, host=host,
                         port=conn.port, database=conn.database, query=query)
        return EngineParams(url, {
            "connect_timeout": s.connect_timeout_seconds,
            # sesión sólo-lectura + timeout de sentencia aplicados por el servidor
            "options": f"-c statement_timeout={timeout_ms} -c default_transaction_read_only=on",
            # keepalives TCP: detecta servidores caídos/colgados a nivel de red
            "keepalives": 1, "keepalives_idle": 30, "keepalives_interval": 10, "keepalives_count": 3,
            "tcp_user_timeout": (s.statement_timeout_seconds + 10) * 1000,
        })

    if spec.key in ("mysql", "mariadb"):
        url = URL.create(spec.driver, username=conn.username, password=password, host=host,
                         port=conn.port, database=conn.database, query={"charset": "utf8mb4"})
        timeout_stmt = (f"SET SESSION max_statement_time={s.statement_timeout_seconds}" if spec.key == "mariadb"
                        else f"SET SESSION max_execution_time={timeout_ms}")
        args: dict[str, Any] = {
            "connect_timeout": s.connect_timeout_seconds,
            "read_timeout": s.statement_timeout_seconds + 5,
            "write_timeout": s.statement_timeout_seconds + 5,
            "init_command": "SET SESSION TRANSACTION READ ONLY",
            "local_infile": False,  # bloquea LOAD DATA LOCAL (exfiltración de archivos del cliente)
        }
        if opts.get("ssl") == "true":
            args["ssl"] = {"check_hostname": opts.get("ssl_verify", "true") == "true"}

        def _mysql_timeout(dbapi_conn: Any) -> None:
            with dbapi_conn.cursor() as cur:  # sin multi-statements: sentencias separadas
                cur.execute(timeout_stmt)

        return EngineParams(url, args, _mysql_timeout)

    if spec.key == "mssql":
        query = {
            "driver": opts.get("odbc_driver", "ODBC Driver 18 for SQL Server"),
            "Encrypt": opts.get("encrypt", "yes"),
            "TrustServerCertificate": opts.get("trust_server_certificate", "no"),
            "ApplicationIntent": opts.get("application_intent", "ReadOnly"),
        }
        url = URL.create(spec.driver, username=conn.username, password=password, host=host,
                         port=conn.port, database=conn.database, query=query)

        def _mssql_timeout(dbapi_conn: Any) -> None:
            dbapi_conn.timeout = s.statement_timeout_seconds  # timeout de consulta pyodbc

        return EngineParams(url, {"timeout": s.connect_timeout_seconds}, _mssql_timeout)

    if spec.key == "oracle":
        mode = opts.get("connect_mode", "service_name")
        if mode == "sid":
            url = URL.create(spec.driver, username=conn.username, password=password, host=host,
                             port=conn.port, database=conn.database)
        else:
            url = URL.create(spec.driver, username=conn.username, password=password, host=host,
                             port=conn.port, query={"service_name": conn.database})

        def _oracle_timeout(dbapi_conn: Any) -> None:
            dbapi_conn.call_timeout = timeout_ms

        return EngineParams(url, {"tcp_connect_timeout": float(s.connect_timeout_seconds)}, _oracle_timeout)

    raise Unprocessable("Motor no soportado")  # pragma: no cover


class EngineManager:
    """Caché de engines por conexión con invalidación cuando cambia la configuración."""

    def __init__(self) -> None:
        self._engines: dict[str, tuple[Engine, float]] = {}
        self._lock = threading.Lock()

    def _fingerprint(self, conn: DbConnection) -> float:
        return conn.updated_at.timestamp() if conn.updated_at else 0.0

    def get(self, conn: DbConnection) -> Engine:
        fp = self._fingerprint(conn)
        with self._lock:
            cached = self._engines.get(conn.id)
            if cached and cached[1] == fp:
                return cached[0]
            if cached:
                cached[0].dispose()
            engine = self._create(conn)
            self._engines[conn.id] = (engine, fp)
            return engine

    def _create(self, conn: DbConnection) -> Engine:
        s = get_settings()
        password = decrypt_secret(conn.password_enc, conn.id) if conn.password_enc else None
        params = build_engine_params(conn, password)
        kwargs: dict[str, Any] = {"connect_args": params.connect_args, "pool_pre_ping": True,
                                  "hide_parameters": True}  # no incluir valores en mensajes de error
        if params.creator:
            kwargs["creator"] = params.creator
        if conn.dialect != "sqlite":
            kwargs.update(pool_size=s.pool_size, max_overflow=s.pool_max_overflow,
                          pool_recycle=1800, pool_timeout=s.connect_timeout_seconds)
        engine = create_engine(params.url, **kwargs)
        if conn.host and conn.port:
            host, port = conn.host, conn.port

            @event.listens_for(engine, "do_connect")
            def _revalidate(_dialect, _rec, _cargs, _cparams):
                # Se ejecuta antes de cada nueva conexión física (incluye reconexiones del pool):
                # si el DNS ahora apunta a una red prohibida, la conexión se aborta.
                validate_target(host, port)
        if params.on_connect:
            hook = params.on_connect

            @event.listens_for(engine, "connect")
            def _on_connect(dbapi_conn, _record):  # pragma: no cover - depende del driver
                hook(dbapi_conn)
        return engine

    def invalidate(self, connection_id: str) -> None:
        with self._lock:
            cached = self._engines.pop(connection_id, None)
        if cached:
            cached[0].dispose()
        from app.connectors.introspection import metadata_cache
        metadata_cache.invalidate(connection_id)

    def dispose_all(self) -> None:
        with self._lock:
            for engine, _ in self._engines.values():
                engine.dispose()
            self._engines.clear()


engine_manager = EngineManager()

