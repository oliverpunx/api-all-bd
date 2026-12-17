"""Construcción de parámetros de conexión por motor, timeouts, sólo-lectura y validación de red."""
import pytest

from app.connectors import network
from app.connectors.registry import build_engine_params
from app.core.config import get_settings
from app.core.errors import Unprocessable
from app.db.models import DbConnection

PWD = "p@ss:w/rd?#&=%"


def conn(dialect, port, **kw):
    return DbConnection(id="a" * 32, dialect=dialect, host="10.0.0.5", port=port, database="erp",
                        username="ro_user", options=kw.pop("options", {}), **kw)


def test_postgres_params():
    p = build_engine_params(conn("postgresql", 5432, options={"sslmode": "verify-full"}), PWD)
    assert p.url.drivername == "postgresql+psycopg"
    assert p.url.password == PWD  # escapado por URL.create, nunca concatenado
    assert p.url.query["sslmode"] == "verify-full"
    assert "default_transaction_read_only=on" in p.connect_args["options"]
    assert "statement_timeout=" in p.connect_args["options"]
    assert p.connect_args["connect_timeout"] == get_settings().connect_timeout_seconds


def test_password_special_chars_do_not_alter_url():
    p = build_engine_params(conn("postgresql", 5432), "x@evil.com:1/db?sslmode=disable")
    assert p.url.host == "10.0.0.5" and p.url.database == "erp" and "sslmode" not in p.url.query


@pytest.mark.parametrize("dialect,stmt", [("mysql", "max_execution_time"), ("mariadb", "max_statement_time")])
def test_mysql_family_params(dialect, stmt):
    p = build_engine_params(conn(dialect, 3306, options={"ssl": "true"}), PWD)
    assert p.url.drivername == f"{dialect}+pymysql"
    assert p.connect_args["init_command"] == "SET SESSION TRANSACTION READ ONLY"
    assert p.connect_args["local_infile"] is False
    assert "client_flag" not in p.connect_args  # sin MULTI_STATEMENTS
    assert p.connect_args["ssl"] == {"check_hostname": True}

    executed = []

    class Cur:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def execute(self, sql): executed.append(sql)

    class Conn:
        def cursor(self): return Cur()

    p.on_connect(Conn())
    assert stmt in executed[0]


def test_mssql_params():
    p = build_engine_params(conn("mssql", 1433), PWD)
    q = p.url.query
    assert p.url.drivername == "mssql+pyodbc"
    assert q["Encrypt"] == "yes" and q["TrustServerCertificate"] == "no" and q["ApplicationIntent"] == "ReadOnly"

    class C:
        timeout = 0
    c = C()
    p.on_connect(c)
    assert c.timeout == get_settings().statement_timeout_seconds


@pytest.mark.parametrize("mode", ["service_name", "sid"])
def test_oracle_params(mode):
    p = build_engine_params(conn("oracle", 1521, options={"connect_mode": mode}), PWD)
    assert p.url.drivername == "oracle+oracledb"
    if mode == "service_name":
        assert p.url.query["service_name"] == "erp"
    else:
        assert p.url.database == "erp"

    class C:
        call_timeout = 0
    c = C()
    p.on_connect(c)
    assert c.call_timeout == get_settings().statement_timeout_seconds * 1000


def test_sqlite_disabled_in_production_like_config(monkeypatch):
    monkeypatch.setenv("DBG_ALLOW_SQLITE_TARGETS", "false")
    get_settings.cache_clear()
    with pytest.raises(Unprocessable):
        build_engine_params(DbConnection(id="a" * 32, dialect="sqlite", database="shop.db"), None)


def test_production_rejects_sqlite_targets(monkeypatch):
    from pydantic import ValidationError

    from app.core.config import Settings
    monkeypatch.setenv("DBG_ENVIRONMENT", "production")
    with pytest.raises(ValidationError):
        Settings()


@pytest.mark.parametrize("env,value", [
    ("DBG_JWT_SECRET", "corto"),
    ("DBG_ENCRYPTION_KEY", "bm8tMzItYnl0ZXM="),
    ("DBG_TOKEN_PEPPER", "corto"),
])
def test_weak_secrets_rejected_at_startup(monkeypatch, env, value):
    from pydantic import ValidationError

    from app.core.config import Settings
    monkeypatch.setenv(env, value)
    with pytest.raises(ValidationError):
        Settings()


# ------------------------------------------------------------------ red
@pytest.mark.parametrize("host", ["10.1.2.3", "192.168.1.10", "8.8.8.8", "db.example.com"])
def test_allowed_targets(host, monkeypatch):
    monkeypatch.setattr(network.socket, "getaddrinfo",
                        lambda *a, **k: [(2, 1, 6, "", ("93.184.216.34", 0))])
    assert network.validate_target(host, 5432)


def test_dns_resolving_to_metadata_ip_blocked(monkeypatch):
    """Un hostname público que resuelve a 169.254.169.254 (DNS rebinding) se bloquea."""
    monkeypatch.setattr(network.socket, "getaddrinfo",
                        lambda *a, **k: [(2, 1, 6, "", ("169.254.169.254", 0))])
    with pytest.raises(Unprocessable):
        network.validate_target("evil.example.com", 5432)


def test_ipv4_mapped_ipv6_loopback_blocked():
    with pytest.raises(Unprocessable):
        network.validate_target("::ffff:127.0.0.1", 5432)


def test_invalid_port():
    with pytest.raises(Unprocessable):
        network.validate_target("10.0.0.1", 70000)


def test_dns_rebinding_blocked_at_connect_time(monkeypatch):
    """El host se revalida en cada conexión física nueva: si el DNS cambia a una IP prohibida, se aborta."""
    from app.connectors.registry import engine_manager
    c = conn("postgresql", 5432)
    c.host = "db.example.com"
    monkeypatch.setattr(network.socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("93.184.216.34", 0))])
    engine = engine_manager._create(c)  # creación válida (IP pública)
    monkeypatch.setattr(network.socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("169.254.169.254", 0))])
    with pytest.raises(Unprocessable):
        engine.connect()
    engine.dispose()


def test_postgres_has_tcp_keepalives():
    p = build_engine_params(conn("postgresql", 5432), PWD)
    assert p.connect_args["keepalives"] == 1 and p.connect_args["tcp_user_timeout"] > 0


@pytest.mark.parametrize("trusted,xff,expected", [
    (False, "1.2.3.4", "testclient"),
    (True, "6.6.6.6, 10.0.0.9", "10.0.0.9"),          # se ignora la IP inyectada por el cliente
    (True, "basura", "testclient"),
])
def test_client_ip_from_proxy_headers(monkeypatch, trusted, xff, expected):
    from starlette.requests import Request

    from app.core.utils import client_ip
    monkeypatch.setenv("DBG_TRUST_PROXY_HEADERS", str(trusted).lower())
    get_settings.cache_clear()
    req = Request({"type": "http", "headers": [(b"x-forwarded-for", xff.encode())], "client": ("testclient", 1)})
    assert client_ip(req) == expected
