"""Fixtures compartidas. Usa SQLite como BD interna y como BD destino de pruebas (modo read-only)."""
from __future__ import annotations

import base64
import os
import sqlite3
import tempfile
from pathlib import Path

import pytest

_TMP = Path(tempfile.mkdtemp(prefix="dbg-tests-"))
_TARGETS = _TMP / "targets"
_TARGETS.mkdir()

os.environ.update({
    "DBG_ENVIRONMENT": "test",
    "DBG_JWT_SECRET": "test-secret-0123456789-abcdefghijklmnopqrstuvwxyz",
    "DBG_ENCRYPTION_KEY": base64.urlsafe_b64encode(b"k" * 32).decode(),
    "DBG_TOKEN_PEPPER": "test-pepper-0123456789-abcdefghijklmnopqrstuvwxyz",
    "DBG_METADATA_DB_URL": f"sqlite:///{_TMP / 'meta.db'}",
    "DBG_ALLOW_SQLITE_TARGETS": "true",
    "DBG_SQLITE_TARGET_DIR": str(_TARGETS),
    "DBG_RATE_LIMIT_LOGIN_PER_MINUTE": "1000",
    "DBG_RATE_LIMIT_DEFAULT_PER_MINUTE": "10000",
    "DBG_RATE_LIMIT_QUERY_PER_MINUTE": "10000",
    "DBG_QUERY_MAX_LIMIT": "50",
    "DBG_LOG_LEVEL": "WARNING",
    "DBG_ALLOWED_HOSTS": '["testserver"]',
})

from argon2 import PasswordHasher  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.core import security  # noqa: E402

# Argon2 más barato en tests (la producción usa los parámetros de app/core/security.py)
security._ph = PasswordHasher(time_cost=1, memory_cost=1024, parallelism=1)

from app.connectors.introspection import metadata_cache  # noqa: E402
from app.connectors.registry import engine_manager  # noqa: E402
from app.core.config import get_settings  # noqa: E402
from app.core.rate_limit import concurrency, limiter  # noqa: E402
from app.core.security import hash_password  # noqa: E402
from app.db.models import Role, User  # noqa: E402
from app.db.session import Base, get_engine, session_factory  # noqa: E402
from app.main import app  # noqa: E402

PASSWORD = "S3gura!Clave-2026"
API = "/api/v1"


def _build_shop_db(path: Path) -> None:
    con = sqlite3.connect(path)
    con.executescript(
        """
        CREATE TABLE customers (id INTEGER PRIMARY KEY, name TEXT NOT NULL, country TEXT, email TEXT);
        CREATE TABLE products (id INTEGER PRIMARY KEY, sku TEXT, name TEXT, price NUMERIC(10,2));
        CREATE TABLE orders (
            id INTEGER PRIMARY KEY, customer_id INTEGER REFERENCES customers(id),
            status TEXT, total NUMERIC(10,2), created_at TEXT
        );
        CREATE TABLE secrets (id INTEGER PRIMARY KEY, token TEXT);
        CREATE VIEW v_customer_totals AS
            SELECT c.id AS customer_id, c.name, SUM(o.total) AS total
            FROM customers c JOIN orders o ON o.customer_id = c.id GROUP BY c.id, c.name;
        INSERT INTO customers VALUES (1,'Acme','EC','a@acme.ec'),(2,'Globex','PE','g@globex.pe'),
                                     (3,'Initech','EC',NULL),(4,'100% Real_Co','CO','r@real.co');
        INSERT INTO products VALUES (1,'SKU-1','Camarón',10.50),(2,'SKU-2','Tilapia',7.25);
        INSERT INTO orders VALUES (1,1,'PAID',100.00,'2026-01-10'),(2,1,'PAID',250.00,'2026-02-11'),
                                  (3,2,'PENDING',80.00,'2026-03-01'),(4,3,'PAID',40.00,'2026-03-05'),
                                  (5,2,'SHIPPED',500.00,'2026-04-01');
        INSERT INTO secrets VALUES (1,'top-secret');
        """
    )
    con.commit()
    con.close()


_build_shop_db(_TARGETS / "shop.db")


@pytest.fixture(scope="session")
def client():
    with TestClient(app, base_url="http://testserver") as c:
        yield c


@pytest.fixture(autouse=True)
def _clean_state(client):
    engine = get_engine()
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    limiter.reset()  # type: ignore[attr-defined]
    concurrency.reset()
    metadata_cache.clear()
    engine_manager.dispose_all()
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


# ------------------------------------------------------------------ helpers
def make_user(username: str, role: Role = Role.reader, password: str = PASSWORD, active: bool = True) -> User:
    with session_factory() as db:
        u = User(username=username, password_hash=hash_password(password), role=role.value, is_active=active)
        db.add(u)
        db.commit()
        db.refresh(u)
        return u


def login(client: TestClient, username: str, password: str = PASSWORD) -> dict:
    r = client.post(f"{API}/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return r.json()


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def admin(client):
    u = make_user("admin", Role.admin)
    return u, bearer(login(client, "admin")["access_token"])


@pytest.fixture
def analyst(client):
    u = make_user("analyst", Role.analyst)
    return u, bearer(login(client, "analyst")["access_token"])


@pytest.fixture
def analyst2(client):
    u = make_user("analyst2", Role.analyst)
    return u, bearer(login(client, "analyst2")["access_token"])


@pytest.fixture
def reader(client):
    u = make_user("reader", Role.reader)
    return u, bearer(login(client, "reader")["access_token"])


def create_sqlite_conn(client, headers, name="shop", **extra) -> dict:
    payload = {"name": name, "dialect": "sqlite", "database": "shop.db"} | extra
    r = client.post(f"{API}/connections", json=payload, headers=headers)
    assert r.status_code == 201, r.text
    return r.json()


@pytest.fixture
def shop(client, analyst):
    """Conexión SQLite 'shop' propiedad del analista."""
    return create_sqlite_conn(client, analyst[1])
