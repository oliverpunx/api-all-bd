"""Controles transversales: cabeceras OWASP, límites de cuerpo, tipo de contenido, hosts, errores."""
import pytest

from tests.conftest import API


def test_security_headers_present(client):
    r = client.get("/health/live")
    h = {k.lower(): v for k, v in r.headers.items()}
    assert h["x-content-type-options"] == "nosniff"
    assert h["x-frame-options"] == "DENY"
    assert h["referrer-policy"] == "no-referrer"
    assert "default-src 'none'" in h["content-security-policy"]
    assert h["cache-control"] == "no-store"
    assert h["cross-origin-opener-policy"] == "same-origin"
    assert "server" not in h and "x-powered-by" not in h


def test_request_id_generated_and_propagated(client):
    r = client.get("/health/live")
    assert len(r.headers["x-request-id"]) == 32
    r = client.get("/health/live", headers={"X-Request-ID": "trace-12345678"})
    assert r.headers["x-request-id"] == "trace-12345678"


def test_malicious_request_id_replaced(client):
    r = client.get("/health/live", headers={"X-Request-ID": "x<script>alert(1)</script>"})
    assert "<" not in r.headers["x-request-id"]


def test_body_too_large_413(client, admin):
    big = '{"username":"' + "a" * 2_000_000 + '","password":"x"}'
    r = client.post(f"{API}/auth/login", content=big, headers={"Content-Type": "application/json"})
    assert r.status_code == 413
    assert r.headers["content-type"].startswith("application/problem+json")


def test_chunked_body_too_large_413(client):
    def gen():
        yield b'{"username":"'
        for _ in range(40):
            yield b"a" * 65536
        yield b'","password":"x"}'
    r = client.post(f"{API}/auth/login", content=gen(), headers={"Content-Type": "application/json"})
    assert r.status_code == 413


@pytest.mark.parametrize("ctype", ["text/plain", "application/x-www-form-urlencoded", "application/xml"])
def test_non_json_content_type_415(client, ctype):
    r = client.post(f"{API}/auth/login", content=b"username=a&password=b", headers={"Content-Type": ctype})
    assert r.status_code == 415


def test_malformed_json_422(client):
    r = client.post(f"{API}/auth/login", content=b"{bad json", headers={"Content-Type": "application/json"})
    assert r.status_code == 422


def test_untrusted_host_header_rejected(client):
    r = client.get("/health/live", headers={"Host": "evil.com"})
    assert r.status_code == 400


def test_unknown_route_problem_json(client):
    r = client.get(f"{API}/nope")
    assert r.status_code == 404
    body = r.json()
    assert body["status"] == 404 and "request_id" in body and body["type"].startswith("https://")


def test_method_not_allowed(client):
    assert client.put("/health/live").status_code == 405


def test_unhandled_exception_hides_details(client, analyst, shop, monkeypatch):
    import app.query.executor as ex

    def boom(*a, **k):
        raise RuntimeError("detalle interno: /etc/secret password=abc")
    monkeypatch.setattr(ex, "execute", boom)
    from fastapi.testclient import TestClient

    from app.main import app
    with TestClient(app, raise_server_exceptions=False) as c:
        r = c.post(f"{API}/connections/{shop['id']}/query", json={"source": {"table": "customers"}},
                   headers=analyst[1])
    assert r.status_code == 500
    assert "detalle interno" not in r.text and "password" not in r.text
    assert r.json()["request_id"]


def test_openapi_docs_available_in_non_production(client):
    r = client.get("/openapi.json")
    assert r.status_code == 200
    spec = r.json()
    assert "bearerAuth" in str(spec) or "HTTPBearer" in str(spec)
    assert "APIKeyHeader" in str(spec)
    # Cada operación documentada tiene summary
    for path, ops in spec["paths"].items():
        for method, op in ops.items():
            assert op.get("summary"), f"{method} {path} sin summary"


def test_docs_disabled_in_production(monkeypatch):
    from app.core.config import get_settings
    from app.main import create_app
    monkeypatch.setenv("DBG_ENVIRONMENT", "production")
    monkeypatch.setenv("DBG_ALLOW_SQLITE_TARGETS", "false")
    get_settings.cache_clear()
    from fastapi.testclient import TestClient
    prod = create_app()
    c = TestClient(prod)
    assert c.get("/docs").status_code == 404
    assert c.get("/openapi.json").status_code == 404
    h = {k.lower() for k in c.get("/health/live").headers}
    assert "strict-transport-security" in h


def test_log_redaction():
    from app.core.logging import redact
    msg = "Bearer abc.def.ghi and dbg_0123456789ab_zzz\nFAKE"
    out = redact({"password": "x", "nested": {"api_key": "y"}, "msg": msg})
    assert out["password"] == "***" and out["nested"]["api_key"] == "***"
    assert "abc.def" not in out["msg"] and "zzz" not in out["msg"] and "\n" not in out["msg"]
