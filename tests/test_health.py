"""Endpoints: GET /health/live, GET /health/ready"""


def test_live_ok_without_auth(client):
    r = client.get("/health/live")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"
    assert "version" in r.json()


def test_ready_checks_metadata_db(client):
    r = client.get("/health/ready")
    assert r.status_code == 200
    assert r.json()["checks"] == {"metadata_db": "ok"}


def test_health_does_not_leak_internal_info(client):
    body = client.get("/health/ready").text.lower()
    for word in ("sqlite", "password", "secret", "path"):
        assert word not in body
