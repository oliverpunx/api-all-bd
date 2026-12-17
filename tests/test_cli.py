"""CLI administrativa: generate-secrets y create-admin."""
from app import cli
from app.core.config import Settings
from tests.conftest import login


def test_generate_secrets_are_valid(capsys, monkeypatch):
    cli.main(["generate-secrets"])
    out = dict(line.split("=", 1) for line in capsys.readouterr().out.strip().splitlines())
    for k, v in out.items():
        monkeypatch.setenv(k, v)
    Settings()  # los secretos generados pasan las validaciones de fortaleza


def test_create_admin(client, monkeypatch):
    monkeypatch.setenv("DBG_ADMIN_PASSWORD", "Fuerte!Clave-Segura-1")
    assert cli.main(["create-admin", "--username", "root"]) == 0
    assert cli.main(["create-admin", "--username", "root"]) == 1  # duplicado
    login(client, "root", "Fuerte!Clave-Segura-1")


def test_create_admin_weak_password(monkeypatch):
    monkeypatch.setenv("DBG_ADMIN_PASSWORD", "123")
    assert cli.main(["create-admin", "--username", "root2"]) == 1
