"""CLI administrativa.

    python -m app.cli create-admin --username admin
    python -m app.cli generate-secrets
"""
from __future__ import annotations

import argparse
import base64
import getpass
import os
import secrets
import sys


def generate_secrets() -> None:
    print(f"DBG_JWT_SECRET={secrets.token_urlsafe(48)}")
    print(f"DBG_ENCRYPTION_KEY={base64.urlsafe_b64encode(os.urandom(32)).decode()}")
    print(f"DBG_TOKEN_PEPPER={secrets.token_urlsafe(48)}")


def create_admin(username: str, email: str | None) -> int:
    from sqlalchemy import select

    from app.core.security import hash_password, validate_password_policy
    from app.db.models import Role, User
    from app.db.session import init_db, session_factory

    init_db()
    password = os.environ.get("DBG_ADMIN_PASSWORD") or getpass.getpass("Contraseña: ")
    if not os.environ.get("DBG_ADMIN_PASSWORD") and getpass.getpass("Repita la contraseña: ") != password:
        print("Las contraseñas no coinciden", file=sys.stderr)
        return 1
    errors = validate_password_policy(password, username)
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    with session_factory() as db:
        if db.scalar(select(User).where(User.username == username)):
            print("El usuario ya existe", file=sys.stderr)
            return 1
        db.add(User(username=username, email=email, password_hash=hash_password(password), role=Role.admin.value))
        db.commit()
    print(f"Administrador '{username}' creado")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="dbgateway")
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("create-admin", help="Crea un usuario administrador")
    a.add_argument("--username", required=True)
    a.add_argument("--email")
    sub.add_parser("generate-secrets", help="Genera secretos para el archivo .env")
    args = p.parse_args(argv)
    if args.cmd == "generate-secrets":
        generate_secrets()
        return 0
    return create_admin(args.username, args.email)


if __name__ == "__main__":
    raise SystemExit(main())
