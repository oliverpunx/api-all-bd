"""Modelo RBAC + scopes (OWASP API5: Broken Function Level Authorization)."""
from __future__ import annotations

from enum import StrEnum

from app.db.models import Role


class Perm(StrEnum):
    USERS_MANAGE = "users:manage"
    CONNECTIONS_MANAGE_ALL = "connections:manage_all"
    CONNECTIONS_CREATE = "connections:create"
    CONNECTIONS_READ = "connections:read"
    METADATA_READ = "metadata:read"
    QUERY_EXECUTE = "query:execute"
    AUDIT_READ = "audit:read"
    API_KEYS_MANAGE = "api_keys:manage"


ROLE_PERMISSIONS: dict[str, frozenset[Perm]] = {
    Role.admin.value: frozenset(Perm),
    Role.analyst.value: frozenset({
        Perm.CONNECTIONS_CREATE, Perm.CONNECTIONS_READ, Perm.METADATA_READ,
        Perm.QUERY_EXECUTE, Perm.API_KEYS_MANAGE,
    }),
    Role.reader.value: frozenset({
        Perm.CONNECTIONS_READ, Perm.METADATA_READ, Perm.QUERY_EXECUTE, Perm.API_KEYS_MANAGE,
    }),
}

# Las API keys sólo pueden portar permisos de lectura/consulta (mínimo privilegio).
API_KEY_ALLOWED_SCOPES: frozenset[Perm] = frozenset({
    Perm.CONNECTIONS_READ, Perm.METADATA_READ, Perm.QUERY_EXECUTE,
})


def permissions_for_role(role: str) -> frozenset[Perm]:
    return ROLE_PERMISSIONS.get(role, frozenset())
