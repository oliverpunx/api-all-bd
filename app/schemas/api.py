"""Esquemas de entrada/salida. Entradas con extra='forbid' (anti mass-assignment, OWASP API3);
salidas explícitas que jamás incluyen hashes ni secretos."""
from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any, Generic, Literal, TypeVar

from pydantic import BaseModel, ConfigDict, EmailStr, Field, SecretStr, StringConstraints, field_validator

from app.core.permissions import API_KEY_ALLOWED_SCOPES, Perm
from app.db.models import Role

T = TypeVar("T")

Username = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_.\-]{3,64}$")]
Name = Annotated[str, StringConstraints(pattern=r"^[\w .\-]+$", max_length=100, strip_whitespace=True)]
DbIdent = Annotated[str, StringConstraints(pattern=r"^[^\W\d][\w$#]*$", max_length=128)]
ObjectPattern = Annotated[str, StringConstraints(pattern=r"^([^\W\d][\w$#]*\.)?([^\W\d][\w$#]*|\*)$", max_length=257)]


class In(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Out(BaseModel):
    model_config = ConfigDict(from_attributes=True)


# ------------------------------------------------------------------ auth
class LoginRequest(In):
    username: Username
    password: SecretStr = Field(min_length=1, max_length=128)


class RefreshRequest(In):
    refresh_token: SecretStr = Field(min_length=20, max_length=200)


class TokenResponse(BaseModel):
    access_token: str
    token_type: Literal["bearer"] = "bearer"  # noqa: S105
    expires_in: int
    refresh_token: str
    refresh_expires_in: int


class ChangePasswordRequest(In):
    current_password: SecretStr = Field(max_length=128)
    new_password: SecretStr = Field(max_length=128)


# ------------------------------------------------------------------ users
class UserOut(Out):
    id: str
    username: str
    email: str | None
    role: Role
    is_active: bool
    created_at: datetime


class MeOut(UserOut):
    permissions: list[str]
    auth_type: str


class UserCreate(In):
    username: Username
    email: EmailStr | None = None
    password: SecretStr = Field(max_length=128)
    role: Role = Role.reader


class UserUpdate(In):
    email: EmailStr | None = None
    role: Role | None = None
    is_active: bool | None = None
    password: SecretStr | None = Field(None, max_length=128)


# ------------------------------------------------------------------ api keys
class ApiKeyCreate(In):
    name: Name
    scopes: list[Perm] = Field(min_length=1)
    expires_in_days: int | None = Field(90, ge=1, le=365)

    @field_validator("scopes")
    @classmethod
    def _scopes(cls, v: list[Perm]) -> list[Perm]:
        bad = [s.value for s in v if s not in API_KEY_ALLOWED_SCOPES]
        if bad:
            raise ValueError(f"Scopes no permitidos para API keys: {bad}")
        return sorted(set(v))


class ApiKeyOut(Out):
    id: str
    name: str
    prefix: str
    scopes: list[str]
    expires_at: datetime | None
    revoked_at: datetime | None
    last_used_at: datetime | None
    created_at: datetime


class ApiKeyCreated(ApiKeyOut):
    api_key: str = Field(description="Se muestra UNA sola vez. Guárdela en un gestor de secretos.")


# ------------------------------------------------------------------ connections
class ConnectionBase(In):
    description: Annotated[str, StringConstraints(max_length=500)] | None = None
    host: Annotated[str, StringConstraints(max_length=253)] | None = None
    port: int | None = Field(None, ge=1, le=65535)
    database: Annotated[str, StringConstraints(pattern=r"^[\w.\-$#]+$", max_length=255)] | None = None
    username: Annotated[str, StringConstraints(pattern=r"^[\w.\-@$#\\]+$", max_length=128)] | None = None
    password: SecretStr | None = Field(None, max_length=512)
    options: dict[str, str | bool] | None = Field(None, max_length=10)
    default_schema: DbIdent | None = None
    allowed_objects: list[ObjectPattern] | None = Field(
        None, max_length=500,
        description="Allowlist de objetos consultables: 'tabla', 'esquema.tabla' o 'esquema.*'. null = todos",
    )


class ConnectionCreate(ConnectionBase):
    name: Name
    dialect: Literal["postgresql", "mysql", "mariadb", "mssql", "oracle", "sqlite"]
    database: Annotated[str, StringConstraints(pattern=r"^[\w.\-$#]+$", max_length=255)]


class ConnectionUpdate(ConnectionBase):
    name: Name | None = None


class ConnectionOut(Out):
    id: str
    name: str
    description: str | None
    dialect: str
    host: str | None
    port: int | None
    database: str
    username: str | None
    has_password: bool
    options: dict[str, Any]
    default_schema: str | None
    allowed_objects: list[str] | None
    owner_id: str
    created_at: datetime
    updated_at: datetime


class ConnectionTestResult(BaseModel):
    ok: bool
    latency_ms: float | None = None
    server_version: str | None = None


class DialectOut(BaseModel):
    key: str
    label: str
    default_port: int | None
    options: dict[str, list[str] | str]


class GrantCreate(In):
    user_id: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{32}$")]


class GrantOut(Out):
    id: str
    connection_id: str
    user_id: str
    created_at: datetime


# ------------------------------------------------------------------ metadata
class DbObjectOut(BaseModel):
    schema_: str | None = Field(None, alias="schema", serialization_alias="schema")
    name: str
    type: Literal["table", "view"]
    model_config = ConfigDict(populate_by_name=True)


class ColumnOut(BaseModel):
    name: str
    type: str
    nullable: bool
    primary_key: bool


class ForeignKeyOut(BaseModel):
    columns: list[str]
    references: str | None
    referred_columns: list[str]


class DbObjectDetail(BaseModel):
    schema_: str | None = Field(None, alias="schema", serialization_alias="schema")
    name: str
    columns: list[ColumnOut]
    foreign_keys: list[ForeignKeyOut]
    model_config = ConfigDict(populate_by_name=True)


# ------------------------------------------------------------------ audit / common
class AuditOut(Out):
    id: int
    ts: datetime
    actor_id: str | None
    actor_type: str
    action: str
    resource: str | None
    outcome: str
    ip: str | None
    request_id: str | None
    details: dict[str, Any]


class Page(BaseModel, Generic[T]):
    items: list[T]
    total: int
    limit: int
    offset: int


class Message(BaseModel):
    detail: str


class HealthOut(BaseModel):
    status: Literal["ok", "degraded"]
    version: str
    checks: dict[str, str] | None = None
