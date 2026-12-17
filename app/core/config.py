"""Configuración centralizada (12-factor). Todos los secretos llegan por variables de entorno."""
from __future__ import annotations

import base64
from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_prefix="DBG_", extra="ignore")

    # --- General ---
    app_name: str = "DB Gateway API"
    environment: Literal["development", "test", "production"] = "development"
    api_prefix: str = "/api/v1"
    docs_enabled: bool = True
    docs_in_production: bool = False  # en producción /docs está deshabilitado salvo override explícito
    log_level: str = "INFO"

    # --- BD interna (metadatos: usuarios, conexiones, auditoría) ---
    metadata_db_url: str = "sqlite:///./data/gateway.db"

    # --- Secretos ---
    jwt_secret: SecretStr = Field(..., description="Clave HMAC >= 32 bytes")
    jwt_algorithm: Literal["HS256", "HS384", "HS512"] = "HS256"
    jwt_issuer: str = "dbgateway"
    jwt_audience: str = "dbgateway-clients"
    access_token_ttl_seconds: int = Field(900, ge=60, le=3600)
    refresh_token_ttl_seconds: int = Field(60 * 60 * 24 * 7, ge=3600, le=60 * 60 * 24 * 30)
    # Clave AES-256 (32 bytes en base64 urlsafe) para cifrar credenciales de BD en reposo
    encryption_key: SecretStr = Field(...)
    # Pepper para HMAC de API keys / refresh tokens
    token_pepper: SecretStr = Field(...)

    # --- Política de autenticación ---
    password_min_length: int = 12
    max_failed_logins: int = 5
    lockout_seconds: int = 900

    # --- Red / HTTP ---
    allowed_hosts: list[str] = ["localhost", "127.0.0.1"]
    cors_origins: list[str] = []
    max_body_bytes: int = 1_048_576  # 1 MiB
    force_https: bool = False
    trust_proxy_headers: bool = False
    trusted_proxy_count: int = Field(1, ge=1, le=5)  # nº de proxies de confianza delante de la API

    # --- Rate limiting ---
    rate_limit_login_per_minute: int = 5
    rate_limit_default_per_minute: int = 120
    rate_limit_query_per_minute: int = 60

    # --- Conexiones destino ---
    allow_sqlite_targets: bool = False  # sólo desarrollo/test
    sqlite_target_dir: str = "./data/sqlite_targets"
    allow_private_networks: bool = True  # BDs corporativas suelen estar en red privada
    allow_loopback: bool = False
    db_host_allowlist: list[str] = []  # CIDRs u hostnames; si no está vacío, es exclusivo
    connect_timeout_seconds: int = Field(10, ge=1, le=60)
    statement_timeout_seconds: int = Field(30, ge=1, le=600)
    pool_size: int = Field(5, ge=1, le=50)
    pool_max_overflow: int = Field(5, ge=0, le=50)
    metadata_cache_ttl_seconds: int = 300

    # --- Límites de consulta ---
    query_default_limit: int = 100
    query_max_limit: int = 5000
    query_max_joins: int = 8
    query_max_conditions: int = 50
    query_max_select: int = 100
    query_max_in_values: int = 500
    query_max_filter_depth: int = 5
    query_max_response_bytes: int = 10 * 1024 * 1024  # corta el resultado (truncated=true) al superarlo
    query_max_concurrent_per_user: int = 4
    query_max_concurrent_global: int = 20  # < hilos del threadpool: el login nunca queda sin hilos

    @field_validator("jwt_secret")
    @classmethod
    def _jwt_secret_strength(cls, v: SecretStr) -> SecretStr:
        if len(v.get_secret_value().encode()) < 32:
            raise ValueError("DBG_JWT_SECRET debe tener al menos 32 bytes")
        return v

    @field_validator("encryption_key")
    @classmethod
    def _enc_key(cls, v: SecretStr) -> SecretStr:
        try:
            raw = base64.urlsafe_b64decode(v.get_secret_value())
        except Exception as exc:  # pragma: no cover
            raise ValueError("DBG_ENCRYPTION_KEY debe ser base64 urlsafe") from exc
        if len(raw) != 32:
            raise ValueError("DBG_ENCRYPTION_KEY debe decodificar a 32 bytes (AES-256)")
        return v

    @field_validator("token_pepper")
    @classmethod
    def _pepper(cls, v: SecretStr) -> SecretStr:
        if len(v.get_secret_value()) < 32:
            raise ValueError("DBG_TOKEN_PEPPER debe tener al menos 32 caracteres")
        return v

    @model_validator(mode="after")
    def _production_hardening(self) -> Settings:
        if self.environment == "production":
            if self.allow_sqlite_targets:
                raise ValueError("allow_sqlite_targets no está permitido en producción")
            if "*" in self.allowed_hosts or "*" in self.cors_origins:
                raise ValueError("Comodines en allowed_hosts/cors_origins no permitidos en producción")
        return self

    @property
    def is_production(self) -> bool:
        return self.environment == "production"


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
