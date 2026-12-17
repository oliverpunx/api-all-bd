"""Primitivas criptográficas: hashing de contraseñas, JWT, tokens opacos y cifrado en reposo.

OWASP ASVS V2/V3/V6: Argon2id, JWT con claims estrictos, comparación en tiempo constante,
AES-256-GCM autenticado para secretos almacenados.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.core.config import get_settings

# Parámetros Argon2id según recomendación OWASP (m=19MiB, t=2, p=1 mínimo; usamos algo más)
_ph = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2, hash_len=32, salt_len=16)
# Hash ficticio para igualar tiempos cuando el usuario no existe (evita enumeración por timing)
_DUMMY_HASH = _ph.hash(secrets.token_urlsafe(32))


# ---------------------------------------------------------------- contraseñas
def hash_password(password: str) -> str:
    return _ph.hash(password)


def verify_password(password: str, hashed: str | None) -> bool:
    try:
        return _ph.verify(hashed or _DUMMY_HASH, password) and hashed is not None
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def password_needs_rehash(hashed: str) -> bool:
    return _ph.check_needs_rehash(hashed)


_COMMON = {"password", "123456", "qwerty", "admin", "letmein", "welcome", "changeme"}


def validate_password_policy(password: str, username: str | None = None) -> list[str]:
    """Política alineada con NIST 800-63B / ASVS 2.1: longitud > complejidad arbitraria."""
    s = get_settings()
    errors: list[str] = []
    if len(password) < s.password_min_length:
        errors.append(f"La contraseña debe tener al menos {s.password_min_length} caracteres")
    if len(password) > 128:
        errors.append("La contraseña no puede exceder 128 caracteres")
    classes = sum(bool(re.search(p, password)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))
    if classes < 3:
        errors.append("Use al menos 3 de: minúsculas, mayúsculas, dígitos, símbolos")
    low = password.lower()
    if any(c in low for c in _COMMON):
        errors.append("La contraseña contiene una palabra demasiado común")
    if username and username.lower() in low:
        errors.append("La contraseña no puede contener el nombre de usuario")
    return errors


# ---------------------------------------------------------------- JWT
class TokenError(Exception):
    pass


def create_access_token(subject: str, role: str, extra: dict[str, Any] | None = None) -> tuple[str, int]:
    s = get_settings()
    now = datetime.now(UTC)
    ttl = s.access_token_ttl_seconds
    payload = {
        "sub": subject,
        "role": role,
        "type": "access",
        "iss": s.jwt_issuer,
        "aud": s.jwt_audience,
        "iat": int(now.timestamp()),
        "nbf": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=ttl)).timestamp()),
        "jti": uuid.uuid4().hex,
    }
    if extra:
        payload.update(extra)
    token = jwt.encode(payload, s.jwt_secret.get_secret_value(), algorithm=s.jwt_algorithm)
    return token, ttl


def decode_access_token(token: str) -> dict[str, Any]:
    s = get_settings()
    try:
        payload = jwt.decode(
            token,
            s.jwt_secret.get_secret_value(),
            algorithms=[s.jwt_algorithm],  # lista fija: impide 'alg: none' y confusión de algoritmo
            audience=s.jwt_audience,
            issuer=s.jwt_issuer,
            options={"require": ["exp", "iat", "nbf", "sub", "jti", "iss", "aud"]},
            leeway=5,
        )
    except jwt.PyJWTError as exc:
        raise TokenError("Token inválido") from exc
    if payload.get("type") != "access":
        raise TokenError("Tipo de token inválido")
    return payload


# ---------------------------------------------------------------- tokens opacos
def keyed_hash(value: str) -> str:
    """HMAC-SHA256 con pepper: para tokens de alta entropía (API keys, refresh)."""
    pepper = get_settings().token_pepper.get_secret_value().encode()
    return hmac.new(pepper, value.encode(), hashlib.sha256).hexdigest()


def constant_time_equals(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


def generate_refresh_token() -> str:
    return secrets.token_urlsafe(48)


API_KEY_PREFIX = "dbg"


def generate_api_key() -> tuple[str, str, str]:
    """Devuelve (clave_completa, prefijo_publico, hash). La clave completa sólo se muestra una vez."""
    public = secrets.token_hex(6)
    secret = secrets.token_urlsafe(32)
    full = f"{API_KEY_PREFIX}_{public}_{secret}"
    return full, public, keyed_hash(full)


_API_KEY_RE = re.compile(rf"^{API_KEY_PREFIX}_([0-9a-f]{{12}})_([A-Za-z0-9_-]{{43}})$")


def parse_api_key(value: str) -> str | None:
    m = _API_KEY_RE.match(value or "")
    return m.group(1) if m else None


# ---------------------------------------------------------------- cifrado en reposo
def _aes() -> AESGCM:
    key = base64.urlsafe_b64decode(get_settings().encryption_key.get_secret_value())
    return AESGCM(key)


def encrypt_secret(plaintext: str, associated_data: str = "") -> str:
    nonce = os.urandom(12)
    ct = _aes().encrypt(nonce, plaintext.encode(), associated_data.encode())
    return "v1:" + base64.urlsafe_b64encode(nonce + ct).decode()


def decrypt_secret(token: str, associated_data: str = "") -> str:
    if not token.startswith("v1:"):
        raise ValueError("Formato de secreto cifrado desconocido")
    raw = base64.urlsafe_b64decode(token[3:])
    return _aes().decrypt(raw[:12], raw[12:], associated_data.encode()).decode()
