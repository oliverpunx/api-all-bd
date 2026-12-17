from __future__ import annotations

import ipaddress
from datetime import UTC, datetime

from fastapi import Request

from app.core.config import get_settings


def as_aware(dt: datetime | None) -> datetime | None:
    """SQLite devuelve datetimes 'naive'; los normalizamos a UTC."""
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def now() -> datetime:
    return datetime.now(UTC)


def client_ip(request: Request) -> str:
    s = get_settings()
    if s.trust_proxy_headers:
        # La entrada más a la izquierda la controla el cliente: se toma la añadida por el último
        # proxy de confianza, contando desde la derecha.
        hops = [h.strip() for h in request.headers.get("x-forwarded-for", "").split(",") if h.strip()]
        if len(hops) >= s.trusted_proxy_count:
            candidate = hops[-s.trusted_proxy_count]
            try:
                ipaddress.ip_address(candidate)
                return candidate
            except ValueError:
                pass
    return request.client.host if request.client else "unknown"
