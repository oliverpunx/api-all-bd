"""Registro de auditoría persistente (OWASP A09: fallas de registro y monitoreo).

Los eventos de una petición se acumulan en `request.state` y se persisten en una sesión propia
cuando la petición termina (ver SecurityMiddleware). Así:
  * el evento persiste aunque la transacción principal haga rollback (p. ej. un login fallido);
  * no compite por bloqueos con la transacción de negocio.
"""
from __future__ import annotations

import logging
from typing import Any

from fastapi import Request

from app.core.logging import redact
from app.core.utils import client_ip, now
from app.db.models import AuditLog
from app.db.session import session_factory

logger = logging.getLogger("app.audit")


def audit(request: Request | None, action: str, outcome: str, *, actor_id: str | None = None,
          actor_type: str = "anonymous", resource: str | None = None,
          details: dict[str, Any] | None = None) -> None:
    event = {
        "ts": now(),
        "actor_id": actor_id,
        "actor_type": actor_type,
        "action": action,
        "resource": resource,
        "outcome": outcome,
        "ip": client_ip(request) if request else None,
        "request_id": getattr(request.state, "request_id", None) if request else None,
        "details": redact(details or {}),
    }
    logger.info("audit", extra={"action": action, "outcome": outcome, "actor_id": actor_id, "resource": resource})
    if request is not None:
        events = request.scope.setdefault("state", {}).setdefault("audit_events", [])
        events.append(event)
    else:
        persist_events([event])


def persist_events(events: list[dict[str, Any]]) -> None:
    if not events:
        return
    try:
        with session_factory() as db:
            db.add_all([AuditLog(**e) for e in events])
            db.commit()
    except Exception:  # la auditoría nunca debe tumbar la petición, pero sí quedar registrada en logs
        logger.exception("No se pudieron persistir eventos de auditoría", extra={"count": len(events)})
