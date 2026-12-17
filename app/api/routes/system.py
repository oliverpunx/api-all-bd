"""Salud del servicio y consulta de auditoría."""
from __future__ import annotations

from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Query
from fastapi.responses import JSONResponse
from sqlalchemy import func, select, text

from app import __version__
from app.api.deps import DbSession, Principal, require
from app.core.permissions import Perm
from app.db.models import AuditLog
from app.schemas.api import AuditOut, HealthOut, Page

health_router = APIRouter(prefix="/health", tags=["Salud"])
audit_router = APIRouter(prefix="/audit", tags=["Auditoría (admin)"])


@health_router.get("/live", response_model=HealthOut, summary="Liveness",
                   description="El proceso está vivo. Sin autenticación; no revela información interna.")
def live() -> HealthOut:
    return HealthOut(status="ok", version=__version__)


@health_router.get("/ready", response_model=HealthOut, summary="Readiness",
                   description="Verifica la BD interna de metadatos. Responde 503 si no está disponible.",
                   responses={503: {"description": "Servicio no listo"}})
def ready(db: DbSession):
    try:
        db.execute(text("SELECT 1"))
        return HealthOut(status="ok", version=__version__, checks={"metadata_db": "ok"})
    except Exception:  # noqa: BLE001 - cualquier fallo => no listo
        return JSONResponse(HealthOut(status="degraded", version=__version__,
                                      checks={"metadata_db": "unavailable"}).model_dump(), status_code=503)


@audit_router.get("", response_model=Page[AuditOut], summary="Consultar auditoría",
                  description="Eventos de seguridad (logins, cambios, consultas, denegaciones). Filtros opcionales.")
def list_audit(db: DbSession, _: Annotated[Principal, Depends(require(Perm.AUDIT_READ))],
               action: Annotated[str | None, Query(pattern=r"^[a-z_.]{1,64}$")] = None,
               actor_id: Annotated[str | None, Query(pattern=r"^[0-9a-f]{32}$")] = None,
               outcome: Annotated[str | None, Query(pattern=r"^(success|failure|denied)$")] = None,
               since: datetime | None = None, until: datetime | None = None,
               limit: Annotated[int, Query(ge=1, le=500)] = 100,
               offset: Annotated[int, Query(ge=0, le=1_000_000)] = 0) -> Page[AuditOut]:
    q = select(AuditLog)
    if action:
        q = q.where(AuditLog.action == action)
    if actor_id:
        q = q.where(AuditLog.actor_id == actor_id)
    if outcome:
        q = q.where(AuditLog.outcome == outcome)
    if since:
        q = q.where(AuditLog.ts >= since)
    if until:
        q = q.where(AuditLog.ts <= until)
    total = db.scalar(select(func.count()).select_from(q.subquery())) or 0
    rows = db.scalars(q.order_by(AuditLog.id.desc()).limit(limit).offset(offset)).all()
    return Page[AuditOut](items=[AuditOut.model_validate(r) for r in rows], total=total, limit=limit, offset=offset)
