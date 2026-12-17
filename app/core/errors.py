"""Manejo de errores uniforme en formato RFC 9457 (application/problem+json).

Nunca se exponen trazas, mensajes de drivers ni detalles internos (OWASP A05 / API8).
"""
from __future__ import annotations

import logging
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

logger = logging.getLogger("app.errors")

PROBLEM = "application/problem+json"


class APIError(Exception):
    status_code = 400
    code = "bad_request"
    title = "Solicitud inválida"

    def __init__(self, detail: str | None = None, *, extra: dict[str, Any] | None = None,
                 headers: dict[str, str] | None = None) -> None:
        super().__init__(detail or self.title)
        self.detail = detail or self.title
        self.extra = extra or {}
        self.headers = headers


class BadRequest(APIError):
    pass


class Unauthorized(APIError):
    status_code, code, title = 401, "unauthorized", "No autenticado"

    def __init__(self, detail: str | None = None, **kw: Any) -> None:
        kw.setdefault("headers", {"WWW-Authenticate": "Bearer"})
        super().__init__(detail, **kw)


class Forbidden(APIError):
    status_code, code, title = 403, "forbidden", "Acceso denegado"


class NotFound(APIError):
    status_code, code, title = 404, "not_found", "Recurso no encontrado"


class Conflict(APIError):
    status_code, code, title = 409, "conflict", "Conflicto"


class Unprocessable(APIError):
    status_code, code, title = 422, "validation_error", "Error de validación"


class TooManyRequests(APIError):
    status_code, code, title = 429, "rate_limited", "Demasiadas solicitudes"


class UpstreamError(APIError):
    status_code, code, title = 502, "upstream_error", "Error en la base de datos destino"


class UpstreamTimeout(APIError):
    status_code, code, title = 504, "upstream_timeout", "La base de datos destino no respondió a tiempo"


def _problem(request: Request, status: int, code: str, title: str, detail: str,
             extra: dict[str, Any] | None = None, headers: dict[str, str] | None = None) -> JSONResponse:
    body: dict[str, Any] = {
        "type": f"https://dbgateway/errors/{code}",
        "title": title,
        "status": status,
        "detail": detail,
        "code": code,
        "instance": request.url.path,
        "request_id": getattr(request.state, "request_id", None),
    }
    if extra:
        body.update(extra)
    return JSONResponse(body, status_code=status, media_type=PROBLEM, headers=headers)


def _clean_validation_errors(exc: RequestValidationError) -> list[dict[str, Any]]:
    # No se devuelve 'input' (podría reflejar datos sensibles, p.ej. contraseñas)
    return [
        {"loc": [str(x) for x in e.get("loc", ())], "msg": e.get("msg"), "type": e.get("type")}
        for e in exc.errors()
    ][:50]


def register_exception_handlers(app: FastAPI) -> None:
    @app.exception_handler(APIError)
    async def _api_error(request: Request, exc: APIError) -> JSONResponse:
        return _problem(request, exc.status_code, exc.code, exc.title, exc.detail, exc.extra, exc.headers)

    @app.exception_handler(RequestValidationError)
    async def _validation(request: Request, exc: RequestValidationError) -> JSONResponse:
        return _problem(request, 422, "validation_error", "Error de validación",
                        "La solicitud no cumple el esquema", {"errors": _clean_validation_errors(exc)})

    @app.exception_handler(StarletteHTTPException)
    async def _http(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        titles = {404: "Recurso no encontrado", 405: "Método no permitido", 401: "No autenticado",
                  403: "Acceso denegado", 413: "Cuerpo demasiado grande", 415: "Tipo de contenido no soportado"}
        detail = exc.detail if isinstance(exc.detail, str) else titles.get(exc.status_code, "Error")
        return _problem(request, exc.status_code, f"http_{exc.status_code}",
                        titles.get(exc.status_code, "Error"), detail, headers=getattr(exc, "headers", None))

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception) -> JSONResponse:
        logger.exception("Error no controlado", extra={"request_id": getattr(request.state, "request_id", None)})
        return _problem(request, 500, "internal_error", "Error interno",
                        "Ocurrió un error inesperado. Use request_id para soporte.")
