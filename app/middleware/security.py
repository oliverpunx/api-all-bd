"""Middlewares ASGI de seguridad: request-id, cabeceras, límite de cuerpo, tipo de contenido."""
from __future__ import annotations

import json
import logging
import re
import time
import uuid

from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.core.audit import persist_events

logger = logging.getLogger("app.access")

_REQ_ID_RE = re.compile(r"^[A-Za-z0-9\-_.]{8,64}$")
_DOCS_PATHS = ("/docs", "/redoc", "/openapi.json")

API_CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
DOCS_CSP = (
    "default-src 'none'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
    "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com; "
    "img-src 'self' data: https://fastapi.tiangolo.com https://cdn.redoc.ly; "
    "font-src https://fonts.gstatic.com; connect-src 'self'; worker-src blob:; "
    "frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
)


def _problem_bytes(status: int, code: str, title: str, detail: str, request_id: str | None) -> bytes:
    return json.dumps({
        "type": f"https://dbgateway/errors/{code}", "title": title, "status": status,
        "detail": detail, "code": code, "request_id": request_id,
    }).encode()


async def _send_problem(send: Send, status: int, code: str, title: str, detail: str,
                        request_id: str | None, extra_headers: list[tuple[bytes, bytes]] | None = None) -> None:
    body = _problem_bytes(status, code, title, detail, request_id)
    headers = [(b"content-type", b"application/problem+json"), (b"content-length", str(len(body)).encode())]
    headers += extra_headers or []
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body})


class SecurityMiddleware:
    """Un único middleware ASGI (más eficiente que varios BaseHTTPMiddleware) que aplica:

    * Request-ID correlacionable (acepta uno entrante sólo si es seguro).
    * Cabeceras de seguridad OWASP Secure Headers Project.
    * Límite de tamaño de cuerpo (Content-Length y streaming) -> 413.
    * Exige application/json en métodos con cuerpo -> 415.
    * Log de acceso estructurado sin datos sensibles.
    """

    def __init__(self, app: ASGIApp, *, max_body_bytes: int, hsts: bool) -> None:
        self.app = app
        self.max_body = max_body_bytes
        self.hsts = hsts

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        incoming = headers.get("x-request-id", "")
        request_id = incoming if _REQ_ID_RE.match(incoming) else uuid.uuid4().hex
        scope.setdefault("state", {})["request_id"] = request_id
        path: str = scope.get("path", "")
        method: str = scope.get("method", "GET")
        start = time.perf_counter()
        status_holder = {"status": 500}

        # --- validación de cuerpo ---
        if method in ("POST", "PUT", "PATCH"):
            cl = headers.get("content-length")
            if cl is not None:
                if not cl.isdigit():
                    await _send_problem(send, 400, "bad_request", "Solicitud inválida",
                                        "Content-Length inválido", request_id)
                    return
                if int(cl) > self.max_body:
                    await _send_problem(send, 413, "payload_too_large", "Cuerpo demasiado grande",
                                        f"Máximo {self.max_body} bytes", request_id)
                    return
            has_body = (cl not in (None, "0")) or "transfer-encoding" in headers
            ctype = headers.get("content-type", "").split(";")[0].strip().lower()
            if has_body and ctype != "application/json":
                await _send_problem(send, 415, "unsupported_media_type", "Tipo de contenido no soportado",
                                    "Use Content-Type: application/json", request_id)
                return

        received = 0
        too_large = False

        async def limited_receive() -> Message:
            nonlocal received, too_large
            msg = await receive()
            if msg["type"] == "http.request":
                received += len(msg.get("body", b""))
                if received > self.max_body:
                    too_large = True
                    raise _BodyTooLarge()
            return msg

        is_docs = path.startswith(_DOCS_PATHS)

        async def send_wrapper(message: Message) -> None:
            if message["type"] == "http.response.start":
                status_holder["status"] = message["status"]
                h = [(k, v) for k, v in message.get("headers", []) if k.lower() not in (b"server", b"x-powered-by")]
                h += [
                    (b"x-request-id", request_id.encode()),
                    (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"DENY"),
                    (b"referrer-policy", b"no-referrer"),
                    (b"permissions-policy", b"geolocation=(), camera=(), microphone=(), payment=()"),
                    (b"cross-origin-opener-policy", b"same-origin"),
                    (b"cross-origin-resource-policy", b"same-origin"),
                    (b"content-security-policy", (DOCS_CSP if is_docs else API_CSP).encode()),
                ]
                if not is_docs:
                    h.append((b"cache-control", b"no-store"))
                    h.append((b"pragma", b"no-cache"))
                if self.hsts:
                    h.append((b"strict-transport-security", b"max-age=63072000; includeSubDomains"))
                message["headers"] = h
            await send(message)

        try:
            await self.app(scope, limited_receive, send_wrapper)
        except _BodyTooLarge:
            status_holder["status"] = 413
            await _send_problem(send, 413, "payload_too_large", "Cuerpo demasiado grande",
                                f"Máximo {self.max_body} bytes", request_id)
        finally:
            events = scope.get("state", {}).pop("audit_events", None)
            if events:
                await run_in_threadpool(persist_events, events)
            logger.info(
                "request",
                extra={
                    "request_id": request_id,
                    "method": method,
                    "path": path,
                    "status": status_holder["status"] if not too_large else 413,
                    "duration_ms": round((time.perf_counter() - start) * 1000, 2),
                },
            )


class _BodyTooLarge(HTTPException):
    def __init__(self) -> None:
        super().__init__(status_code=413, detail="Cuerpo de la solicitud demasiado grande")
