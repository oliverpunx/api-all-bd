"""Logging estructurado JSON con redacción de datos sensibles (OWASP A09)."""
from __future__ import annotations

import json
import logging
import re
import sys
from datetime import UTC, datetime

_SENSITIVE_KEYS = re.compile(r"(pass(word)?|secret|token|authorization|api[_-]?key|credential)", re.I)
_BEARER = re.compile(r"(Bearer\s+)[A-Za-z0-9\-_.=]+", re.I)
_APIKEY = re.compile(r"dbg_[0-9a-f]{12}_[A-Za-z0-9_-]+")
# Elimina CR/LF para prevenir inyección de logs (CWE-117)
_CRLF = re.compile(r"[\r\n]+")


def redact(value: object) -> object:
    if isinstance(value, dict):
        return {k: ("***" if _SENSITIVE_KEYS.search(str(k)) else redact(v)) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [redact(v) for v in value]
    if isinstance(value, str):
        v = _BEARER.sub(r"\1***", value)
        v = _APIKEY.sub("dbg_***", v)
        return _CRLF.sub(" ", v)
    return value


class JsonFormatter(logging.Formatter):
    _std = set(vars(logging.makeLogRecord({})).keys()) | {"message", "asctime"}

    def format(self, record: logging.LogRecord) -> str:
        data = {
            "ts": datetime.now(UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "msg": redact(record.getMessage()),
        }
        for k, v in record.__dict__.items():
            if k not in self._std and not k.startswith("_"):
                data[k] = redact(v)
        if record.exc_info:
            data["exc"] = self.formatException(record.exc_info)
        return json.dumps(data, default=str, ensure_ascii=False)


def configure_logging(level: str = "INFO") -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level.upper())
