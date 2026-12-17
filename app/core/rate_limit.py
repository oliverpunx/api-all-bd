"""Rate limiting por ventana deslizante (OWASP API4: consumo irrestricto de recursos).

Implementación en memoria, segura entre hilos. Para despliegues con varios workers/réplicas
implemente `RateLimiterBackend` sobre Redis (ver docs/SECURITY.md).
"""
from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from typing import Protocol


class RateLimiterBackend(Protocol):
    def hit(self, key: str, limit: int, window_seconds: int) -> tuple[bool, int, int]:
        """Registra un intento. Devuelve (permitido, restantes, segundos_para_reintento)."""


class InMemoryRateLimiter:
    def __init__(self, max_keys: int = 100_000) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()
        self._max_keys = max_keys

    def hit(self, key: str, limit: int, window_seconds: int = 60) -> tuple[bool, int, int]:
        now = time.monotonic()
        with self._lock:
            if len(self._hits) > self._max_keys:  # protección de memoria
                self._evict(now, window_seconds)
            q = self._hits[key]
            while q and q[0] <= now - window_seconds:
                q.popleft()
            if len(q) >= limit:
                retry = int(q[0] + window_seconds - now) + 1
                return False, 0, max(retry, 1)
            q.append(now)
            return True, limit - len(q), 0

    def _evict(self, now: float, window: int) -> None:
        for k in [k for k, q in self._hits.items() if not q or q[-1] <= now - window]:
            del self._hits[k]

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


limiter: RateLimiterBackend = InMemoryRateLimiter()


class ConcurrencyLimiter:
    """Limita consultas simultáneas por usuario y globalmente (OWASP API4).

    Evita que un destino lento o malicioso (p. ej. un servidor que acepta la conexión pero nunca responde)
    acapare todos los hilos del servidor: siempre quedan hilos libres para login y demás endpoints.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._per_key: dict[str, int] = defaultdict(int)
        self._total = 0

    def acquire(self, key: str, per_key_limit: int, global_limit: int) -> bool:
        with self._lock:
            if self._total >= global_limit or self._per_key[key] >= per_key_limit:
                return False
            self._per_key[key] += 1
            self._total += 1
            return True

    def release(self, key: str) -> None:
        with self._lock:
            self._per_key[key] = max(0, self._per_key[key] - 1)
            if self._per_key[key] == 0:
                del self._per_key[key]
            self._total = max(0, self._total - 1)

    def reset(self) -> None:
        with self._lock:
            self._per_key.clear()
            self._total = 0


concurrency = ConcurrencyLimiter()
