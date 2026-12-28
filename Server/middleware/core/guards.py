"""Protections en mémoire : anti-rejeu et limitation de débit."""

import threading
import time
from collections import OrderedDict

from shared_crypto.exceptions import ProtocolError


class ReplayGuard:
    """
    Refuse les requêtes trop anciennes, trop en avance ou déjà vues.

    Le cache vit dans ce processus : n'exécutez qu'une instance par clé RSA.
    Les requêtes antérieures au démarrage sont refusées, car le cache qui les
    aurait reconnues a disparu avec l'ancien processus.
    """

    def __init__(self, max_skew: int, capacity: int = 500_000, clock=time.time):
        self._max_skew = max_skew
        self._capacity = capacity
        self._clock = clock
        self._started = clock()
        self._seen: OrderedDict[bytes, float] = OrderedDict()
        self._lock = threading.Lock()

    def check_time(self, timestamp_ms: int):
        sent = timestamp_ms / 1000
        if abs(self._clock() - sent) > self._max_skew or sent < self._started:
            raise ProtocolError("stale_request")

    def register(self, replay_id: bytes):
        """À appeler seulement après authentification de la requête."""
        now = self._clock()
        with self._lock:
            while self._seen and next(iter(self._seen.values())) <= now:
                self._seen.popitem(last=False)
            if replay_id in self._seen:
                raise ProtocolError("replayed_request")
            if len(self._seen) >= self._capacity:
                raise ProtocolError("overloaded")
            self._seen[replay_id] = now + 2 * self._max_skew + 1


class RateLimiter:
    """Seau à jetons par adresse IP."""

    def __init__(self, per_minute: int, max_clients: int = 50_000, clock=time.monotonic):
        self._capacity = float(per_minute)
        self._rate = per_minute / 60
        self._max_clients = max_clients
        self._clock = clock
        self._buckets: OrderedDict[str, tuple[float, float]] = OrderedDict()
        self._lock = threading.Lock()

    def _take(self, client: str, cost: float) -> bool:
        now = self._clock()
        tokens, updated = self._buckets.pop(client, (self._capacity, now))
        tokens = min(self._capacity, tokens + (now - updated) * self._rate)
        allowed = tokens >= 1
        self._buckets[client] = (max(0.0, tokens - cost) if allowed else tokens, now)
        if len(self._buckets) > self._max_clients:
            self._buckets.popitem(last=False)
        return allowed

    def allow(self, client: str) -> bool:
        with self._lock:
            return self._take(client, 1)

    def penalize(self, client: str, cost: float = 20):
        """Une trame invalide coûte plus cher qu'une requête normale."""
        with self._lock:
            self._take(client, cost)
