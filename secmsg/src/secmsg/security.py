"""Briques de sécurité : hachage de mots de passe, anti brute-force, limitation de débit."""

from __future__ import annotations

import secrets
import time
from collections.abc import Callable

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError


def make_hasher(fast: bool = False) -> PasswordHasher:
    """Argon2id. `fast=True` est réservé aux tests (paramètres minimaux)."""
    if fast:
        return PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)
    return PasswordHasher()  # Argon2id, profil par défaut d'argon2-cffi (RFC 9106)


class PasswordService:
    def __init__(self, hasher: PasswordHasher | None = None) -> None:
        self._hasher = hasher or make_hasher()
        # Hash factice : vérifié quand l'utilisateur n'existe pas, pour égaliser les temps de
        # réponse et empêcher l'énumération des comptes par mesure de temps.
        self._dummy = self._hasher.hash(secrets.token_urlsafe(16))

    def hash(self, password: str) -> str:
        return self._hasher.hash(password)

    def verify(self, stored_hash: str | None, password: str) -> bool:
        try:
            ok = self._hasher.verify(stored_hash or self._dummy, password)
        except (VerifyMismatchError, InvalidHashError, VerificationError):
            return False
        return ok and stored_hash is not None

    def needs_rehash(self, stored_hash: str) -> bool:
        return self._hasher.check_needs_rehash(stored_hash)


class LoginThrottle:
    """Verrouille temporairement une clé (utilisateur ou IP) après N échecs consécutifs."""

    def __init__(
        self,
        max_failures: int = 5,
        lock_seconds: float = 60.0,
        window: float = 300.0,
        max_entries: int = 10_000,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.max_failures = max_failures
        self.lock_seconds = lock_seconds
        self.window = window
        self.max_entries = max_entries
        self._clock = clock
        self._state: dict[str, list[float]] = {}  # clé -> [échecs, verrouillé_jusqu'à, dernier]

    def retry_after(self, key: str) -> float:
        entry = self._state.get(key)
        if not entry:
            return 0.0
        return max(0.0, entry[1] - self._clock())

    def record_failure(self, key: str) -> None:
        now = self._clock()
        self._prune(now)
        entry = self._state.setdefault(key, [0.0, 0.0, now])
        if now - entry[2] > self.window:
            entry[0] = 0.0
        entry[0] += 1
        entry[2] = now
        if entry[0] >= self.max_failures:
            entry[1] = now + self.lock_seconds
            entry[0] = 0.0

    def record_success(self, key: str) -> None:
        self._state.pop(key, None)

    def _prune(self, now: float) -> None:
        if len(self._state) < self.max_entries:
            return
        stale = [k for k, v in self._state.items() if v[1] <= now and now - v[2] > self.window]
        for k in stale:
            del self._state[k]
        while len(self._state) >= self.max_entries:  # dernier recours : borne mémoire stricte
            oldest = min(self._state, key=lambda k: self._state[k][2])
            del self._state[oldest]


class TokenBucket:
    """Limiteur de débit à jeton (par connexion)."""

    def __init__(
        self, rate: float, burst: int, clock: Callable[[], float] = time.monotonic
    ) -> None:
        self.rate = rate
        self.burst = burst
        self._clock = clock
        self._tokens = float(burst)
        self._last = clock()

    def allow(self) -> bool:
        now = self._clock()
        self._tokens = min(self.burst, self._tokens + (now - self._last) * self.rate)
        self._last = now
        if self._tokens >= 1.0:
            self._tokens -= 1.0
            return True
        return False
