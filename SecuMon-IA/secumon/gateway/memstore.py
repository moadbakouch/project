"""Store en memoire imitant le sous-ensemble de Redis utilise par la passerelle
(set nx/ex, incr, expire, get, delete, ping) avec expiration des cles.

Sert au mode demonstration (aucun serveur Redis a installer) et aux tests.
En production la passerelle garde Redis : l'etat y survit aux redemarrages et peut etre
partage entre plusieurs instances.
"""
import time


class MemoryStore:
    def __init__(self, clock=time.monotonic):
        self._data: dict[str, tuple[object, float | None]] = {}
        self._clock = clock
        self._ops = 0

    def _alive(self, key: str) -> bool:
        item = self._data.get(key)
        if item is None:
            return False
        if item[1] is not None and item[1] <= self._clock():
            del self._data[key]
            return False
        return True

    def _sweep(self) -> None:
        """Purge periodique : la memoire ne grossit pas sans limite."""
        self._ops += 1
        if self._ops % 512:
            return
        now = self._clock()
        for key in [k for k, (_, exp) in self._data.items() if exp is not None and exp <= now]:
            del self._data[key]

    def ping(self) -> bool:
        return True

    def get(self, key: str):
        return self._data[key][0] if self._alive(key) else None

    def set(self, key: str, value, nx: bool = False, ex: int | None = None):
        self._sweep()
        if nx and self._alive(key):
            return None
        self._data[key] = (value, self._clock() + ex if ex else None)
        return True

    def incr(self, key: str) -> int:
        self._sweep()
        if self._alive(key):
            value, expires = self._data[key]
            value = int(value) + 1
        else:
            value, expires = 1, None
        self._data[key] = (value, expires)
        return value

    def expire(self, key: str, seconds: int) -> bool:
        if not self._alive(key):
            return False
        self._data[key] = (self._data[key][0], self._clock() + seconds)
        return True

    def delete(self, key: str) -> int:
        return 1 if self._data.pop(key, None) is not None else 0
