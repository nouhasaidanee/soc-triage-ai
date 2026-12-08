"""Corrélation d'événements : les alertes de même règle et même source, dans une
fenêtre glissante, sont rattachées au même incident au lieu d'en créer un nouveau.
Redis stocke les compteurs et la correspondance clé -> incident avec un TTL."""
import time


def correlation_key(rule_id: str, src_ip: str | None, agent_name: str | None) -> str:
    origin = src_ip or agent_name or "unknown"
    return f"corr:{rule_id}:{origin}"


class Correlator:
    def __init__(self, redis_client=None, window_seconds: int = 300) -> None:
        self.redis = redis_client
        self.window = window_seconds
        self._memory: dict[str, tuple[object, float]] = {}

    # --- repli en mémoire (tests / démo sans Redis) ---
    def _mem_get(self, key: str):
        item = self._memory.get(key)
        if item is None or item[1] < time.monotonic():
            self._memory.pop(key, None)
            return None
        return item[0]

    def _mem_set(self, key: str, value) -> None:
        self._memory[key] = (value, time.monotonic() + self.window)

    # --- API ---
    def get_incident(self, key: str) -> int | None:
        if self.redis is not None:
            value = self.redis.get(f"{key}:incident")
            return int(value) if value is not None else None
        value = self._mem_get(f"{key}:incident")
        return int(value) if value is not None else None

    def set_incident(self, key: str, incident_id: int) -> None:
        if self.redis is not None:
            self.redis.set(f"{key}:incident", incident_id, ex=self.window)
        else:
            self._mem_set(f"{key}:incident", incident_id)

    def cache_get(self, key: str):
        if self.redis is not None:
            return self.redis.get(key)
        return self._mem_get(key)

    def cache_set(self, key: str, value: str, ttl: int) -> None:
        if self.redis is not None:
            self.redis.set(key, value, ex=ttl)
        else:
            self._memory[key] = (value, time.monotonic() + ttl)
