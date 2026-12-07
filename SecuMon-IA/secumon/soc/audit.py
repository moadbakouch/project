"""Piste d'audit de la console (M5) : qui a fait quoi, quand, avec quel resultat.

Chaque appel en ecriture de la console (acquittement, quarantaine, verdict, reglage, lancement
de scenario...) et chaque connexion d'un compte de la console y laisse une ligne. Le fichier
est chaine par empreintes a cle (meme mecanisme que le journal d'evenements) : une ligne
modifiee ou supprimee se voit a la verification. Les secrets ne sont jamais recopies.
"""

from __future__ import annotations

import json
from collections import deque
from pathlib import Path

from secumon.gateway.events import EventLog, verify_chain

SECRET_FIELDS = ("password", "secret", "token", "pin", "code")
TRAIL_SIZE = 500


def redact(body):
    """Copie du corps de requete sans secret, et sans valeur demesuree."""
    if isinstance(body, dict):
        return {str(k)[:40]: ("***" if any(s in str(k).lower() for s in SECRET_FIELDS) else redact(v))
                for k, v in list(body.items())[:20]}
    if isinstance(body, list):
        return [redact(v) for v in body[:20]]
    if isinstance(body, str):
        return body[:200]
    return body


class AuditTrail:
    def __init__(self, path: str | Path, chain_key: bytes | None = None, fresh: bool = True):
        self.path, self._key = Path(path), chain_key
        if fresh:
            self.path.unlink(missing_ok=True)
        self._log = EventLog(str(self.path), chain_key=chain_key)
        self.recent: deque[dict] = deque(maxlen=TRAIL_SIZE)

    def record(self, *, user: str, role: str, action: str, method: str, path: str, status: int,
               target: str | None = None, detail=None) -> dict:
        outcome = "ok" if status < 400 else "denied" if status in (401, 403) else "error"
        entry = self._log.write(user=user, role=role, action=action, method=method, path=path,
                                status=status, outcome=outcome, target=target, detail=detail)
        public = {k: v for k, v in entry.items() if k not in ("prev", "hash")}
        self.recent.append(public)
        return public

    def entries(self, limit: int = 200, user: str | None = None, outcome: str | None = None) -> list[dict]:
        rows = [e for e in self.recent if (not user or e["user"] == user)
                and (not outcome or e["outcome"] == outcome)]
        return list(reversed(rows))[:limit]

    def verify(self) -> dict:
        return verify_chain(self.path, self._key)

    def export(self) -> str:
        """Fichier brut, pour un auditeur (une ligne JSON par action)."""
        return self.path.read_text(encoding="utf-8") if self.path.exists() else ""

    def count(self) -> int:
        return self._log.last_seq


def parse_json(raw: bytes):
    try:
        return json.loads(raw) if raw else None
    except ValueError:
        return None
