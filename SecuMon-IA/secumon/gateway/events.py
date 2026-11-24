"""Journal d'evenements (M2 -> M4/M5) : une ligne JSON par evenement, PAN TOKENISE uniquement.

Le journal est INVIOLABLE par chainage : chaque ligne porte l'empreinte de la precedente
(`prev`) et sa propre empreinte (`hash`). Modifier, supprimer ou reordonner une ligne casse
la chaine, ce que `verify_chain` detecte. Avec une cle (`chain_key`), l'empreinte est un
HMAC-SHA256 : un attaquant qui peut ecrire dans le fichier ne peut pas recalculer la chaine.
Sans cle, c'est un SHA-256 simple (detecte les modifications accidentelles ou naives).
"""
import hashlib
import hmac
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

GENESIS = "0" * 64
CHAIN_FIELDS = ("seq", "prev", "hash")


def _digest(prev: str, body: dict, key: bytes | None) -> str:
    payload = (prev + json.dumps(body, sort_keys=True, ensure_ascii=False,
                                 separators=(",", ":"))).encode("utf-8")
    if key:
        return hmac.new(key, payload, hashlib.sha256).hexdigest()
    return hashlib.sha256(payload).hexdigest()


class EventLog:
    def __init__(self, path: str = "data/processed/transactions.jsonl",
                 chain_key: bytes | None = None):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._key = chain_key
        self._subscribers: list[Callable[[dict], None]] = []
        self._seq, self._prev = self._resume()

    def _resume(self) -> tuple[int, str]:
        """Reprend la chaine la ou le fichier existant s'arrete."""
        if not self.path.exists():
            return 0, GENESIS
        last = None
        with self.path.open("r", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    last = line
        if last is None:
            return 0, GENESIS
        try:
            event = json.loads(last)
            return int(event["seq"]), str(event["hash"])
        except (ValueError, KeyError, TypeError):
            # Fichier d'une ancienne version (sans chaine) : la chaine demarre a la suite.
            return 0, GENESIS

    @property
    def last_seq(self) -> int:
        return self._seq

    def subscribe(self, callback: Callable[[dict], None]) -> None:
        """Abonne un consommateur temps reel (IDS, SOC...). Une erreur d'abonne n'empeche
        jamais l'ecriture du journal."""
        self._subscribers.append(callback)

    def write(self, **event) -> dict:
        body = {"ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"), **event}
        self._seq += 1
        body["seq"] = self._seq
        body["prev"] = self._prev
        body["hash"] = _digest(self._prev, {k: v for k, v in body.items() if k != "hash"},
                               self._key)
        self._prev = body["hash"]
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(body, ensure_ascii=False) + "\n")
        for callback in self._subscribers:
            try:
                callback(body)
            except Exception:  # nosec B110 - un abonne defaillant ne doit pas bloquer le journal
                pass
        return body


def verify_chain(path: str | Path, chain_key: bytes | None = None) -> dict:
    """Verifie l'integrite du journal. Renvoie {"ok", "count", "broken_at", "reason", "code"}.

    `broken_at` = numero (1 = premiere ligne) de la premiere ligne incoherente ;
    `code` = unreadable | unchained | sequence | previous | content (pour les interfaces).
    """
    path = Path(path)
    if not path.exists():
        return {"ok": True, "count": 0, "broken_at": None, "reason": None, "code": None}
    prev, expected_seq, count = GENESIS, 0, 0
    with path.open("r", encoding="utf-8") as f:
        for number, line in enumerate(f, start=1):
            if not line.strip():
                continue
            count += 1
            expected_seq += 1
            try:
                event = json.loads(line)
            except ValueError:
                return {"ok": False, "count": count, "broken_at": number,
                        "reason": "ligne illisible (JSON invalide)", "code": "unreadable"}
            if not isinstance(event, dict) or any(k not in event for k in CHAIN_FIELDS):
                return {"ok": False, "count": count, "broken_at": number,
                        "reason": "champs de chainage absents", "code": "unchained"}
            if event["seq"] != expected_seq:
                return {"ok": False, "count": count, "broken_at": number,
                        "reason": f"numero de sequence {event['seq']} (attendu {expected_seq}) : "
                                  "ligne supprimee, ajoutee ou deplacee", "code": "sequence"}
            if event["prev"] != prev:
                return {"ok": False, "count": count, "broken_at": number,
                        "reason": "empreinte precedente incoherente : la ligne d'avant a change", "code": "previous"}
            body = {k: v for k, v in event.items() if k != "hash"}
            if not hmac.compare_digest(_digest(prev, body, chain_key), str(event["hash"])):
                return {"ok": False, "count": count, "broken_at": number,
                        "reason": "empreinte invalide : le contenu de la ligne a ete modifie", "code": "content"}
            prev = event["hash"]
    return {"ok": True, "count": count, "broken_at": None, "reason": None, "code": None}
