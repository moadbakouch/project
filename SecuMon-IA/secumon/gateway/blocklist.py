"""Quarantaine des terminaux (M2/M5) : un terminal compromis est coupe de la passerelle
sans attendre la revocation de son certificat.

Le certificat reste techniquement valide (la revocation PKI prend du temps) ; la quarantaine
est le bouton d'arret d'urgence du SOC. Chaque entree garde la raison et l'auteur.
"""
from datetime import datetime, timezone


class TerminalBlocklist:
    def __init__(self):
        self._blocked: dict[str, dict] = {}

    def block(self, terminal_id: str, reason: str, by: str = "soc") -> dict:
        entry = {"terminal": terminal_id, "reason": reason, "by": by,
                 "since": datetime.now(timezone.utc).isoformat(timespec="seconds")}
        self._blocked[terminal_id] = entry
        return entry

    def unblock(self, terminal_id: str) -> bool:
        return self._blocked.pop(terminal_id, None) is not None

    def is_blocked(self, terminal_id: str | None) -> bool:
        return terminal_id in self._blocked

    def entry(self, terminal_id: str) -> dict | None:
        return self._blocked.get(terminal_id)

    def entries(self) -> list[dict]:
        return list(self._blocked.values())
