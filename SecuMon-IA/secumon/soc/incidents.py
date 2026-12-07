"""Gestion des incidents (M5) : un incident regroupe les alertes et les dossiers de revue qui
concernent la meme source (terminal, carte, utilisateur), avec un responsable, des
commentaires, une escalade et une chronologie datee.

Correlation automatique :
- une alerte de gravite elevee ou critique rejoint l'incident ouvert de la meme source,
  sinon elle en ouvre un ;
- un dossier de revue rejoint l'incident ouvert de sa carte, sinon il en ouvre un ;
- les actions de l'agent de reponse liees a une alerte s'ajoutent a la chronologie.
Les alertes faibles ou moyennes restent dans la liste des alertes : l'analyste peut les
rattacher a la main.
"""

from __future__ import annotations

import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Callable

SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}
AUTO_OPEN = ("high", "critical")
OPEN_STATUSES = ("open", "investigating", "escalated")
RESOLUTIONS = ("true_positive", "false_positive", "duplicate")
LEAD, ANALYST, AUDITOR = "lead", "analyst", "auditor"
SYSTEM = "système"


class IncidentError(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="seconds")


@dataclass
class Incident:
    id: str
    title: str
    severity: str
    source: str | None
    source_kind: str | None
    created_at: str
    updated_at: str
    created_by: str
    status: str = "open"                 # open | investigating | escalated | resolved
    assignee: str | None = None
    escalated_by: str | None = None
    escalation_reason: str | None = None
    resolution: str | None = None        # true_positive | false_positive | duplicate
    resolved_by: str | None = None
    resolved_at: str | None = None
    alerts: list = field(default_factory=list)
    reviews: list = field(default_factory=list)
    timeline: list = field(default_factory=list)
    opened: float = 0.0                  # horloge interne (duree de traitement)
    closed: float | None = None

    def to_dict(self) -> dict:
        data = asdict(self)
        data.pop("opened")
        data.pop("closed")
        return data


class IncidentBook:
    def __init__(self, clock: Callable[[], float] = time.time):
        self.clock = clock
        self.incidents: dict[str, Incident] = {}
        self._n = 0
        # L'agent de reponse agit parfois AVANT que l'alerte soit rattachee : on garde ses
        # actions de cote pour les inscrire a la chronologie au moment du rattachement.
        self._pending: dict[str, list[dict]] = {}

    # --- lecture ------------------------------------------------------------------------------
    def get(self, incident_id: str) -> Incident:
        incident = self.incidents.get(incident_id)
        if incident is None:
            raise IncidentError("Incident introuvable", 404)
        return incident

    def list(self) -> list[Incident]:
        """Ouverts d'abord, puis les plus graves, puis les plus recents."""
        return sorted(self.incidents.values(),
                      key=lambda i: (i.status == "resolved", -SEVERITY_RANK.get(i.severity, 0),
                                     -i.opened, i.id))

    def open_count(self) -> int:
        return sum(i.status in OPEN_STATUSES for i in self.incidents.values())

    def for_alert(self, alert_id: str) -> Incident | None:
        return next((i for i in self.incidents.values() if alert_id in i.alerts), None)

    def for_review(self, review_id: str) -> Incident | None:
        return next((i for i in self.incidents.values() if review_id in i.reviews), None)

    def _open_for(self, source: str | None) -> Incident | None:
        if not source:
            return None
        return next((i for i in self.incidents.values()
                     if i.source == source and i.status in OPEN_STATUSES), None)

    # --- ecriture -------------------------------------------------------------------------------
    def _note(self, incident: Incident, by: str, kind: str, text: str) -> None:
        now = self.clock()
        incident.timeline.append({"ts": _iso(now), "by": by, "kind": kind, "text": text})
        incident.updated_at = _iso(now)

    def create(self, title: str, severity: str, by: str, source: str | None = None,
               source_kind: str | None = None) -> Incident:
        title = " ".join(title.split())[:140]
        if not title:
            raise IncidentError("Le titre de l'incident est obligatoire")
        if severity not in SEVERITY_RANK:
            raise IncidentError("Gravité inconnue")
        now = self.clock()
        self._n += 1
        incident = Incident(f"INC-{self._n:05d}", title, severity, source, source_kind,
                            _iso(now), _iso(now), by, opened=now)
        self.incidents[incident.id] = incident
        self._note(incident, by, "created", "Incident ouvert")
        return incident

    def _raise_severity(self, incident: Incident, severity: str, by: str) -> None:
        if SEVERITY_RANK.get(severity, 0) > SEVERITY_RANK.get(incident.severity, 0):
            incident.severity = severity
            self._note(incident, by, "severity", f"Gravité relevée : {severity}")

    def attach_alert(self, incident: Incident, alert, by: str = SYSTEM) -> None:
        if alert.id in incident.alerts:
            return
        other = self.for_alert(alert.id)
        if other is not None:
            raise IncidentError(f"Cette alerte appartient déjà à l'incident {other.id}")
        incident.alerts.append(alert.id)
        self._note(incident, by, "alert", f"Alerte {alert.id} rattachée : {alert.title}")
        self._raise_severity(incident, alert.severity, by)
        for action in self._pending.pop(alert.id, []):
            self._note_action(incident, action)

    def attach_review(self, incident: Incident, case, by: str = SYSTEM) -> None:
        if case.id in incident.reviews:
            return
        other = self.for_review(case.id)
        if other is not None:
            raise IncidentError(f"Ce dossier appartient déjà à l'incident {other.id}")
        incident.reviews.append(case.id)
        self._note(incident, by, "review", f"Dossier de revue {case.id} rattaché")

    # --- correlation automatique ------------------------------------------------------------------
    def on_alert(self, alert, fresh: bool) -> Incident | None:
        if not fresh or self.for_alert(alert.id) is not None:
            return None
        incident = self._open_for(alert.source)
        if incident is None:
            if alert.severity not in AUTO_OPEN:
                return None
            incident = self.create(alert.title, alert.severity, SYSTEM, alert.source,
                                   alert.source_kind)
        self.attach_alert(incident, alert)
        return incident

    def on_review(self, case) -> Incident:
        incident = self._open_for(case.card)
        if incident is None:
            incident = self.create(f"Paiement à vérifier : {case.merchant or 'commerçant inconnu'}",
                                   "medium", SYSTEM, case.card, "card")
        self.attach_review(incident, case)
        return incident

    def on_action(self, action: dict) -> None:
        """Action de l'agent de reponse ou d'un analyste liee a une alerte suivie."""
        alert_id = action.get("alert") or (action.get("target") if action.get("action") == "ACK_ALERT"
                                           else None)
        if not alert_id or alert_id == "all":
            return
        incident = self.for_alert(alert_id)
        if incident is None:
            self._pending.setdefault(alert_id, []).append(action)
            del self._pending[alert_id][:-10]
            return
        self._note_action(incident, action)

    def _note_action(self, incident: Incident, action: dict) -> None:
        who = "agent de réponse" if action.get("automatic") else action.get("by") or SYSTEM
        self._note(incident, who, "response", f"{action.get('action')} : {action.get('target')}")

    def note_review_closed(self, review_id: str, verdict: str, by: str) -> None:
        incident = self.for_review(review_id)
        if incident is not None:
            self._note(incident, by, "review", f"Dossier {review_id} clos : {verdict}")

    # --- travail de l'analyste -----------------------------------------------------------------------
    def _writable(self, incident: Incident) -> None:
        if incident.status == "resolved":
            raise IncidentError("Incident résolu : rouvrez-le avant de le modifier")

    def assign(self, incident_id: str, assignee: str, by: str, by_role: str,
               known: Callable[[str], bool]) -> Incident:
        incident = self.get(incident_id)
        self._writable(incident)
        if not known(assignee):
            raise IncidentError("Analyste inconnu")
        if assignee != by and by_role != LEAD:
            raise IncidentError("Seul le responsable SOC peut assigner un incident à quelqu'un d'autre",
                                403)
        incident.assignee = assignee
        if incident.status == "open":
            incident.status = "investigating"
        self._note(incident, by, "assigned",
                   "Pris en charge" if assignee == by else f"Assigné à {assignee}")
        return incident

    def comment(self, incident_id: str, text: str, by: str) -> Incident:
        incident = self.get(incident_id)
        text = text.strip()[:1000]
        if not text:
            raise IncidentError("Le commentaire est vide")
        self._note(incident, by, "comment", text)
        return incident

    def escalate(self, incident_id: str, reason: str, by: str) -> Incident:
        incident = self.get(incident_id)
        self._writable(incident)
        reason = reason.strip()[:300]
        if not reason:
            raise IncidentError("Indiquez le motif de l'escalade")
        if incident.status == "escalated":
            raise IncidentError("Incident déjà escaladé")
        incident.status, incident.escalated_by, incident.escalation_reason = "escalated", by, reason
        self._note(incident, by, "escalated", f"Escaladé au responsable SOC : {reason}")
        return incident

    def resolve(self, incident_id: str, resolution: str, note: str, by: str,
                by_role: str) -> Incident:
        incident = self.get(incident_id)
        self._writable(incident)
        if resolution not in RESOLUTIONS:
            raise IncidentError("Conclusion inconnue")
        if incident.status == "escalated" and by_role != LEAD:
            raise IncidentError("Incident escaladé : seul le responsable SOC peut le clore", 403)
        now = self.clock()
        incident.status, incident.resolution = "resolved", resolution
        incident.resolved_by, incident.resolved_at, incident.closed = by, _iso(now), now
        self._note(incident, by, "resolved",
                   f"Résolu ({resolution})" + (f" : {note.strip()[:300]}" if note.strip() else ""))
        return incident

    def reopen(self, incident_id: str, by: str) -> Incident:
        incident = self.get(incident_id)
        if incident.status != "resolved":
            raise IncidentError("Cet incident n'est pas résolu")
        if self._open_for(incident.source) is not None:
            raise IncidentError("Un autre incident est déjà ouvert pour cette source")
        incident.status = "investigating" if incident.assignee else "open"
        incident.resolution = incident.resolved_by = incident.resolved_at = incident.closed = None
        self._note(incident, by, "reopened", "Incident rouvert")
        return incident
