"""Centre des operations de securite (M5) : ce que voit et pilote l'analyste.

- fil d'evenements (sans donnee sensible : jeton et PAN masque uniquement) ;
- alertes de l'IDS, avec acquittement ;
- file de revue : paiements que le moteur de decision a classes REVIEW ;
- quarantaine des terminaux (arret d'urgence) ;
- compteurs pour le tableau de bord.
Chaque action de l'analyste est elle-meme ecrite dans le journal inviolable.
"""

from __future__ import annotations

import time
from collections import Counter, deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Callable

from secumon.gateway.blocklist import TerminalBlocklist
from secumon.gateway.events import EventLog
from secumon.ids.detector import Alert

FEED_SIZE = 400
CHAIN_FIELDS = ("prev", "hash")


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class ReviewCase:
    id: str
    ts: str
    seq: int | None
    card: str | None
    user: str | None
    terminal: str | None
    amount: float
    merchant: str | None
    country: str | None
    response_code: str
    score_b: float | None
    score_a: float | None
    triggered_by: str | None
    reasons: list = field(default_factory=list)
    signals: dict = field(default_factory=dict)
    status: str = "pending"             # pending | cleared | confirmed_fraud
    customer_answer: str | None = None  # mine | not_mine
    closed_by: str | None = None
    closed_at: str | None = None
    statement_id: str | None = None     # ligne du releve concernee (cote banque)

    def to_dict(self) -> dict:
        return asdict(self)


class SocCenter:
    def __init__(self, blocklist: TerminalBlocklist, events: EventLog | None = None,
                 clock: Callable[[], float] = time.time):
        self.blocklist = blocklist
        self.events = events
        self.clock = clock
        self.alert_times: dict[str, float] = {}          # alerte -> instant de creation
        self.ack_times: dict[str, tuple[float, str]] = {}   # alerte -> (instant, auteur)
        self._review_listeners = []
        self._action_listeners = []
        self.feed: deque[dict] = deque(maxlen=FEED_SIZE)
        self.alerts: dict[str, Alert] = {}
        self.reviews: dict[str, ReviewCase] = {}
        self.actions: list[dict] = []
        self.counters: Counter = Counter()
        self.blocked_attacks: Counter = Counter()
        self._review_n = 0
        self._listeners = []

    # --- evenements ---------------------------------------------------------------------------
    def ingest(self, event: dict) -> ReviewCase | None:
        self.feed.append({k: v for k, v in event.items() if k not in CHAIN_FIELDS})
        kind = event.get("type")
        if kind == "security":
            self.counters["security_events"] += 1
            self.blocked_attacks[event.get("reason") or "UNKNOWN"] += 1
            return None
        if kind != "transaction":
            return None
        self.counters["transactions"] += 1
        decision = event.get("decision")
        if event.get("response_code") == "00":
            self.counters["approved"] += 1
        else:
            self.counters["declined"] += 1
        if decision == "DECLINE":
            self.counters["fraud_declined"] += 1
        # Une revue ne concerne qu'un paiement ACCEPTE : un paiement refuse par la banque
        # (carte bloquee, code PIN...) n'a rien a confirmer.
        if decision != "REVIEW" or event.get("response_code") != "00":
            return None
        self.counters["fraud_review"] += 1
        self._review_n += 1
        case = ReviewCase(
            id=f"RV-{self._review_n:05d}", ts=event.get("ts") or _now_iso(), seq=event.get("seq"),
            card=event.get("card"), user=event.get("user"), terminal=event.get("terminal"),
            amount=float(event.get("amount") or 0), merchant=event.get("merchant_name"),
            country=event.get("merchant_country"), response_code=event.get("response_code"),
            score_b=event.get("score_b"), score_a=event.get("score_a"),
            triggered_by=event.get("triggered_by"), reasons=list(event.get("reasons") or []),
            signals=dict(event.get("signals") or {}), statement_id=event.get("statement_id"))
        self.reviews[case.id] = case
        for listener in self._review_listeners:
            listener(case)
        return case

    def subscribe_reviews(self, listener) -> None:
        """listener(dossier) : appele a l'ouverture d'un dossier de revue."""
        self._review_listeners.append(listener)

    def subscribe_actions(self, listener) -> None:
        """listener(action) : appele pour chaque action tracee (analyste ou agent)."""
        self._action_listeners.append(listener)

    def events_since(self, seq: int = 0, limit: int = 200) -> list[dict]:
        return [e for e in self.feed if (e.get("seq") or 0) > seq][-limit:]

    # --- alertes ------------------------------------------------------------------------------
    def on_alert(self, alert: Alert, fresh: bool) -> None:
        self.alerts[alert.id] = alert
        if fresh:
            self.counters["alerts"] += 1
            self.alert_times[alert.id] = self.clock()
        for listener in self._listeners:
            listener(alert, fresh)

    def subscribe_alerts(self, listener) -> None:
        self._listeners.append(listener)

    def acknowledge(self, alert_id: str, by: str) -> Alert | None:
        alert = self.alerts.get(alert_id)
        if alert and alert.status == "open":
            alert.status = "acknowledged"
            self.ack_times[alert_id] = (self.clock(), by)
            self.record_action("ACK_ALERT", alert_id, f"acquittée par {by}", by, False)
        return alert

    def acknowledge_all(self, by: str) -> int:
        """Acquitte toutes les alertes ouvertes (une seule action tracee). Renvoie leur nombre."""
        now, done = self.clock(), 0
        for alert in self.alerts.values():
            if alert.status == "open":
                alert.status = "acknowledged"
                self.ack_times[alert.id] = (now, by)
                done += 1
        self.record_action("ACK_ALERT", "all", "toutes les alertes ouvertes acquittées", by, False)
        return done

    # --- revue --------------------------------------------------------------------------------
    def close_review(self, case_id: str, verdict: str, by: str) -> ReviewCase | None:
        """verdict = cleared (legitime) ou confirmed_fraud."""
        case = self.reviews.get(case_id)
        if case is None or verdict not in ("cleared", "confirmed_fraud"):
            return None
        case.status, case.closed_by, case.closed_at = verdict, by, _now_iso()
        self.record_action("CLOSE_REVIEW", case_id, verdict, by, False)
        return case

    # --- quarantaine ----------------------------------------------------------------------------
    def quarantine(self, terminal_id: str, reason: str, by: str, automatic: bool = False) -> dict:
        entry = self.blocklist.block(terminal_id, reason, by)
        self.record_action("QUARANTINE_TERMINAL", terminal_id, reason, by, automatic)
        return entry

    def release(self, terminal_id: str, by: str) -> bool:
        done = self.blocklist.unblock(terminal_id)
        if done:
            self.record_action("RELEASE_TERMINAL", terminal_id, "sorti de quarantaine", by, False)
        return done

    # --- tracabilite des actions ------------------------------------------------------------------
    def record_action(self, action: str, target: str, reason: str, by: str,
                      automatic: bool, alert_id: str | None = None) -> dict:
        entry = {"ts": _now_iso(), "action": action, "target": target, "reason": reason,
                 "by": by, "automatic": automatic, "alert": alert_id}
        self.actions.append(entry)
        del self.actions[:-200]
        for listener in self._action_listeners:
            listener(entry)
        if self.events:
            self.events.write(type="response", action=action, target=target, reason=reason,
                              by=by, automatic=automatic, alert=alert_id)
        return entry

    # --- tableau de bord ----------------------------------------------------------------------------
    def overview(self) -> dict:
        open_alerts = [a for a in self.alerts.values() if a.status == "open"]
        return {
            "counters": dict(self.counters),
            "blocked_attacks": dict(self.blocked_attacks),
            "open_alerts": len(open_alerts),
            "open_by_severity": dict(Counter(a.severity for a in open_alerts)),
            "pending_reviews": sum(c.status == "pending" for c in self.reviews.values()),
            "quarantined": [e["terminal"] for e in self.blocklist.entries()],
        }
