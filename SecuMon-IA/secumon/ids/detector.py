"""Detection d'intrusions (M4) a partir du journal d'evenements de la passerelle.

Deux etages complementaires :
1. SIGNATURES : chaque evenement de securite est rattache a une regle (seuil + fenetre
   glissante). Une attaque isolee donne une alerte ; sa repetition fait monter la gravite
   (ex. 1 MAC invalide = message altere, 3 en une minute = force brute sur la cle).
2. COMPORTEMENT (secumon.ids.behaviour) : un modele non supervise repere un terminal dont
   l'activite sort de l'ordinaire meme si aucune regle n'est violee.

Les alertes identiques (meme regle, meme source) sont regroupees : un compteur augmente au
lieu de noyer l'analyste sous des doublons.
"""

from __future__ import annotations

import time
from collections import deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Callable

SEVERITIES = ("low", "medium", "high", "critical")


@dataclass(frozen=True)
class Rule:
    id: str
    severity: str
    title: str
    description: str
    recommendation: str
    threshold: int = 1          # nombre d'evenements...
    window: int = 60            # ...dans cette fenetre (secondes)
    category: str = "network"


# raison de l'evenement -> regles, de la moins grave a la plus grave
RULES: dict[str, list[Rule]] = {
    "TLS_REFUSED": [
        Rule("ROGUE_TERMINAL", "high", "Untrusted device refused at the door (mTLS)",
             "A device tried to connect without a certificate signed by the SecuMon-IA "
             "authority. The TLS 1.3 handshake was refused before any payment data was read.",
             "Check the source address. Nothing to block: the device never got in."),
        Rule("TLS_SCAN", "critical", "Repeated untrusted connection attempts",
             "The same source keeps knocking with untrusted certificates: scan or brute force.",
             "Block the source address at the firewall.", threshold=5),
    ],
    "NO_KEY": [
        Rule("UNPROVISIONED_TERMINAL", "medium", "Valid certificate but no keys in the HSM",
             "The terminal owns a genuine certificate but was never given its MAC key "
             "(key ceremony not done), so it cannot sign payments.",
             "Run the key ceremony for this terminal or revoke its certificate."),
    ],
    "TERMINAL_BLOCKED": [
        Rule("QUARANTINE_HIT", "low", "Quarantined terminal tried to reconnect",
             "A terminal placed in quarantine by the SOC tried to open a session.",
             "Keep it in quarantine until the device has been inspected."),
    ],
    "MAC_INVALID": [
        Rule("MESSAGE_TAMPERING", "high", "Payment message altered in transit",
             "The seal (AES-CMAC, field 64) does not match the message: a field was "
             "modified after signing, or the message was not signed with the terminal key.",
             "Inspect the link between the terminal and the gateway."),
        Rule("MAC_BRUTE_FORCE", "critical", "Repeated invalid seals: key guessing",
             "Several messages with a wrong seal in a short time: someone is trying to "
             "forge messages for this terminal.",
             "Quarantine the terminal and rotate its keys.", threshold=3),
    ],
    "REPLAY": [
        Rule("REPLAY_ATTACK", "high", "Replayed payment message",
             "A message that was already processed (same terminal, trace number and time) "
             "was sent again, for example to charge a customer twice.",
             "No money moved. Check the terminal for a recording device."),
    ],
    "STALE": [
        Rule("STALE_MESSAGE", "medium", "Message too old or clock out of sync",
             "The message timestamp is more than two minutes away from the gateway clock: "
             "delayed replay or a badly set clock.",
             "Check the terminal clock."),
    ],
    "IMPERSONATION": [
        Rule("TERMINAL_IMPERSONATION", "critical", "Terminal pretending to be another one",
             "The certificate says one terminal, the message says another (field 41). "
             "A compromised terminal is trying to act under a different identity.",
             "Quarantine the terminal that presented the certificate."),
    ],
    "RATE_LIMIT": [
        Rule("FLOOD", "high", "Message flood cut by the rate limiter",
             "The terminal sent more messages per second than allowed. "
             "The connection was cut to protect the gateway.",
             "Watch the terminal: a second flood means it is compromised or broken."),
        Rule("FLOOD_REPEAT", "critical", "Repeated floods from the same terminal",
             "The terminal flooded the gateway several times in a few minutes.",
             "Quarantine the terminal.", threshold=2, window=300),
    ],
    "MALFORMED": [
        Rule("MALFORMED_MESSAGE", "low", "Unreadable payment message",
             "A message did not respect the ISO 8583 format.",
             "Usually a bug. Repeated occurrences indicate fuzzing."),
        Rule("PROTOCOL_FUZZING", "medium", "Protocol fuzzing suspected",
             "Many malformed messages in a short time: someone is probing the parser.",
             "Review the terminal software and consider quarantine.", threshold=3),
    ],
    "MTI_UNSUPPORTED": [
        Rule("UNSUPPORTED_MESSAGE", "low", "Unsupported message type",
             "The terminal sent a message type the gateway does not accept.",
             "Check the terminal configuration."),
    ],
    "PIN_CRYPTO_ERROR": [
        Rule("FORGED_PIN_BLOCK", "high", "PIN block encrypted with an unknown key",
             "The encrypted PIN could not be opened by the HSM with this terminal's PIN "
             "key: forged block or wrong card.",
             "Check the PIN pad of this terminal (skimmer or key mismatch)."),
    ],
    "PAN_INVALID": [
        Rule("CARD_NUMBER_GUESSING", "medium", "Invalid card numbers: enumeration suspected",
             "Several card numbers failing the Luhn check came from the same terminal.",
             "Watch this terminal for card-number guessing.", threshold=3),
    ],
    "AUTHORIZER_ERROR": [
        Rule("AUTHORIZATION_FAILURE", "high", "Authorization engine failed (payment refused)",
             "The AI / issuer step crashed. The gateway refused the payment (fail closed).",
             "Check the fraud engine service.", category="system"),
    ],
    "LOGIN_FAILED": [
        Rule("LOGIN_BRUTE_FORCE", "high", "Repeated failed logins on one account",
             "Many wrong passwords for the same online banking user.",
             "The account is locked temporarily. Contact the customer if it continues.",
             threshold=5, window=300, category="application"),
    ],
    "OTP_FAILED": [
        Rule("OTP_GUESSING", "high", "Wrong confirmation codes for a transfer",
             "Several wrong one-time codes were entered for the same transfer.",
             "The transfer was cancelled. The session may be hijacked.",
             threshold=3, window=300, category="application"),
    ],
    "LOG_TAMPERED": [
        Rule("LOG_TAMPERED", "critical", "Audit log has been modified",
             "The hash chain of the event log is broken: a line was changed or removed.",
             "Treat the server as compromised and restore the log from a trusted copy.",
             category="system"),
    ],
}

# regles declenchees par les transactions (pas par une raison de securite)
PIN_GUESSING = Rule(
    "PIN_GUESSING", "high", "Wrong PIN entered several times",
    "Three wrong PINs for the same card: someone is guessing the code.",
    "The card PIN is locked by the issuer. The customer must unlock it.",
    threshold=3, window=900, category="fraud")
FRAUD_BLOCKED = Rule(
    "FRAUD_BLOCKED", "high", "Payment refused by the fraud AI",
    "The supervised engine gave this payment a fraud score above the decline threshold.",
    "Contact the cardholder to confirm.", category="fraud")
CARD_UNDER_ATTACK = Rule(
    "CARD_UNDER_ATTACK", "critical", "Card under attack: several payments refused by the AI",
    "The fraud AI refused several payments on the same card in a few minutes.",
    "Freeze the card and contact the cardholder.", threshold=2, window=600, category="fraud")
FRAUD_REVIEW = Rule(
    "FRAUD_REVIEW", "medium", "Unusual payment sent to analyst review",
    "The payment looks unusual but not enough to refuse it. It went through and is "
    "waiting for an analyst and for the customer's confirmation.",
    "Open the case in Case review.", category="fraud")
BEHAVIOUR = Rule(
    "BEHAVIOUR_ANOMALY", "high", "Terminal behaving unlike its usual pattern",
    "No rule was broken, but the volume and mix of messages from this terminal are far "
    "from normal terminal activity (unsupervised behaviour model).",
    "Inspect the terminal: slow flood, card testing or malfunction.", category="network")


@dataclass
class Alert:
    id: str
    rule: str
    severity: str
    title: str
    description: str
    recommendation: str
    category: str
    source: str                 # terminal, carte, adresse ou utilisateur
    source_kind: str            # terminal | card | peer | user | system
    ts: str
    last_ts: str
    count: int = 1
    status: str = "open"        # open | acknowledged
    evidence: list = field(default_factory=list)   # numeros de sequence du journal
    details: dict = field(default_factory=dict)
    touched: float = 0.0        # horloge interne du dernier regroupement

    def to_dict(self) -> dict:
        data = asdict(self)
        data.pop("touched")
        return data


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class IntrusionDetector:
    def __init__(self, on_alert: Callable[[Alert, bool], None] | None = None,
                 clock: Callable[[], float] = time.time, group_window: int = 120):
        self.on_alert = on_alert
        self.clock = clock
        self.group_window = group_window
        self._hits: dict[tuple[str, str], deque] = {}     # (raison, source) -> instants
        self._open: dict[tuple[str, str], Alert] = {}     # (regle, source) -> alerte en cours
        self._n = 0

    # --- entree : chaque evenement du journal ------------------------------------------------
    def ingest(self, event: dict) -> list[Alert]:
        kind = event.get("type")
        if kind == "security":
            return self._security(event)
        if kind == "transaction":
            return self._transaction(event)
        return []

    def _source(self, event: dict) -> tuple[str, str]:
        if event.get("terminal"):
            return str(event["terminal"]), "terminal"
        if event.get("user"):
            return str(event["user"]), "user"
        if event.get("peer"):
            # ('127.0.0.1', 51234) -> l'adresse seule : le port change a chaque connexion
            peer = str(event["peer"]).strip("()").split(",")[0].strip("' \"")
            return peer or "unknown", "peer"
        return "system", "system"

    def _security(self, event: dict) -> list[Alert]:
        reason = event.get("reason")
        rules = RULES.get(reason)
        if not rules:
            return []
        source, source_kind = self._source(event)
        return self._evaluate(reason, rules, source, source_kind, event)

    def _transaction(self, event: dict) -> list[Alert]:
        out = []
        card = event.get("card") or event.get("token") or "unknown"
        details = {k: event.get(k) for k in ("amount", "merchant_name", "merchant_country",
                                              "score_b", "score_a", "reasons", "terminal")}
        if event.get("response_code") in ("55", "75"):   # PIN errone, puis PIN bloque
            out += self._evaluate("TX_BAD_PIN", [PIN_GUESSING], card, "card", event, details)
        if event.get("decision") == "DECLINE":
            out += self._evaluate("TX_DECLINE", [FRAUD_BLOCKED, CARD_UNDER_ATTACK], card, "card",
                                  event, details)
        elif event.get("decision") == "REVIEW":
            out += self._evaluate("TX_REVIEW", [FRAUD_REVIEW], card, "card", event, details)
        return out

    def _evaluate(self, reason: str, rules: list[Rule], source: str, source_kind: str,
                  event: dict, details: dict | None = None) -> list[Alert]:
        now = self.clock()
        hits = self._hits.setdefault((reason, source), deque())
        hits.append(now)
        longest = max(r.window for r in rules)
        while hits and now - hits[0] > longest:
            hits.popleft()

        # La regle la plus grave dont le seuil est atteint l'emporte.
        chosen = None
        for rule in rules:
            if sum(1 for t in hits if now - t <= rule.window) >= rule.threshold:
                chosen = rule
        if chosen is None:
            return []
        return [self._raise(chosen, source, source_kind, event,
                            details or {"detail": event.get("detail")})]

    def raise_alert(self, rule: Rule, source: str, source_kind: str, details: dict | None = None,
                    event: dict | None = None) -> Alert:
        """Alerte levee directement (modele comportemental, verification du journal...).
        on_alert(alerte, nouvelle) : nouvelle = False quand un doublon a ete regroupe."""
        return self._raise(rule, source, source_kind, event or {}, details or {})

    def _raise(self, rule: Rule, source: str, source_kind: str, event: dict,
               details: dict) -> Alert:
        now, key = self.clock(), (rule.id, source)
        current = self._open.get(key)
        if current and now - current.touched <= self.group_window:
            current.count += 1
            current.last_ts = _now_iso()
            current.touched = now
            current.details.update(details)
            if event.get("seq") is not None:
                current.evidence = (current.evidence + [event["seq"]])[-20:]
            alert, fresh = current, False
        else:
            self._n += 1
            alert = Alert(
                id=f"AL-{self._n:05d}", rule=rule.id, severity=rule.severity, title=rule.title,
                description=rule.description, recommendation=rule.recommendation,
                category=rule.category, source=source, source_kind=source_kind,
                ts=_now_iso(), last_ts=_now_iso(),
                evidence=[event["seq"]] if event.get("seq") is not None else [],
                details=dict(details), touched=now)
            self._open[key] = alert
            fresh = True
        if self.on_alert:
            self.on_alert(alert, fresh)
        return alert

    def reset(self) -> None:
        self._hits.clear()
        self._open.clear()
