"""Observation du scoring en production et mode ombre.

ObservedScorer s'intercale entre le pipeline d'autorisation et le modele en service :
- la decision renvoyee est TOUJOURS celle du modele en service, inchangee ;
- chaque paiement note est garde en memoire (features completes, scores bruts) : c'est la
  matiere de la boucle de retour, du suivi de derive, de l'apercu des seuils et des scores de
  risque ;
- si un modele candidat est en mode ombre, il note le meme paiement APRES la decision. Son
  resultat est seulement enregistre ; une erreur du candidat est comptee, jamais propagee.
"""

from __future__ import annotations

import logging
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Callable

from secumon.ml import decision

log = logging.getLogger("secumon.fraud.shadow")

ORDER = {decision.APPROVE: 0, decision.REVIEW: 1, decision.DECLINE: 2}


@dataclass
class Scored:
    """Un paiement note par le modele en service."""
    n: int
    at: float
    features: dict
    score_b: float
    score_a: float
    action: str
    triggered_by: str | None
    shadow: dict | None = None          # {"score_b", "score_a", "action"} du candidat
    # Renseignes quand l'evenement du journal correspondant arrive :
    seq: int | None = None
    ts: str | None = None
    card: str | None = None
    user: str | None = None
    terminal: str | None = None
    merchant: str | None = None
    merchant_name: str | None = None
    amount: float | None = None
    response_code: str | None = None
    # Boucle de retour :
    label: bool | None = None           # True = fraude confirmee, False = legitime
    label_source: str | None = None     # analyst | customer | manual

    def public(self) -> dict:
        return {"n": self.n, "seq": self.seq, "ts": self.ts, "card": self.card, "user": self.user,
                "terminal": self.terminal, "merchant": self.merchant_name or self.merchant,
                "amount": self.amount, "response_code": self.response_code,
                "score_b": round(self.score_b, 4), "score_a": round(self.score_a, 4),
                "decision": self.action, "label": self.label, "label_source": self.label_source,
                "shadow": self.shadow}


@dataclass
class ScoreBook:
    """Memoire bornee des paiements notes + etat du mode ombre."""
    capacity: int = 2000
    records: deque = field(default_factory=deque)
    shadow_scorer: object | None = None
    shadow_errors: int = 0
    shadow_since: int = 0               # numero du premier paiement vu par le candidat
    listeners: list = field(default_factory=list)
    _n: int = 0

    def observe(self, features: dict, result) -> Scored:
        self._n += 1
        record = Scored(self._n, time.time(), dict(features), float(result.score_b),
                        float(result.score_a), result.action, result.triggered_by)
        self.records.append(record)
        while len(self.records) > self.capacity:
            self.records.popleft()
        if self.shadow_scorer is not None:
            try:
                ghost = self.shadow_scorer.score(features)
                record.shadow = {"score_b": round(float(ghost.score_b), 4),
                                 "score_a": round(float(ghost.score_a), 4),
                                 "action": ghost.action}
            except Exception:                                  # noqa: BLE001
                self.shadow_errors += 1
                log.exception("Le modele candidat (mode ombre) a echoue ; decision inchangee")
        for listener in self.listeners:
            try:
                listener(record)
            except Exception:                                  # noqa: BLE001
                log.exception("Abonne du carnet de scores en erreur")
        return record

    # --- rapprochement avec le journal d'evenements ---------------------------------------------
    def link(self, event: dict) -> Scored | None:
        """Rattache l'evenement 'transaction' au paiement note correspondant. Le scoring et
        l'ecriture du journal ont lieu dans le meme appel synchrone de la passerelle : c'est
        normalement le dernier paiement non rattache ; les scores servent de verification."""
        if event.get("type") != "transaction" or event.get("decision") is None:
            return None
        for record in reversed(self.records):
            if record.seq is not None:
                break
            if (record.action == event.get("decision")
                    and round(record.score_b, 4) == event.get("score_b")
                    and round(record.score_a, 4) == event.get("score_a")):
                record.seq, record.ts = event.get("seq"), event.get("ts")
                record.card, record.user = event.get("card"), event.get("user")
                record.terminal, record.merchant = event.get("terminal"), event.get("merchant")
                record.merchant_name = event.get("merchant_name")
                record.amount = float(event.get("amount") or 0)
                record.response_code = event.get("response_code")
                return record
        return None

    def by_seq(self, seq: int) -> Scored | None:
        return next((r for r in reversed(self.records) if r.seq == seq), None)

    # --- mode ombre ---------------------------------------------------------------------------
    def start_shadow(self, scorer) -> None:
        self.shadow_scorer, self.shadow_errors, self.shadow_since = scorer, 0, self._n + 1

    def stop_shadow(self) -> None:
        self.shadow_scorer = None

    def shadow_report(self, limit: int = 30) -> dict:
        seen = [r for r in self.records if r.shadow is not None and r.n >= self.shadow_since]
        same = [r for r in seen if r.shadow["action"] == r.action]
        stricter = [r for r in seen if ORDER[r.shadow["action"]] > ORDER[r.action]]
        looser = [r for r in seen if ORDER[r.shadow["action"]] < ORDER[r.action]]
        labelled = [r for r in seen if r.label is not None]

        def caught(records, key):
            return sum(1 for r in records if r.label and key(r) != decision.APPROVE)

        def refused(records, key):
            return sum(1 for r in records if r.label is False and key(r) == decision.DECLINE)

        return {
            "active": self.shadow_scorer is not None, "errors": self.shadow_errors,
            "seen": len(seen), "agree": len(same),
            "agreement": round(len(same) / len(seen), 4) if seen else None,
            "stricter": len(stricter), "looser": len(looser),
            "labelled": {
                "count": len(labelled), "frauds": sum(1 for r in labelled if r.label),
                "live_caught": caught(labelled, lambda r: r.action),
                "shadow_caught": caught(labelled, lambda r: r.shadow["action"]),
                "live_false_declines": refused(labelled, lambda r: r.action),
                "shadow_false_declines": refused(labelled, lambda r: r.shadow["action"]),
            },
            "disagreements": [r.public() for r in reversed(seen)
                              if r.shadow["action"] != r.action][:limit],
        }


class ObservedScorer:
    """Meme interface que FraudScorer pour le pipeline. `live` est relu a chaque paiement :
    promouvoir un modele = changer ce que renvoie `live`, sans toucher au pipeline."""

    def __init__(self, live: Callable[[], object], book: ScoreBook):
        self._live, self.book = live, book

    def score(self, features: dict):
        result = self._live().score(features)
        try:
            self.book.observe(features, result)
        except Exception:                                      # noqa: BLE001
            log.exception("Observation du score en erreur ; decision inchangee")
        return result

    def __getattr__(self, name):
        return getattr(self._live(), name)
