"""Modele comportemental des terminaux (M4, IA non supervisee).

Les regles ne voient que ce qu'elles connaissent. Ce modele apprend a quoi ressemble
l'activite NORMALE d'un terminal sur une fenetre de 30 secondes, puis donne un score a
chaque fenetre observee : plus le score est eleve, plus la fenetre est inhabituelle.
Exemples que les regles ne voient pas : un flood lent qui reste juste sous la limite de
debit, ou un terminal qui essaie des dizaines de cartes differentes presque toutes refusees.

Reference d'entrainement : fenetres simulees d'un terminal de commerce (quelques paiements
par minute, peu de refus). En production on l'entrainerait sur l'historique reel du parc.
"""

from __future__ import annotations

import math
import random
import time
from collections import deque
from typing import Callable

import numpy as np
from sklearn.ensemble import IsolationForest

WINDOW = 30.0
FEATURES = ("messages", "security_events", "declined", "distinct_cards", "peak_per_second",
            "log_mean_amount")
MIN_MESSAGES = 8     # en dessous, un terminal calme ne declenche jamais d'alerte


def _poisson(rng: random.Random, lam: float) -> int:
    limit, k, p = math.exp(-lam), 0, 1.0
    while True:
        p *= rng.random()
        if p <= limit:
            return k
        k += 1


def baseline_windows(n: int = 4000, seed: int = 42) -> np.ndarray:
    """Fenetres normales simulees : 0 a ~6 paiements par 30 s, rares refus, rares erreurs."""
    rng = random.Random(seed)
    rows = []
    for _ in range(n):
        messages = _poisson(rng, rng.choice([0.5, 1.0, 1.5, 2.5]))
        declined = sum(rng.random() < 0.06 for _ in range(messages))
        security = 1 if rng.random() < 0.01 else 0
        distinct = max(0, messages - (1 if messages > 2 and rng.random() < 0.1 else 0))
        peak = 0 if messages == 0 else 1 if messages < 3 or rng.random() < 0.8 else 2
        amount = math.log1p(rng.lognormvariate(math.log(180), 0.8)) if messages else 0.0
        rows.append([messages, security, declined, distinct, peak, amount])
    return np.asarray(rows, dtype=float)


class TerminalBehaviourModel:
    def __init__(self, seed: int = 42, clock: Callable[[], float] = time.time):
        self.clock = clock
        base = baseline_windows(seed=seed)
        self.model = IsolationForest(n_estimators=150, max_samples=512, random_state=seed)
        self.model.fit(base)
        # Une foret d'isolation sature : au-dela du jamais-vu, le score ne monte presque plus.
        # Seuil d'alerte = 1 fenetre normale sur 1000 ; seuil critique = plus anormal que
        # TOUTE la reference normale.
        scores = -self.model.score_samples(base)
        self.threshold = float(np.quantile(scores, 0.999))
        self.critical = float(scores.max())
        self._events: dict[str, deque] = {}       # terminal -> (instant, type, refuse, carte, montant)
        self._last_alert: dict[str, float] = {}

    def observe(self, event: dict) -> None:
        terminal = event.get("terminal")
        if not terminal or event.get("type") not in ("transaction", "security"):
            return
        declined = event.get("type") == "transaction" and event.get("response_code") != "00"
        self._events.setdefault(terminal, deque()).append(
            (self.clock(), event["type"], declined, event.get("token"),
             float(event.get("amount") or 0.0)))

    def window(self, terminal: str) -> dict | None:
        now, rows = self.clock(), self._events.get(terminal)
        if not rows:
            return None
        while rows and now - rows[0][0] > WINDOW:
            rows.popleft()
        tx = [r for r in rows if r[1] == "transaction"]
        per_second: dict[int, int] = {}
        for r in rows:
            per_second[int(r[0])] = per_second.get(int(r[0]), 0) + 1
        amounts = [r[4] for r in tx if r[4] > 0]
        return {
            "messages": len(rows),
            "security_events": sum(r[1] == "security" for r in rows),
            "declined": sum(r[2] for r in tx),
            "distinct_cards": len({r[3] for r in tx if r[3]}),
            "peak_per_second": max(per_second.values(), default=0),
            "log_mean_amount": math.log1p(sum(amounts) / len(amounts)) if amounts else 0.0,
        }

    def score(self, window: dict) -> float:
        x = np.asarray([[window[f] for f in FEATURES]], dtype=float)
        return float(-self.model.score_samples(x)[0])

    def check(self, cooldown: float = 60.0) -> list[tuple[str, float, dict]]:
        """Terminaux anormaux en ce moment : [(terminal, score, fenetre)]."""
        now, out = self.clock(), []
        for terminal in list(self._events):
            w = self.window(terminal)
            if not w or w["messages"] < MIN_MESSAGES:
                continue
            s = self.score(w)
            if s >= self.threshold and now - self._last_alert.get(terminal, 0) > cooldown:
                self._last_alert[terminal] = now
                out.append((terminal, s, w))
        return out

    def reset(self) -> None:
        self._events.clear()
        self._last_alert.clear()
