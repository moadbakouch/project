"""Tableaux de bord du SOC (M5) : series temporelles calculees a partir du journal d'evenements.

- attaques par tranche de temps : evenements de securite (par raison) et paiements refuses
  par l'IA antifraude ;
- argent protege : montant des paiements refuses par l'IA (decision DECLINE) ;
- argent perdu : montant des paiements ACCEPTES puis confirmes comme fraude (dossier de revue
  clos "confirmed_fraud" : le client est rembourse, la perte est pour la banque) ;
- delai d'acquittement des alertes, par gravite.
Une fraude que personne n'a signalee n'apparait nulle part : elle est par definition inconnue.
"""

from __future__ import annotations

import statistics
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

GRANULARITIES = {"minute": (60, 60), "hour": (3600, 24)}     # nom -> (secondes, nb de tranches)
SEVERITIES = ("critical", "high", "medium", "low")


def _epoch(iso: str | None) -> float | None:
    try:
        stamp = datetime.fromisoformat(str(iso).replace("Z", "+00:00"))
    except ValueError:
        return None
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    return stamp.timestamp()


class SocMetrics:
    def __init__(self):
        # minute (epoch // 60) -> compteurs / montants
        self.counts: dict[int, Counter] = defaultdict(Counter)
        self.reasons: dict[int, Counter] = defaultdict(Counter)
        self.amounts: dict[int, Counter] = defaultdict(Counter)
        self.totals: Counter = Counter()
        self.money: Counter = Counter()

    # --- alimentation : abonne du journal d'evenements -------------------------------------------
    def ingest(self, event: dict) -> None:
        ts = _epoch(event.get("ts"))
        if ts is None:
            return
        minute, kind = int(ts // 60), event.get("type")
        if kind == "security":
            self.counts[minute]["security"] += 1
            self.reasons[minute][event.get("reason") or "UNKNOWN"] += 1
            self.totals["security"] += 1
        elif kind == "transaction":
            amount = float(event.get("amount") or 0)
            approved = event.get("response_code") == "00"
            self.counts[minute]["approved" if approved else "declined"] += 1
            self.totals["approved" if approved else "declined"] += 1
            if event.get("decision") == "DECLINE":
                self.counts[minute]["fraud_declined"] += 1
                self.totals["fraud_declined"] += 1
                self.amounts[minute]["protected"] += amount
                self.money["protected"] += amount

    def record_loss(self, amount: float, ts: float) -> None:
        """Paiement accepte puis confirme comme fraude."""
        self.amounts[int(ts // 60)]["lost"] += amount
        self.money["lost"] += amount
        self.totals["fraud_confirmed"] += 1

    # --- lecture ------------------------------------------------------------------------------------
    def series(self, granularity: str, now: float) -> list[dict]:
        size, buckets = GRANULARITIES[granularity]
        last = int(now // size)
        out = []
        for index in range(last - buckets + 1, last + 1):
            minutes = range(index * size // 60, (index + 1) * size // 60)
            counts, reasons, amounts = Counter(), Counter(), Counter()
            for minute in minutes:
                if minute in self.counts:
                    counts.update(self.counts[minute])
                if minute in self.reasons:
                    reasons.update(self.reasons[minute])
                if minute in self.amounts:
                    amounts.update(self.amounts[minute])
            start = datetime.fromtimestamp(index * size, timezone.utc)
            out.append({
                "start": start.isoformat(timespec="seconds"),
                "end": (start + timedelta(seconds=size)).isoformat(timespec="seconds"),
                "attacks": counts["security"] + counts["fraud_declined"],
                "security": counts["security"], "fraud_declined": counts["fraud_declined"],
                "approved": counts["approved"], "declined": counts["declined"],
                "protected": round(amounts["protected"], 2), "lost": round(amounts["lost"], 2),
                "reasons": dict(reasons)})
        return out

    @staticmethod
    def acknowledgement(alerts, created: dict, acked: dict, now: float) -> dict:
        """Delai entre la levee d'une alerte et son acquittement (secondes), par gravite."""
        delays: dict[str, list[float]] = defaultdict(list)
        waiting: dict[str, list[float]] = defaultdict(list)
        for alert in alerts:
            start = created.get(alert.id)
            if start is None:
                continue
            if alert.id in acked:
                delays[alert.severity].append(max(0.0, acked[alert.id][0] - start))
            elif alert.status == "open":
                waiting[alert.severity].append(max(0.0, now - start))
        every = [d for values in delays.values() for d in values]
        still = [d for values in waiting.values() for d in values]

        def stats(values: list[float]) -> dict:
            if not values:
                return {"count": 0, "mean": None, "median": None, "max": None}
            return {"count": len(values), "mean": round(statistics.fmean(values), 1),
                    "median": round(statistics.median(values), 1), "max": round(max(values), 1)}

        return {"acknowledged": stats(every),
                "by_severity": {s: {**stats(delays[s]), "open": len(waiting[s])} for s in SEVERITIES},
                "open": len(still), "oldest_open": round(max(still), 1) if still else None}

    def summary(self) -> dict:
        protected, lost = round(self.money["protected"], 2), round(self.money["lost"], 2)
        return {"totals": dict(self.totals), "protected": protected, "lost": lost,
                "protected_share": round(protected / (protected + lost), 4) if protected + lost else None}
