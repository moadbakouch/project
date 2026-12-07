"""Scores de risque par commercant et par terminal, calcules sur les paiements observes.

Le score (0 a 100) est un taux pondere et lisse :

    100 * (1,0 * fraudes confirmees + 0,6 * refus de l'IA + 0,25 * revues
           + 0,5 * evenements de securite du terminal) / (paiements + LISSAGE)

Le lissage evite qu'un commercant vu une seule fois monte a 100. Les fraudes confirmees
viennent de la boucle de retour (verdict de l'analyste ou reponse du client).
"""

from __future__ import annotations

from secumon.ml import decision

SMOOTHING = 5
W_FRAUD, W_DECLINE, W_REVIEW, W_SECURITY = 1.0, 0.6, 0.25, 0.5
HIGH, MEDIUM = 40, 15


def level_of(score: float) -> str:
    return "high" if score >= HIGH else "medium" if score >= MEDIUM else "low"


def _empty(key: str, label: str | None) -> dict:
    return {"id": key, "label": label or key, "payments": 0, "amount": 0.0, "ai_declined": 0,
            "reviewed": 0, "issuer_declined": 0, "confirmed_fraud": 0, "confirmed_legit": 0,
            "security_events": 0}


def _finish(rows: dict[str, dict]) -> list[dict]:
    out = []
    for row in rows.values():
        weighted = (W_FRAUD * row["confirmed_fraud"] + W_DECLINE * row["ai_declined"]
                    + W_REVIEW * row["reviewed"] + W_SECURITY * row["security_events"])
        # Une fraude confirmee etait deja comptee comme refus ou revue : pas de double compte.
        weighted -= min(row["confirmed_fraud"], row["ai_declined"]) * W_DECLINE
        score = min(100.0, 100.0 * weighted / (row["payments"] + SMOOTHING))
        row["amount"] = round(row["amount"], 2)
        row["score"] = round(score, 1)
        row["level"] = level_of(score)
        out.append(row)
    out.sort(key=lambda r: (-r["score"], -r["payments"], r["id"]))
    return out


def risk_tables(records, security_by_terminal: dict[str, int] | None = None,
                terminal_labels: dict[str, str] | None = None) -> dict:
    """records : paiements notes et rattaches au journal (secumon.fraud.shadow.Scored)."""
    merchants: dict[str, dict] = {}
    terminals: dict[str, dict] = {}
    labels = terminal_labels or {}
    for r in records:
        if r.seq is None:
            continue
        targets = []
        if r.merchant:
            targets.append(merchants.setdefault(r.merchant, _empty(r.merchant, r.merchant_name)))
        if r.terminal:
            targets.append(terminals.setdefault(r.terminal,
                                                _empty(r.terminal, labels.get(r.terminal))))
        for row in targets:
            row["payments"] += 1
            row["amount"] += r.amount or 0.0
            if r.action == decision.DECLINE:
                row["ai_declined"] += 1
            elif r.action == decision.REVIEW:
                row["reviewed"] += 1
            if r.action != decision.DECLINE and r.response_code not in (None, "00"):
                row["issuer_declined"] += 1
            if r.label is True:
                row["confirmed_fraud"] += 1
            elif r.label is False:
                row["confirmed_legit"] += 1
    for terminal, count in (security_by_terminal or {}).items():
        row = terminals.setdefault(terminal, _empty(terminal, labels.get(terminal)))
        row["security_events"] += count
    return {"merchants": _finish(merchants), "terminals": _finish(terminals),
            "weights": {"fraud": W_FRAUD, "ai_declined": W_DECLINE, "reviewed": W_REVIEW,
                        "security": W_SECURITY, "smoothing": SMOOTHING},
            "levels": {"high": HIGH, "medium": MEDIUM}}
