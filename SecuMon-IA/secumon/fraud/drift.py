"""Suivi de derive : indice de stabilite de population (PSI) entre une reference (ce que le
modele voyait a l'entrainement) et le trafic recent.

    PSI = somme sur les classes de (p_recent - p_ref) * ln(p_recent / p_ref)

Lecture habituelle : < 0,10 stable ; 0,10 a 0,25 a surveiller ; > 0,25 derive.
Les classes sont les deciles de la reference ; une valeur manquante forme sa propre classe
(une hausse des valeurs manquantes est elle-meme une derive).
"""

from __future__ import annotations

import math

import numpy as np

WATCH, DRIFT = 0.10, 0.25
MIN_RECENT = 30
EPSILON = 1e-4

# Variable -> libelle affiche. Les deux scores d'abord : ce sont eux qui decident.
MONITORED = {
    "score_b": "Score du moteur B", "score_a": "Score du moteur A",
    "amount": "Montant", "amt_ratio_avg_90d": "Montant / moyenne sur 90 jours",
    "n_tx_1h": "Paiements dans l'heure", "n_tx_24h": "Paiements en 24 h",
    "secs_since_prev": "Secondes depuis le paiement précédent",
    "dist_home_km": "Distance du domicile", "speed_kmh": "Vitesse depuis le précédent",
    "country_new": "Nouveau pays", "merchant_new": "Nouveau commerçant",
    "mcc_new": "Nouveau type de commerce", "online": "Part des paiements en ligne",
}


def _numbers(values) -> np.ndarray:
    return np.array([np.nan if v is None else float(v) for v in values], dtype=float)


def make_bins(reference) -> np.ndarray:
    """Bornes internes : deciles distincts de la reference (valeurs manquantes ignorees)."""
    ref = _numbers(reference)
    ref = ref[~np.isnan(ref)]
    if not len(ref):
        return np.array([])
    edges = np.unique(np.quantile(ref, np.linspace(0.1, 0.9, 9)))
    if len(np.unique(ref)) <= 2:                       # variable binaire : une seule borne
        edges = np.array([(ref.min() + ref.max()) / 2]) if ref.min() != ref.max() else np.array([])
    return edges


def shares(values, edges: np.ndarray) -> np.ndarray:
    """Part de chaque classe ; la derniere classe est celle des valeurs manquantes."""
    x = _numbers(values)
    missing = np.isnan(x)
    counts = np.bincount(np.searchsorted(edges, x[~missing], side="right"),
                         minlength=len(edges) + 1).astype(float)
    counts = np.append(counts, missing.sum())
    return counts / max(1, len(x))


def psi(reference_shares: np.ndarray, recent_shares: np.ndarray) -> float:
    p = np.clip(reference_shares, EPSILON, None)
    q = np.clip(recent_shares, EPSILON, None)
    return float(np.sum((q - p) * np.log(q / p)))


def status_of(value: float) -> str:
    return "drift" if value > DRIFT else "watch" if value > WATCH else "stable"


class Reference:
    """Distributions de reference figees (une par variable suivie)."""

    def __init__(self, columns: dict[str, list]):
        self.size = len(next(iter(columns.values()))) if columns else 0
        self.bins = {name: make_bins(values) for name, values in columns.items()}
        self.shares = {name: shares(values, self.bins[name]) for name, values in columns.items()}
        self.means = {name: _mean(values) for name, values in columns.items()}

    def report(self, recent: dict[str, list]) -> dict:
        n = len(next(iter(recent.values()))) if recent else 0
        if n < MIN_RECENT:
            return {"ready": False, "recent": n, "needed": MIN_RECENT, "reference": self.size,
                    "rows": [], "status": "stable", "drifted": []}
        rows = []
        for name, label in MONITORED.items():
            if name not in self.shares or name not in recent:
                continue
            value = psi(self.shares[name], shares(recent[name], self.bins[name]))
            rows.append({"name": name, "label": label, "psi": round(value, 4),
                         "status": status_of(value), "reference_mean": self.means[name],
                         "recent_mean": _mean(recent[name])})
        drifted = [r["name"] for r in rows if r["status"] == "drift"]
        # Alerte si un score derive, ou si plusieurs variables d'entree derivent ensemble.
        scores = [n_ for n_ in drifted if n_.startswith("score_")]
        overall = "drift" if scores or len(drifted) >= 3 else (
            "watch" if drifted or any(r["status"] == "watch" for r in rows) else "stable")
        return {"ready": True, "recent": n, "needed": MIN_RECENT, "reference": self.size,
                "rows": rows, "status": overall, "drifted": drifted}


def _mean(values) -> float | None:
    x = _numbers(values)
    x = x[~np.isnan(x)]
    if not len(x):
        return None
    m = float(x.mean())
    return round(m, 4) if math.isfinite(m) else None


def columns_from_features(rows: list[dict], score_b, score_a) -> dict[str, list]:
    """Colonnes suivies a partir de vecteurs de features (dict) et des scores associes."""
    out = {"score_b": list(score_b), "score_a": list(score_a)}
    for name in MONITORED:
        if name in out:
            continue
        if name == "online":
            out[name] = [1.0 if r.get("channel") == "online" else 0.0 for r in rows]
        else:
            out[name] = [r.get(name) for r in rows]
    return out
