"""Boucle de retour : les verdicts de l'analyste et les reponses du client deviennent des
etiquettes, ajoutees au jeu d'entrainement pour produire un modele CANDIDAT.

Le candidat ne remplace jamais le modele en service de lui-meme : il est compare (jeu de test
synthetique + paiements etiquetes), peut tourner en mode ombre, puis est promu explicitement
par l'analyste. Rien n'est ecrit dans le cache des modeles de demonstration.
"""

from __future__ import annotations

import threading

import numpy as np
import pandas as pd

from secumon.fraud import synthetic
from secumon.fraud.scorer import FraudScorer
from secumon.ml import decision
from secumon.ml.features import gold
from secumon.ml.models import anomaly, dataset

LABEL_WEIGHT = 20.0          # un paiement reel etiquete pese autant que 20 lignes synthetiques
_FRAMES: dict[tuple, pd.DataFrame] = {}
_FRAME_LOCK = threading.Lock()


def demo_frame(seed: int = 42) -> pd.DataFrame:
    """Table gold du monde synthetique (celle de l'entrainement de demonstration). Construite
    une fois par processus (quelques secondes), puis partagee : elle est deterministe."""
    key = (seed, synthetic.GENERATOR_VERSION)
    with _FRAME_LOCK:
        if key not in _FRAMES:
            _FRAMES[key] = synthetic.training_frame(synthetic.simulate_population(seed=seed))
        return _FRAMES[key]


def labelled_frame(records) -> pd.DataFrame:
    """Paiements etiquetes -> lignes au format gold (split 'train')."""
    rows = []
    for r in records:
        if r.label is None:
            continue
        row = {c: r.features.get(c) for c in gold.FEATURE_COLUMNS}
        row.update(is_fraud=bool(r.label), split="train")
        rows.append(row)
    df = pd.DataFrame(rows, columns=gold.FEATURE_COLUMNS + ["is_fraud", "split"])
    for c in gold.NUMERIC_FEATURES:
        df[c] = pd.to_numeric(df[c], errors="coerce").astype("float64")
    for c in gold.CATEGORICAL_FEATURES:
        df[c] = df[c].astype(str)
    return df


def train_candidate(live: FraudScorer, records, seed: int = 42,
                    weight: float = LABEL_WEIGHT) -> FraudScorer:
    """Reentraine le moteur B sur monde synthetique + etiquettes. Le moteur A est conserve
    (non supervise : les etiquettes ne le concernent pas). Seuils recalibres sur la validation."""
    extra = labelled_frame(records)
    scorer, _, _ = FraudScorer.train_on_frame(
        demo_frame(seed), seed, extra=extra if len(extra) else None, extra_weight=weight,
        model_a=live.model_a)
    scorer.meta["candidate"] = True          # "source" reste "demo" : memes donnees de base
    scorer.meta["engine_b"] = "lightgbm (monde synthétique + retours)"
    scorer.meta["engine_a"] = live.meta.get("engine_a")
    return scorer


def batch_scores(scorer: FraudScorer, df: pd.DataFrame) -> tuple[np.ndarray, np.ndarray]:
    return (scorer.model_b.predict(dataset.features_frame(df, scorer.categories)),
            anomaly.anomaly_score(scorer.model_a, anomaly.anomaly_matrix(df)))


def outcome(actions: np.ndarray, is_fraud: np.ndarray) -> dict:
    """Bilan d'une politique sur un jeu etiquete."""
    y = np.asarray(is_fraud, dtype=bool)
    return {
        "frauds": int(y.sum()), "legit": int((~y).sum()),
        "fraud_declined": int(((actions == decision.DECLINE) & y).sum()),
        "fraud_reviewed": int(((actions == decision.REVIEW) & y).sum()),
        "fraud_missed": int(((actions == decision.APPROVE) & y).sum()),
        "legit_declined": int(((actions == decision.DECLINE) & ~y).sum()),
        "legit_reviewed": int(((actions == decision.REVIEW) & ~y).sum()),
    }


def on_labels(scorer: FraudScorer, records) -> dict:
    """Decisions d'un modele sur les paiements etiquetes (attention : pour le candidat ce
    sont des exemples vus a l'entrainement, la mesure est donc optimiste)."""
    labelled = [r for r in records if r.label is not None]
    if not labelled:
        return outcome(np.array([], dtype=object), np.array([], dtype=bool))
    actions = np.array([scorer.score(r.features).action for r in labelled], dtype=object)
    return outcome(actions, np.array([r.label for r in labelled], dtype=bool))


def summary(scorer: FraudScorer) -> dict:
    meta = scorer.meta
    return {"source": meta.get("source"), "engine_b": meta.get("engine_b"),
            "engine_a": meta.get("engine_a"), "best_iteration": meta.get("best_iteration"),
            "train_seconds": meta.get("train_seconds"), "rows": meta.get("rows"),
            "feedback": meta.get("feedback"),
            "policy": {k: float(getattr(scorer.policy, k)) for k in decision.POLICY_KEYS},
            "validation": meta.get("validation"), "test": meta.get("test")}
