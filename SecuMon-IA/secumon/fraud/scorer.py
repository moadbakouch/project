"""Scoring fraude en temps reel : moteur B (LightGBM) + moteur A (Isolation Forest)
+ moteur de decision (secumon.ml.decision), avec les raisons lisibles par un analyste.

Deux sources de modeles :
- "demo" (defaut) : modeles entraines au premier demarrage sur le monde synthetique
  (secumon.fraud.synthetic), mis en cache dans data/processed/ ; seuils calibres avec les
  memes fonctions que le notebook 10 ;
- "ibm" (SECUMON_MODELS=ibm) : modeles des notebooks 07 a 10 s'ils sont presents dans
  data/processed/models/ avec la politique figee config/decision.yaml.
"""

from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass
from pathlib import Path

import numpy as np
import pandas as pd

from secumon.fraud import synthetic
from secumon.common.fr import money, num, plural
from secumon.ml import decision
from secumon.ml.features import gold
from secumon.ml.models import anomaly, dataset

log = logging.getLogger("secumon.fraud")

DEMO_REVIEW_RATE, DEMO_SHARE_B = 0.01, 0.5
LGB_PARAMS = {            # parametres du notebook 07 ; min_child_samples reduit (petit jeu)
    "objective": "binary", "metric": "average_precision", "learning_rate": 0.05,
    "num_leaves": 63, "min_child_samples": 40, "feature_fraction": 0.8,
    "bagging_fraction": 0.8, "bagging_freq": 1, "lambda_l2": 1.0, "num_threads": 2,
    "seed": 42, "verbosity": -1, "deterministic": True, "force_row_wise": True,
}

# feature -> phrase lisible affichee dans l'interface. Une phrase decrit un FAIT
# mesure ; None = la valeur n'a rien de parlant, on ne l'affiche pas.
CHANNEL_NAMES = {"chip": "puce", "swipe": "piste magnétique", "online": "en ligne"}


def _speed(v):
    if v > 900:
        return f"Déplacement impossible : {num(v)} km/h depuis le dernier achat en magasin"
    return f"Déplacement à {num(v)} km/h depuis le dernier achat en magasin" if v > 80 else None


def _ratio(v):
    if v >= 1.5:
        return f"Montant égal à {num(v, 1)} fois la moyenne de cette carte sur 90 jours"
    return f"Montant très faible pour cette carte ({num(v * 100)} % de sa moyenne sur 90 jours)" if v <= 0.25 else None


def _since(v):
    if v < 1:
        return "Moins d'une seconde après la transaction précédente"
    if v < 120:
        return f"Seulement {v:.0f} s après la transaction précédente"
    return f"{v / 60:.0f} min après la transaction précédente" if v < 3600 else None


def _shop_type(v):
    label = synthetic.MCCS.get(int(v), ("",))[0] if str(v).isdigit() else ""
    return f"Type de commerce : {label} (MCC {v})" if label else f"Type de commerce : MCC {v}"


REASONS = {
    "speed_kmh": _speed,
    "dist_prev_km": lambda v: f"À {num(v)} km du dernier achat en magasin" if v > 50 else None,
    "dist_home_km": lambda v: f"À {num(v)} km du domicile" if v > 50 else None,
    "country_new": lambda v: "Tout premier achat dans ce pays",
    "merchant_new": lambda v: "Commerçant jamais vu pour ce client",
    "mcc_new": lambda v: "Type de commerce jamais utilisé par ce client",
    "amt_ratio_avg_90d": _ratio,
    "amt_zscore_90d": lambda v: f"Montant très inhabituel pour cette carte (z-score {num(v, 1)})" if abs(v) >= 2 else None,
    "amount": lambda v: f"Montant de la transaction : {money(v)}",
    "n_tx_1h": lambda v: f"{v:.0f} autres transactions dans la dernière heure" if v >= 2 else None,
    "n_tx_24h": lambda v: f"{v:.0f} autres transactions dans les dernières 24 h" if v >= 4 else None,
    "n_tx_7d": lambda v: f"{v:.0f} transactions dans les 7 derniers jours" if v >= 20 else None,
    "amt_sum_1h": lambda v: f"{num(v)} déjà tentés dans la dernière heure" if v > 0 else None,
    "amt_sum_24h": lambda v: f"{num(v)} déjà tentés dans les dernières 24 h" if v > 0 else None,
    "n_err_24h": lambda v: (f"{plural(v, 'tentative échouée', 'tentatives échouées')} (code PIN, solde...) "
                           "dans les dernières 24 h") if v >= 1 else None,
    "secs_since_prev": _since,
    "hours_since_prev_phys": lambda v: None,
    "hour": lambda v: f"Heure de la journée : {v:.0f} h",
    "channel": lambda v: f"Canal de paiement : {CHANNEL_NAMES.get(v, v)}",
    "mcc": lambda v: _shop_type(v),
}


@dataclass(frozen=True)
class ScoreResult:
    score_b: float
    score_a: float
    action: str                 # APPROVE | REVIEW | DECLINE
    reasons: list[str]
    triggered_by: str | None    # "B", "A", "B+A" ou None

    def as_fields(self) -> dict:
        return {"decision": self.action, "score_b": round(self.score_b, 4),
                "score_a": round(self.score_a, 4), "reasons": self.reasons,
                "triggered_by": self.triggered_by}


def _frame(features: dict) -> pd.DataFrame:
    row = {}
    for c in gold.NUMERIC_FEATURES:
        v = features.get(c)
        row[c] = np.nan if v is None else float(v)
    for c in gold.CATEGORICAL_FEATURES:
        row[c] = str(features[c])
    return pd.DataFrame([row])


class FraudScorer:
    def __init__(self, model_b, categories: dict, model_a, policy: decision.DecisionPolicy,
                 meta: dict):
        self.model_b, self.categories, self.model_a = model_b, categories, model_a
        self.policy, self.meta = policy, meta

    # --- scoring ---------------------------------------------------------------------------
    def score(self, features: dict) -> ScoreResult:
        df = _frame(features)
        X = dataset.features_frame(df, self.categories)
        score_b = float(self.model_b.predict(X)[0])
        score_a = float(anomaly.anomaly_score(self.model_a, anomaly.anomaly_matrix(df))[0])
        action = decision.decide(score_b, score_a, self.policy)
        by_b = score_b >= self.policy.review_b
        by_a = score_a >= self.policy.review_a
        triggered = "B+A" if by_b and by_a else "B" if by_b else "A" if by_a else None
        reasons = self._reasons(features, X, by_a) if action != decision.APPROVE else []
        return ScoreResult(score_b, score_a, action, reasons, triggered)

    def _reasons(self, features: dict, X: pd.DataFrame, by_a: bool) -> list[str]:
        """Raisons = features qui poussent le plus le score B vers la fraude (contributions
        SHAP de LightGBM), completees par les signaux de nouveaute si le moteur A a declenche."""
        contrib = self.model_b.predict(X, pred_contrib=True)[0][:-1]
        order = np.argsort(contrib)[::-1]
        names, out = list(X.columns), []
        for i in order[:6]:
            if contrib[i] <= 0 or len(out) >= 4:
                break
            text = self._phrase(names[i], features.get(names[i]))
            if text:
                out.append(text)
        if by_a:
            for name in ("speed_kmh", "country_new", "merchant_new", "mcc_new", "dist_home_km"):
                value = features.get(name)
                unusual = (value is True or (name == "speed_kmh" and (value or 0) > 900)
                           or (name == "dist_home_km" and (value or 0) > 500))
                text = self._phrase(name, value) if unusual else None
                if text and text not in out and len(out) < 5:
                    out.append(text)
            if not out:
                out.append("Combinaison inhabituelle de nouveauté et de géographie (moteur d'anomalies A)")
        return out

    @staticmethod
    def _phrase(name: str, value) -> str | None:
        render = REASONS.get(name)
        if render is None or value is None or value is False:
            return None
        if isinstance(value, float) and np.isnan(value):
            return None
        return render(value)

    # --- chargement / entrainement -----------------------------------------------------------
    @classmethod
    def load_ibm(cls, root: str | Path) -> "FraudScorer":
        """Modeles des notebooks (fichiers produits par l'equipe, jamais telecharges)."""
        import joblib
        import lightgbm as lgb

        models = Path(root) / "data" / "processed" / "models"
        meta_b = json.loads((models / "engine_b" / "meta.json").read_text())
        model_b = lgb.Booster(model_file=str(models / "engine_b" / "lgbm.txt"))
        model_a = joblib.load(models / "engine_a" / "isolation_forest_v2.joblib")
        policy = decision.load_policy(Path(root) / "config" / "decision.yaml")
        return cls(model_b, meta_b["categories"], model_a, policy,
                   {"source": "ibm", "engine_b": "lightgbm v1 (dataset IBM)",
                    "engine_a": "isolation_forest v2 (dataset IBM)",
                    "validation": meta_b.get("validation", {})})

    @classmethod
    def load_or_train_demo(cls, cache_dir: str | Path, seed: int = 42) -> "FraudScorer":
        import joblib
        import lightgbm as lgb

        cache = Path(cache_dir)
        meta_file = cache / "meta.json"
        if meta_file.exists():
            meta = json.loads(meta_file.read_text())
            if (meta.get("generator_version") == synthetic.GENERATOR_VERSION
                    and meta.get("seed") == seed and meta.get("lightgbm") == lgb.__version__):
                model_b = lgb.Booster(model_file=str(cache / "lgbm.txt"))
                model_a = joblib.load(cache / "isolation_forest.joblib")  # fichier produit ici
                return cls(model_b, meta["categories"], model_a,
                           decision.DecisionPolicy(**meta["policy"]), meta)
        scorer, model_b, model_a = cls.train_demo(seed)
        cache.mkdir(parents=True, exist_ok=True)
        model_b.save_model(str(cache / "lgbm.txt"))
        joblib.dump(model_a, cache / "isolation_forest.joblib")
        meta_file.write_text(json.dumps(scorer.meta, indent=2, ensure_ascii=False))
        return scorer

    @classmethod
    def train_demo(cls, seed: int = 42, n_customers: int = 600, days: int = 120):
        """Entraine B et A sur le monde synthetique et calibre la politique sur la validation."""
        import lightgbm as lgb
        from sklearn.metrics import average_precision_score, precision_recall_curve

        t0 = time.perf_counter()
        rows = synthetic.simulate_population(n_customers, days, seed)
        df = synthetic.training_frame(rows)
        return cls.train_on_frame(df, seed, t0=t0)

    @classmethod
    def train_on_frame(cls, df: pd.DataFrame, seed: int = 42, *, extra: pd.DataFrame | None = None,
                       extra_weight: float = 1.0, model_a=None, t0: float | None = None):
        """Entraine sur une table gold deja construite. `extra` = paiements reels etiquetes par
        l'analyste ou le client (boucle de retour) : ajoutes au train avec le poids
        `extra_weight`. `model_a` fourni = moteur A conserve (il n'utilise pas les etiquettes).
        Sans `extra` ni `model_a`, le resultat est exactement celui de train_demo."""
        import lightgbm as lgb
        from sklearn.metrics import average_precision_score, precision_recall_curve

        t0 = time.perf_counter() if t0 is None else t0
        train, val, test = (df[df["split"] == s] for s in ("train", "validation", "test_a"))
        categories = dataset.make_categories(train)

        params = {**LGB_PARAMS, "seed": seed}
        if extra is not None and len(extra):
            fit = pd.concat([train, extra], ignore_index=True)
            weights = np.r_[np.ones(len(train)), np.full(len(extra), float(extra_weight))]
            train_set = lgb.Dataset(dataset.features_frame(fit, categories),
                                    label=fit["is_fraud"].astype(bool), weight=weights)
        else:
            train_set = lgb.Dataset(dataset.features_frame(train, categories), label=train["is_fraud"])
        val_set = lgb.Dataset(dataset.features_frame(val, categories), label=val["is_fraud"],
                              reference=train_set)
        model_b = lgb.train(params, train_set, num_boost_round=600, valid_sets=[val_set],
                            valid_names=["validation"],
                            callbacks=[lgb.early_stopping(60, verbose=False)])
        # Moteur A : echantillon pur du train, etiquette jamais lue (comme le notebook 08).
        if model_a is None:
            model_a = anomaly.fit_isolation_forest(
                anomaly.anomaly_matrix(train), max_samples=min(anomaly.DEFAULT_MAX_SAMPLES, len(train)),
                seed=seed, n_jobs=1)

        def scores(part):
            return (model_b.predict(dataset.features_frame(part, categories)),
                    anomaly.anomaly_score(model_a, anomaly.anomaly_matrix(part)))

        b_val, a_val = scores(val)
        y_val = val["is_fraud"].to_numpy(dtype=bool)
        prec, rec, thr = precision_recall_curve(y_val, b_val)
        f1 = 2 * prec[:-1] * rec[:-1] / np.clip(prec[:-1] + rec[:-1], 1e-12, None)
        decline_b = float(thr[int(np.argmax(f1))])           # seuil F1 max, comme le notebook 07
        policy = decision.calibrate_review_thresholds(b_val, a_val, decline_b,
                                                      DEMO_REVIEW_RATE, DEMO_SHARE_B)

        b_test, a_test = scores(test)
        y_test = test["is_fraud"].to_numpy(dtype=bool)
        actions = decision.decide_batch(b_test, a_test, policy)
        by_scenario = {}
        for name in sorted(test.loc[test["is_fraud"], "scenario"].dropna().unique()):
            sel = (test["scenario"] == name).to_numpy()
            by_scenario[name] = {
                "frauds": int(sel.sum()),
                "declined": int((actions[sel] == decision.DECLINE).sum()),
                "reviewed": int((actions[sel] == decision.REVIEW).sum()),
                "missed": int((actions[sel] == decision.APPROVE).sum()),
            }
        meta = {
            "source": "demo", "seed": seed, "generator_version": synthetic.GENERATOR_VERSION,
            "lightgbm": lgb.__version__, "engine_b": "lightgbm (monde synthetique)",
            "engine_a": "isolation_forest v2 (monde synthetique)",
            "policy": {k: float(getattr(policy, k)) for k in decision.POLICY_KEYS},
            "policy_meta": {"review_rate": DEMO_REVIEW_RATE, "share_b": DEMO_SHARE_B,
                            "calibrated_on": "validation synthetique"},
            "categories": categories, "best_iteration": int(model_b.best_iteration or 0),
            "rows": {"train": len(train), "validation": len(val), "test": len(test),
                     "fraud_rate": float(df["is_fraud"].mean())},
            "validation": {"pr_auc_b": float(average_precision_score(y_val, b_val)),
                           "pr_auc_a": float(average_precision_score(y_val, a_val))},
            "test": {
                "pr_auc_b": float(average_precision_score(y_test, b_test)),
                "pr_auc_a": float(average_precision_score(y_test, a_test)),
                "frauds": int(y_test.sum()), "legit": int((~y_test).sum()),
                "fraud_declined": int(((actions == decision.DECLINE) & y_test).sum()),
                "fraud_reviewed": int(((actions == decision.REVIEW) & y_test).sum()),
                "fraud_missed": int(((actions == decision.APPROVE) & y_test).sum()),
                "legit_declined": int(((actions == decision.DECLINE) & ~y_test).sum()),
                "legit_reviewed": int(((actions == decision.REVIEW) & ~y_test).sum()),
                "by_scenario": by_scenario,
            },
            "train_seconds": round(time.perf_counter() - t0, 1),
        }
        if extra is not None and len(extra):
            meta["feedback"] = {"labels": int(len(extra)), "frauds": int(extra["is_fraud"].sum()),
                                "weight": float(extra_weight)}
        log.info("Modeles de demonstration entraines en %.1f s (PR-AUC test B = %.3f)",
                 meta["train_seconds"], meta["test"]["pr_auc_b"])
        return cls(model_b, categories, model_a, policy, meta), model_b, model_a
