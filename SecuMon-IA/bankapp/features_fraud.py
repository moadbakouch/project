"""Extension SecuBank, lot C (PLAN.md, fonctionnalites 16 a 20) : IA antifraude.

16. Boucle de retour  : verdicts analyste / reponses client -> etiquettes -> modele candidat
                        reentraine, compare, puis promu explicitement.
17. Suivi de derive   : PSI des scores et des principales features, alerte IDS.
18. Seuils reglables  : apercu exact de l'effet sur les paiements passes, puis application.
19. Scores de risque  : par commercant et par terminal.
20. Mode ombre        : le candidat note les memes paiements, sans effet sur la decision.

attach(state) : etat reinitialisable, appele a la fin de DemoState._build_runtime().
register(app, state, deps) : routes web, appele dans create_app().
"""

from __future__ import annotations

import asyncio
import logging
import math
import threading
from collections import Counter
from datetime import datetime, timezone

from fastapi import Depends, HTTPException
from pydantic import BaseModel, Field

from bankapp import catalog
from secumon.common.fr import num
from secumon.fraud import drift, feedback, risk
from secumon.fraud.shadow import ObservedScorer, ScoreBook
from secumon.ids.detector import Rule
from secumon.ml import decision

log = logging.getLogger("secubank.fraud")

DRIFT_RULE = Rule(
    "MODEL_DRIFT", "medium", "Dérive du modèle antifraude",
    "Le trafic récent ne ressemble plus aux données d'entraînement (indice de stabilité de "
    "population au-dessus de 0,25). Les scores sont moins fiables qu'à la mise en service.",
    "Ouvrir Modèles : vérifier les variables en dérive, étiqueter des paiements récents et "
    "réentraîner un modèle candidat.", category="fraud")
DRIFT_EVERY = 20             # verification automatique tous les N paiements notes
DRIFT_WINDOW = 500           # paiements recents compares a la reference
TRANSITIONS = [(a, b) for a in (decision.APPROVE, decision.REVIEW, decision.DECLINE)
               for b in (decision.APPROVE, decision.REVIEW, decision.DECLINE) if a != b]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _policy_dict(policy: decision.DecisionPolicy) -> dict:
    return {k: float(getattr(policy, k)) for k in decision.POLICY_KEYS}


def _policy_text(policy: decision.DecisionPolicy) -> str:
    return (f"refus B {num(policy.decline_b, 4)} ; revue B {num(policy.review_b, 4)} ; "
            f"revue A {num(policy.review_a, 4)}")


class Bundle:
    """Scores d'un modele sur le monde synthetique : reference de derive (validation) et jeu
    de test etiquete (apercu des seuils, comparaison de modeles)."""

    def __init__(self, scorer, seed: int):
        frame = feedback.demo_frame(seed)
        val, test = frame[frame["split"] == "validation"], frame[frame["split"] == "test_a"]
        b_val, a_val = feedback.batch_scores(scorer, val)
        columns = {"score_b": b_val.tolist(), "score_a": a_val.tolist(),
                   "online": (val["channel"] == "online").astype(float).tolist()}
        for name in drift.MONITORED:
            if name not in columns:
                columns[name] = val[name].tolist()
        self.reference = drift.Reference(columns)
        self.test_b, self.test_a = feedback.batch_scores(scorer, test)
        self.test_y = test["is_fraud"].to_numpy(dtype=bool)

    def outcome(self, policy: decision.DecisionPolicy) -> dict:
        return feedback.outcome(decision.decide_batch(self.test_b, self.test_a, policy), self.test_y)


class FraudLab:
    """Etat du lot C. Recree a chaque reset : etiquettes, candidat, mode ombre, seuils modifies
    et modele promu disparaissent ; le modele et les seuils d'origine reviennent."""

    def __init__(self, state):
        self.state = state
        self.book = ScoreBook()
        self.candidate: dict | None = None
        self.training = False
        self.promoted = False
        self.drift_alerted = False
        self.last_drift: dict | None = None
        self.threshold_log: list[dict] = []
        self.book.listeners.append(self._on_scored)

    # --- modeles ------------------------------------------------------------------------------
    @property
    def live(self):
        return self.state.scorer

    @property
    def synthetic_ok(self) -> bool:
        """Le monde synthetique ne decrit que les modeles de demonstration (pas ceux d'IBM)."""
        return self.live.meta.get("source") == "demo"

    def calibrated(self, scorer=None) -> decision.DecisionPolicy:
        """Seuils calibres a l'entrainement du modele (avant tout reglage manuel)."""
        scorer = scorer or self.live
        stored = scorer.meta.get("policy")
        if stored:
            return decision.DecisionPolicy(**{k: float(stored[k]) for k in decision.POLICY_KEYS})
        return self.state._fraud_base[1]

    def bundle(self, scorer=None, wait: bool = True) -> Bundle | None:
        """Scores du modele sur le monde synthetique, calcules une fois par modele (bloquant :
        a appeler hors de la boucle d'evenements). wait=False : seulement s'ils existent deja."""
        scorer = scorer or self.live
        if scorer.meta.get("source") != "demo":
            return None
        cache = self.state._fraud_bundles

        def cached():
            return next((bundle for known, bundle in list(cache) if known is scorer), None)

        # Lecture sans verrou : le chemin du paiement (wait=False) ne doit jamais attendre un calcul.
        found = cached()
        if found is not None or not wait:
            return found
        with self.state._fraud_bundle_lock:
            found = cached()
            if found is not None:
                return found
            bundle = Bundle(scorer, self.state.seed)
            cache.append((scorer, bundle))
            del cache[:-4]
            return bundle

    # --- journal -> paiements notes --------------------------------------------------------------
    def on_event(self, event: dict) -> None:
        self.book.link(event)

    def _on_scored(self, record) -> None:
        if record.n % DRIFT_EVERY == 0:
            bundle = self.bundle(wait=False)
            if bundle is not None:
                self.check_drift(bundle)

    # --- 16. etiquettes -----------------------------------------------------------------------
    def sync_labels(self) -> None:
        """Verdicts des dossiers de revue -> etiquettes. Une etiquette posee a la main prime."""
        for case in self.state.soc.reviews.values():
            if case.status == "pending" or case.seq is None:
                continue
            record = self.book.by_seq(case.seq)
            if record is None or record.label_source == "manual":
                continue
            if case.customer_answer:
                record.label, record.label_source = case.customer_answer == "not_mine", "customer"
            else:
                record.label, record.label_source = case.status == "confirmed_fraud", "analyst"

    def labels(self) -> dict:
        self.sync_labels()
        labelled = [r for r in self.book.records if r.label is not None]
        by_source = Counter(r.label_source for r in labelled)
        return {"count": len(labelled), "frauds": sum(1 for r in labelled if r.label),
                "legit": sum(1 for r in labelled if r.label is False),
                "by_source": {k: by_source.get(k, 0) for k in ("analyst", "customer", "manual")}}

    def compare(self, candidate) -> dict:
        """Modele en service (avec ses seuils ACTUELS) contre candidat (seuils recalibres)."""
        live_bundle, cand_bundle = self.bundle(self.live), self.bundle(candidate)
        records = list(self.book.records)
        return {
            "test": {"live": live_bundle.outcome(self.live.policy) if live_bundle else None,
                     "candidate": cand_bundle.outcome(candidate.policy) if cand_bundle else None},
            "pr_auc_b": {"live": (self.live.meta.get("test") or {}).get("pr_auc_b"),
                         "candidate": (candidate.meta.get("test") or {}).get("pr_auc_b")},
            "labels": {"live": feedback.on_labels(self.live, records),
                       "candidate": feedback.on_labels(candidate, records)},
        }

    # --- 17. derive ---------------------------------------------------------------------------
    def check_drift(self, bundle: Bundle) -> dict:
        recent = list(self.book.records)[-DRIFT_WINDOW:]
        report = bundle.reference.report(drift.columns_from_features(
            [r.features for r in recent], [r.score_b for r in recent], [r.score_a for r in recent]))
        report["checked_at"] = _now()
        report["thresholds"] = {"watch": drift.WATCH, "drift": drift.DRIFT}
        if report["ready"] and report["status"] == "drift":
            if not self.drift_alerted:
                self.drift_alerted = True
                worst = max(report["rows"], key=lambda r: r["psi"])
                self.state.ids.raise_alert(
                    DRIFT_RULE, "moteur-de-décision", "system",
                    {"drifted": report["drifted"], "worst": worst["name"], "psi": worst["psi"],
                     "recent": report["recent"]})
        elif report["ready"]:
            self.drift_alerted = False
        report["alerted"] = self.drift_alerted
        self.last_drift = report
        return report

    # --- 18. seuils ---------------------------------------------------------------------------
    def preview(self, proposed: decision.DecisionPolicy, bundle: Bundle | None) -> dict:
        current = self.live.policy
        self.sync_labels()
        moves, changed = Counter(), []
        labelled = {"frauds_caught": [0, 0], "legit_declined": [0, 0]}
        records = [r for r in self.book.records]
        for r in records:
            before = decision.decide(r.score_b, r.score_a, current)
            after = decision.decide(r.score_b, r.score_a, proposed)
            if before != after:
                moves[(before, after)] += 1
                changed.append({**r.public(), "before": before, "after": after})
            for i, action in enumerate((before, after)):
                if r.label is True and action != decision.APPROVE:
                    labelled["frauds_caught"][i] += 1
                if r.label is False and action == decision.DECLINE:
                    labelled["legit_declined"][i] += 1
        return {
            "current": _policy_dict(current), "proposed": _policy_dict(proposed),
            "observed": {
                "payments": len(records), "changed": len(changed),
                "transitions": [{"from": a, "to": b, "count": moves[(a, b)]}
                                for a, b in TRANSITIONS if moves[(a, b)]],
                "sample": changed[-20:][::-1], "labelled": labelled,
            },
            "synthetic": ({"before": bundle.outcome(current), "after": bundle.outcome(proposed)}
                          if bundle else None),
        }

    def apply(self, policy: decision.DecisionPolicy, by: str, why: str = "") -> None:
        before = self.live.policy
        self.live.policy = policy
        self.threshold_log.append({"ts": _now(), "by": by, "before": _policy_dict(before),
                                   "after": _policy_dict(policy)})
        self.state.soc.record_action("SET_THRESHOLDS", "moteur de décision",
                                     why or _policy_text(policy), by, False)

    # --- 19. risque ---------------------------------------------------------------------------
    def risk(self) -> dict:
        self.sync_labels()
        security = Counter(e.get("terminal") for e in self.state.soc.feed
                           if e.get("type") == "security" and e.get("terminal"))
        return risk.risk_tables(self.book.records, dict(security),
                                {t.id: t.label for t in catalog.TERMINALS})

    # --- vue d'ensemble -----------------------------------------------------------------------
    def overview(self) -> dict:
        base_scorer, _ = self.state._fraud_base
        return {
            "source": self.live.meta.get("source"), "synthetic": self.synthetic_ok,
            "live": feedback.summary(self.live), "promoted": self.promoted,
            "can_rollback": self.live is not base_scorer,
            "policy": _policy_dict(self.live.policy),
            "calibrated": _policy_dict(self.calibrated()),
            "policy_changed": self.live.policy != self.calibrated(),
            "threshold_log": self.threshold_log[-10:][::-1],
            "observed": len(self.book.records), "labels": self.labels(),
            "training": self.training,
            "candidate": self.candidate and {k: v for k, v in self.candidate.items() if k != "scorer"},
            "shadow": self.book.shadow_report(limit=0) | {"disagreements": []},
            "drift": self.last_drift and {k: self.last_drift[k] for k in
                                          ("ready", "status", "recent", "checked_at", "alerted")},
        }


def attach(state) -> None:
    # Modele et seuils d'origine : gardes une fois, remis en service a chaque reset.
    if not hasattr(state, "_fraud_base"):
        state._fraud_base = (state.scorer, state.scorer.policy)
        state._fraud_bundles = []
        state._fraud_bundle_lock = threading.Lock()
    base_scorer, base_policy = state._fraud_base
    base_scorer.policy = base_policy
    state.scorer = base_scorer
    state.fraud = FraudLab(state)
    # Le pipeline note via l'observateur : la decision reste celle de state.scorer.
    state.pipeline.scorer = ObservedScorer(lambda: state.scorer, state.fraud.book)
    state.events.subscribe(state.fraud.on_event)


# --- routes ----------------------------------------------------------------------------------------
class ThresholdsIn(BaseModel):
    decline_b: float = Field(ge=0, le=1)
    review_b: float = Field(ge=0, le=1)
    review_a: float = Field(ge=0, le=5)


class LabelIn(BaseModel):
    seq: int = Field(ge=0)
    fraud: bool | None = None


class RetrainIn(BaseModel):
    seed: int | None = Field(default=None, ge=0, le=10_000)


class ShadowIn(BaseModel):
    enabled: bool


def register(app, state, deps) -> None:
    analyst = deps.analyst

    def lab() -> FraudLab:
        return state.fraud

    def policy_from(body: ThresholdsIn) -> decision.DecisionPolicy:
        if not all(math.isfinite(v) for v in (body.decline_b, body.review_b, body.review_a)):
            raise HTTPException(422, "Les seuils doivent être des nombres.")
        if body.review_b > body.decline_b:
            raise HTTPException(422, "Le seuil de revue B doit être inférieur ou égal au seuil de refus B.")
        return decision.DecisionPolicy(body.decline_b, body.review_b, body.review_a)

    def need_synthetic() -> None:
        if not lab().synthetic_ok:
            raise HTTPException(409, "Disponible seulement avec les modèles de démonstration "
                                     "(le monde synthétique ne décrit pas les modèles IBM).")

    @app.get("/api/soc/fraud/overview")
    def fraud_overview(_=Depends(analyst)):
        return lab().overview()

    # --- 16. boucle de retour ------------------------------------------------------------------
    @app.get("/api/soc/fraud/payments")
    def fraud_payments(limit: int = 60, _=Depends(analyst)):
        current = lab()
        current.sync_labels()
        linked = [r for r in current.book.records if r.seq is not None]
        return [r.public() for r in reversed(linked)][:max(1, min(limit, 300))]

    @app.post("/api/soc/fraud/labels")
    def fraud_label(body: LabelIn, user=Depends(analyst)):
        current = lab()
        record = current.book.by_seq(body.seq)
        if record is None:
            raise HTTPException(404, "Paiement introuvable")
        if body.fraud is None:
            record.label, record.label_source = None, None
            current.sync_labels()              # un verdict de dossier redevient l'etiquette
            text = "étiquette retirée"
        else:
            record.label, record.label_source = body.fraud, "manual"
            text = "fraude confirmée" if body.fraud else "paiement légitime"
        state.soc.record_action("LABEL_PAYMENT", f"paiement n° {body.seq}", text,
                                user.username, False)
        return {"payment": record.public(), "labels": current.labels()}

    @app.post("/api/soc/fraud/retrain")
    async def fraud_retrain(body: RetrainIn, user=Depends(analyst)):
        need_synthetic()
        current = lab()
        if current.training:
            raise HTTPException(409, "Un entraînement est déjà en cours.")
        current.training = True
        try:
            current.sync_labels()
            records = list(current.book.records)
            seed = state.seed if body.seed is None else body.seed
            # Hors de la boucle d'evenements : les paiements continuent pendant l'entrainement.
            scorer = await asyncio.to_thread(feedback.train_candidate, current.live, records, seed)
            comparison = await asyncio.to_thread(current.compare, scorer)
        finally:
            current.training = False
        if current is not lab():
            raise HTTPException(409, "L'environnement a été réinitialisé pendant l'entraînement.")
        if current.book.shadow_scorer is not None:
            current.book.stop_shadow()         # l'ancien candidat n'existe plus
        current.candidate = {
            "scorer": scorer, "created": _now(), "by": user.username, "seed": seed,
            "labels": current.labels(), "summary": feedback.summary(scorer),
            "comparison": comparison, "shadow": False,
        }
        used = scorer.meta.get("feedback", {}).get("labels", 0)
        state.soc.record_action("RETRAIN_MODEL", "moteur B",
                                f"modèle candidat entraîné avec {used} paiement(s) étiqueté(s)"
                                if used != 1 else "modèle candidat entraîné avec 1 paiement étiqueté",
                                user.username, False)
        return {k: v for k, v in current.candidate.items() if k != "scorer"}

    @app.delete("/api/soc/fraud/candidate")
    def fraud_discard(user=Depends(analyst)):
        current = lab()
        if current.candidate is None:
            raise HTTPException(404, "Aucun modèle candidat")
        current.book.stop_shadow()
        current.candidate = None
        state.soc.record_action("DISCARD_MODEL", "moteur B", "modèle candidat abandonné",
                                user.username, False)
        return {"ok": True}

    @app.post("/api/soc/fraud/candidate/promote")
    def fraud_promote(user=Depends(analyst)):
        current = lab()
        if current.candidate is None:
            raise HTTPException(404, "Aucun modèle candidat")
        current.book.stop_shadow()
        state.scorer = current.candidate["scorer"]          # lu a chaque paiement par l'observateur
        current.candidate, current.promoted, current.drift_alerted = None, True, False
        current.last_drift = None
        state.soc.record_action("PROMOTE_MODEL", "moteur B",
                                "modèle candidat mis en service ; " + _policy_text(state.scorer.policy),
                                user.username, False)
        return current.overview()

    @app.post("/api/soc/fraud/model/rollback")
    def fraud_rollback(user=Depends(analyst)):
        current = lab()
        base_scorer, base_policy = state._fraud_base
        if state.scorer is base_scorer:
            raise HTTPException(409, "Le modèle d'origine est déjà en service.")
        base_scorer.policy = base_policy
        state.scorer = base_scorer
        current.promoted, current.drift_alerted, current.last_drift = False, False, None
        state.soc.record_action("ROLLBACK_MODEL", "moteur B", "retour au modèle d'origine",
                                user.username, False)
        return current.overview()

    # --- 20. mode ombre ------------------------------------------------------------------------
    @app.post("/api/soc/fraud/candidate/shadow")
    def fraud_shadow_switch(body: ShadowIn, user=Depends(analyst)):
        current = lab()
        if current.candidate is None:
            raise HTTPException(404, "Aucun modèle candidat")
        if body.enabled:
            current.book.start_shadow(current.candidate["scorer"])
        else:
            current.book.stop_shadow()
        current.candidate["shadow"] = body.enabled
        state.soc.record_action("SHADOW_ON" if body.enabled else "SHADOW_OFF", "moteur B",
                                "modèle candidat en mode ombre" if body.enabled
                                else "mode ombre arrêté", user.username, False)
        return current.book.shadow_report()

    @app.get("/api/soc/fraud/shadow")
    def fraud_shadow(_=Depends(analyst)):
        current = lab()
        current.sync_labels()
        return current.book.shadow_report()

    # --- 17. derive ----------------------------------------------------------------------------
    @app.get("/api/soc/fraud/drift")
    async def fraud_drift(_=Depends(analyst)):
        need_synthetic()
        current = lab()
        bundle = await asyncio.to_thread(current.bundle)
        return current.check_drift(bundle)

    # --- 18. seuils ----------------------------------------------------------------------------
    @app.post("/api/soc/fraud/thresholds/preview")
    async def fraud_preview(body: ThresholdsIn, _=Depends(analyst)):
        current = lab()
        proposed = policy_from(body)
        bundle = await asyncio.to_thread(current.bundle) if current.synthetic_ok else None
        return current.preview(proposed, bundle)

    @app.post("/api/soc/fraud/thresholds")
    def fraud_apply(body: ThresholdsIn, user=Depends(analyst)):
        current = lab()
        current.apply(policy_from(body), user.username)
        return current.overview()

    @app.post("/api/soc/fraud/thresholds/reset")
    def fraud_thresholds_reset(user=Depends(analyst)):
        current = lab()
        current.apply(current.calibrated(), user.username,
                      "retour aux seuils calibrés ; " + _policy_text(current.calibrated()))
        return current.overview()

    # --- 19. risque ----------------------------------------------------------------------------
    @app.get("/api/soc/fraud/risk")
    def fraud_risk(_=Depends(analyst)):
        return lab().risk()
