"""Lot C (PLAN.md 16 a 20) : boucle de retour, derive, seuils reglables, scores de risque,
mode ombre. Tests unitaires des modules + bout en bout par l'API (vraie passerelle)."""
import numpy as np
import pytest
from fastapi.testclient import TestClient

from bankapp.api import create_app
from bankapp.state import DemoState
from secumon.fraud import drift, risk
from secumon.fraud.scorer import ScoreResult
from secumon.fraud.shadow import ObservedScorer, ScoreBook, Scored
from secumon.ml import decision


# --- modules ----------------------------------------------------------------------------------
def test_psi_nul_sur_la_meme_distribution_et_eleve_apres_decalage():
    rng = np.random.default_rng(1)
    ref = rng.normal(0, 1, 5000).tolist()
    reference = drift.Reference({"score_b": ref, "score_a": ref, "amount": ref})
    same = rng.normal(0, 1, 400).tolist()
    moved = rng.normal(2.5, 1, 400).tolist()
    calm = reference.report({"score_b": same, "score_a": same, "amount": same})
    assert calm["ready"] and calm["status"] == "stable" and all(r["psi"] < 0.1 for r in calm["rows"])
    shifted = reference.report({"score_b": moved, "score_a": same, "amount": same})
    assert shifted["status"] == "drift" and shifted["drifted"] == ["score_b"]
    few = reference.report({"score_b": same[:5], "score_a": same[:5], "amount": same[:5]})
    assert not few["ready"] and few["needed"] == drift.MIN_RECENT


def test_psi_valeurs_manquantes_et_variable_binaire():
    reference = drift.Reference({"country_new": [0.0] * 95 + [1.0] * 5,
                                 "dist_home_km": [10.0, 20.0, 30.0, None] * 50})
    assert len(reference.bins["country_new"]) == 1
    assert drift.psi(reference.shares["country_new"],
                     drift.shares([1.0] * 60 + [0.0] * 40, reference.bins["country_new"])) > 0.25
    # Une hausse des valeurs manquantes est une derive a elle seule.
    assert drift.psi(reference.shares["dist_home_km"],
                     drift.shares([None] * 40, reference.bins["dist_home_km"])) > 0.25


class _Fixed:
    def __init__(self, action, fail=False):
        self.action, self.fail, self.calls = action, fail, 0

    def score(self, features):
        self.calls += 1
        if self.fail:
            raise RuntimeError("candidat casse")
        return ScoreResult(0.5, 0.5, self.action, [], None)


def test_le_mode_ombre_ne_change_jamais_la_decision():
    book, live = ScoreBook(), _Fixed(decision.APPROVE)
    observed = ObservedScorer(lambda: live, book)
    assert observed.score({"amount": 1}).action == decision.APPROVE
    book.start_shadow(_Fixed(decision.DECLINE))
    assert observed.score({"amount": 2}).action == decision.APPROVE        # le candidat refuserait
    book.start_shadow(_Fixed(decision.DECLINE, fail=True))
    assert observed.score({"amount": 3}).action == decision.APPROVE        # le candidat plante
    report = book.shadow_report()
    assert book.shadow_errors == 1 and report["seen"] == 0                  # nouveau candidat : compteur neuf
    book.start_shadow(_Fixed(decision.REVIEW))
    observed.score({"amount": 4})
    report = book.shadow_report()
    assert (report["seen"], report["agree"], report["stricter"]) == (1, 0, 1)
    assert report["disagreements"][0]["shadow"]["action"] == decision.REVIEW
    assert [r.action for r in book.records] == [decision.APPROVE] * 4


def _scored(n, merchant, terminal, action, label=None, rc="00"):
    return Scored(n, 0.0, {}, 0.1, 0.1, action, None, seq=n, merchant=merchant,
                  merchant_name=merchant.title(), terminal=terminal, amount=100.0,
                  response_code=rc, label=label)


def test_score_de_risque_monte_avec_les_fraudes_et_reste_lisse():
    honest = [_scored(i, "epicerie", "TPE-1", decision.APPROVE) for i in range(40)]
    shady = [_scored(100 + i, "bijoux", "TPE-2", decision.DECLINE, label=True) for i in range(6)]
    once = [_scored(200, "inconnu", "TPE-3", decision.DECLINE)]
    tables = risk.risk_tables(honest + shady + once, {"TPE-1": 2})
    by_id = {r["id"]: r for r in tables["merchants"]}
    assert tables["merchants"][0]["id"] == "bijoux" and by_id["bijoux"]["level"] == "high"
    assert by_id["bijoux"]["confirmed_fraud"] == 6 and by_id["bijoux"]["label"] == "Bijoux"
    assert by_id["epicerie"]["score"] == 0 and by_id["epicerie"]["level"] == "low"
    assert by_id["inconnu"]["score"] < by_id["bijoux"]["score"]            # un seul refus : lisse
    terminals = {r["id"]: r for r in tables["terminals"]}
    assert terminals["TPE-1"]["security_events"] == 2 and terminals["TPE-1"]["score"] > 0
    before = by_id["epicerie"]["score"]
    more = risk.risk_tables(honest + [_scored(300, "epicerie", "TPE-1", decision.REVIEW, label=True)])
    assert {r["id"]: r for r in more["merchants"]}["epicerie"]["score"] > before


# --- bout en bout -----------------------------------------------------------------------------
@pytest.fixture(scope="module")
def client(tmp_path_factory):
    app = create_app(DemoState(tmp_path_factory.mktemp("fraud")))
    with TestClient(app) as c:
        yield c


def _login(client, username, password):
    response = client.post("/api/auth/login", json={"username": username, "password": password})
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['token']}"}


@pytest.fixture
def analyst(client):
    headers = _login(client, "analyst", "soc-demo")
    assert client.post("/api/lab/reset", headers=headers).status_code == 200
    return headers


@pytest.fixture
def amina(client, analyst):
    return _login(client, "amina", "demo1234")


def _pay(client, amina, amount, merchant="SB-MARCHE-CASA", method="chip"):
    card = client.get("/api/overview", headers=amina).json()["cards"][0]["id"]
    body = {"card_id": card, "merchant_id": merchant, "amount": amount, "method": method,
            "pin": "4821" if method == "chip" else None}
    response = client.post("/api/pay", headers=amina, json=body)
    assert response.status_code == 200, response.text
    return response.json()["trace"]["result"]


def _run(client, analyst, scenario):
    response = client.post("/api/lab/run", headers=analyst, json={"scenario": scenario, "victim": "amina"})
    assert response.status_code == 200, response.text
    return response.json()


def test_acces_reserve_a_l_analyste(client, analyst, amina):
    for path in ("overview", "payments", "shadow", "risk", "drift"):
        assert client.get(f"/api/soc/fraud/{path}", headers=amina).status_code == 403
        assert client.get(f"/api/soc/fraud/{path}").status_code == 401
    assert client.post("/api/soc/fraud/thresholds", headers=amina,
                       json={"decline_b": 0.5, "review_b": 0.1, "review_a": 0.6}).status_code == 403


def test_paiements_observes_et_rattaches_au_journal(client, analyst, amina):
    result = _pay(client, amina, 85.5)
    payments = client.get("/api/soc/fraud/payments", headers=analyst).json()
    assert len(payments) == 1
    seen = payments[0]
    assert seen["merchant"] == "Marché Central" and seen["terminal"] == "TPE-0001"
    assert seen["amount"] == 85.5 and seen["response_code"] == "00" and seen["seq"] is not None
    assert seen["decision"] == result["decision"] and seen["score_b"] == result["score_b"]


def test_apercu_des_seuils_exact_puis_application_et_reset(client, analyst, amina):
    for amount in (40, 90, 150, 220):
        assert _pay(client, amina, amount)["decision"] == "APPROVE"
    before = client.get("/api/soc/fraud/overview", headers=analyst).json()
    assert before["observed"] == 4 and not before["policy_changed"]

    # Seuil de revue B a zero : tout paiement accepte passerait en revue.
    strict = {"decline_b": before["policy"]["decline_b"], "review_b": 0.0,
              "review_a": before["policy"]["review_a"]}
    preview = client.post("/api/soc/fraud/thresholds/preview", headers=analyst, json=strict).json()
    assert preview["observed"]["payments"] == 4 and preview["observed"]["changed"] == 4
    assert preview["observed"]["transitions"] == [{"from": "APPROVE", "to": "REVIEW", "count": 4}]
    synthetic = preview["synthetic"]
    assert synthetic["after"]["legit_reviewed"] > synthetic["before"]["legit_reviewed"]
    assert synthetic["after"]["fraud_missed"] == 0 and synthetic["before"]["fraud_missed"] > 0
    # L'apercu ne change rien.
    assert client.get("/api/soc/fraud/overview", headers=analyst).json()["policy"] == before["policy"]
    assert _pay(client, amina, 60)["decision"] == "APPROVE"

    # Meme seuils que maintenant : aucun changement annonce.
    same = client.post("/api/soc/fraud/thresholds/preview", headers=analyst, json=before["policy"]).json()
    assert same["observed"]["changed"] == 0 and same["synthetic"]["before"] == same["synthetic"]["after"]

    bad = {**strict, "review_b": 0.9, "decline_b": 0.5}
    assert client.post("/api/soc/fraud/thresholds", headers=analyst, json=bad).status_code == 422

    after = client.post("/api/soc/fraud/thresholds", headers=analyst, json=strict).json()
    assert after["policy"]["review_b"] == 0.0 and after["policy_changed"]
    assert after["threshold_log"][0]["by"] == "analyst"
    assert _pay(client, amina, 60)["decision"] == "REVIEW"                 # l'apercu disait vrai
    assert client.get("/api/soc/model", headers=analyst).json()["policy"]["review_b"] == 0.0
    actions = client.get("/api/soc/overview", headers=analyst).json()["actions"]
    assert any(a["action"] == "SET_THRESHOLDS" and a["by"] == "analyst" for a in actions)

    back = client.post("/api/soc/fraud/thresholds/reset", headers=analyst).json()
    assert back["policy"] == before["policy"] and not back["policy_changed"]
    client.post("/api/soc/fraud/thresholds", headers=analyst, json=strict)
    client.post("/api/lab/reset", headers=analyst)                          # le reset efface le reglage
    fresh = client.get("/api/soc/fraud/overview", headers=analyst).json()
    assert fresh["policy"] == before["policy"] and fresh["observed"] == 0 and not fresh["threshold_log"]


def test_derive_detectee_apres_une_rafale_d_attaques_et_alerte_unique(client, analyst, amina):
    calm = client.get("/api/soc/fraud/drift", headers=analyst).json()
    assert not calm["ready"] and calm["recent"] == 0 and calm["reference"] > 10_000
    for scenario in ("card_testing", "cnp_burst", "cloned_abroad", "lost_card", "card_testing",
                     "cnp_burst", "lost_card", "card_testing", "cnp_burst"):
        _run(client, analyst, scenario)
    report = client.get("/api/soc/fraud/drift", headers=analyst).json()
    assert report["ready"] and report["recent"] >= drift.MIN_RECENT
    assert report["status"] == "drift" and "score_b" in report["drifted"] and report["alerted"]
    row = next(r for r in report["rows"] if r["name"] == "score_b")
    assert row["psi"] > drift.DRIFT and row["recent_mean"] > row["reference_mean"]
    client.get("/api/soc/fraud/drift", headers=analyst)                     # 2e lecture : pas de doublon
    alerts = [a for a in client.get("/api/soc/alerts", headers=analyst).json()
              if a["rule"] == "MODEL_DRIFT"]
    assert len(alerts) == 1 and alerts[0]["count"] == 1 and alerts[0]["category"] == "fraud"
    assert alerts[0]["details"]["psi"] > drift.DRIFT


def test_scores_de_risque_par_commercant_et_terminal(client, analyst, amina):
    for amount in (30, 45, 60):
        _pay(client, amina, amount)
    _run(client, analyst, "cloned_abroad")
    _run(client, analyst, "mac_bruteforce")                                 # evenements de securite
    tables = client.get("/api/soc/fraud/risk", headers=analyst).json()
    merchants = {r["id"]: r for r in tables["merchants"]}
    assert merchants["SB-MARCHE-CASA"]["label"] == "Marché Central"
    assert merchants["SB-MARCHE-CASA"]["payments"] >= 3
    risky = max(tables["merchants"], key=lambda r: r["score"])
    assert risky["id"] in ("SB-MOSCOW-GOLD", "SB-LAGOS-ATM") and risky["score"] > merchants["SB-MARCHE-CASA"]["score"]
    terminals = {r["id"]: r for r in tables["terminals"]}
    attacked = max((r for r in tables["terminals"] if r["security_events"]), key=lambda r: r["security_events"])
    assert attacked["security_events"] >= 3 and attacked["score"] > 0
    assert terminals["TPE-0001"]["label"].startswith("Marché Central")
    scores = [r["score"] for r in tables["merchants"]]
    assert scores == sorted(scores, reverse=True)


def test_boucle_de_retour_reentrainement_ombre_et_promotion(client, analyst, amina):
    # 1. Des paiements, dont une attaque que l'IA laisse en partie passer.
    for amount in (35, 80):
        _pay(client, amina, amount)
    burst = _run(client, analyst, "cnp_burst")
    assert any(a["approved"] for a in burst["attempts"])
    payments = client.get("/api/soc/fraud/payments", headers=analyst).json()
    missed = [p for p in payments if p["merchant"] != "Marché Central"]     # les 4 achats du fraudeur
    passed = [p for p in missed if p["response_code"] == "00"]
    assert len(missed) == 4 and passed

    # 2. Etiquettes : verdict de dossier (analyste) + etiquettes posees a la main.
    case = next(c for c in client.get("/api/soc/reviews", headers=analyst).json()
                if c["status"] == "pending")
    client.post(f"/api/soc/reviews/{case['id']}", headers=analyst, json={"verdict": "confirmed_fraud"})
    seen = client.get("/api/soc/fraud/payments", headers=analyst).json()
    by_case = next(p for p in seen if p["seq"] == case["seq"])
    assert by_case["label"] is True and by_case["label_source"] == "analyst"
    for p in missed:
        if p["seq"] != case["seq"]:
            client.post("/api/soc/fraud/labels", headers=analyst, json={"seq": p["seq"], "fraud": True})
    honest = [p for p in payments if p["merchant"] == "Marché Central"]
    for p in honest:
        labelled = client.post("/api/soc/fraud/labels", headers=analyst,
                               json={"seq": p["seq"], "fraud": False}).json()
    assert labelled["labels"]["frauds"] == 4 and labelled["labels"]["legit"] == len(honest) == 2
    assert labelled["labels"]["by_source"] == {"analyst": 1, "customer": 0, "manual": 5}
    assert client.post("/api/soc/fraud/labels", headers=analyst,
                       json={"seq": 999_999, "fraud": True}).status_code == 404
    # Retirer une etiquette manuelle, puis la remettre.
    undone = client.post("/api/soc/fraud/labels", headers=analyst,
                         json={"seq": honest[0]["seq"], "fraud": None}).json()
    assert undone["payment"]["label"] is None and undone["labels"]["legit"] == 1
    client.post("/api/soc/fraud/labels", headers=analyst, json={"seq": honest[0]["seq"], "fraud": False})

    # 3. Reentrainement : un candidat, le modele en service ne change pas.
    live_before = client.get("/api/soc/fraud/overview", headers=analyst).json()
    candidate = client.post("/api/soc/fraud/retrain", headers=analyst, json={}).json()
    assert candidate["summary"]["feedback"] == {"labels": 6, "frauds": 4, "weight": 20.0}
    comparison = candidate["comparison"]
    assert comparison["test"]["live"]["frauds"] == comparison["test"]["candidate"]["frauds"] == 253
    on_live, on_candidate = comparison["labels"]["live"], comparison["labels"]["candidate"]
    assert on_live["fraud_declined"] == len(missed) - len(passed)
    assert on_candidate["fraud_declined"] > on_live["fraud_declined"]       # il a appris de l'attaque
    assert on_candidate["legit_declined"] == 0
    middle = client.get("/api/soc/fraud/overview", headers=analyst).json()
    assert middle["live"] == live_before["live"] and middle["policy"] == live_before["policy"]
    assert middle["candidate"]["summary"]["policy"] == candidate["summary"]["policy"]
    assert not middle["promoted"] and not middle["can_rollback"]

    # 4. Mode ombre : le candidat note les memes paiements, la decision reste celle du modele en service.
    on = client.post("/api/soc/fraud/candidate/shadow", headers=analyst, json={"enabled": True}).json()
    assert on["active"] and on["seen"] == 0
    replay = _run(client, analyst, "cnp_burst")
    assert [(a["approved"], a["decision"]) for a in replay["attempts"]] == \
           [(a["approved"], a["decision"]) for a in burst["attempts"]]
    shadow = client.get("/api/soc/fraud/shadow", headers=analyst).json()
    assert shadow["seen"] == len(replay["attempts"]) and shadow["errors"] == 0
    assert shadow["agree"] + shadow["stricter"] + shadow["looser"] == shadow["seen"]
    assert shadow["stricter"] >= 1 and shadow["disagreements"][0]["shadow"]["action"] != \
           shadow["disagreements"][0]["decision"]
    off = client.post("/api/soc/fraud/candidate/shadow", headers=analyst, json={"enabled": False}).json()
    assert not off["active"]

    # 5. Promotion explicite : le candidat decide ; retour arriere possible ; le reset revient a l'origine.
    promoted = client.post("/api/soc/fraud/candidate/promote", headers=analyst).json()
    assert promoted["promoted"] and promoted["can_rollback"] and promoted["candidate"] is None
    assert promoted["live"]["feedback"]["labels"] == 6
    assert client.get("/api/soc/model", headers=analyst).json()["meta"]["feedback"]["frauds"] == 4
    again = _run(client, analyst, "cnp_burst")
    assert sum(a["approved"] for a in again["attempts"]) < sum(a["approved"] for a in burst["attempts"])
    assert _pay(client, amina, 55)["decision"] == "APPROVE"                 # le client honnete passe toujours
    actions = [a["action"] for a in client.get("/api/soc/overview", headers=analyst).json()["actions"]]
    assert {"LABEL_PAYMENT", "RETRAIN_MODEL", "SHADOW_ON", "SHADOW_OFF", "PROMOTE_MODEL"} <= set(actions)

    rolled = client.post("/api/soc/fraud/model/rollback", headers=analyst).json()
    assert not rolled["promoted"] and rolled["live"] == live_before["live"]
    assert client.post("/api/soc/fraud/model/rollback", headers=analyst).status_code == 409
    assert client.post("/api/soc/fraud/candidate/promote", headers=analyst).status_code == 404


def test_reentrainement_sans_etiquette_redonne_le_modele_d_origine(client, analyst):
    """Meme graine, aucune etiquette : memes seuils que le modele en cache (cache intact)."""
    live = client.get("/api/soc/fraud/overview", headers=analyst).json()
    candidate = client.post("/api/soc/fraud/retrain", headers=analyst, json={}).json()
    assert candidate["summary"]["feedback"] is None
    assert candidate["summary"]["policy"] == pytest.approx(live["calibrated"])
    assert candidate["summary"]["test"]["fraud_declined"] == live["live"]["test"]["fraud_declined"]
    assert candidate["comparison"]["test"]["live"] == candidate["comparison"]["test"]["candidate"]
    assert client.delete("/api/soc/fraud/candidate", headers=analyst).status_code == 200
    assert client.delete("/api/soc/fraud/candidate", headers=analyst).status_code == 404
    other = client.post("/api/soc/fraud/retrain", headers=analyst, json={"seed": 7}).json()
    assert other["seed"] == 7 and other["summary"]["policy"] != candidate["summary"]["policy"]
