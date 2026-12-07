"""Tests de bout en bout de SecuBank : API web -> terminal simule -> VRAIE passerelle en mTLS
-> IA de fraude -> banque emettrice -> SOC. Les modeles de demonstration sont entraines une
fois pour la session de tests."""
import pytest
from fastapi.testclient import TestClient

from bankapp.api import create_app
from bankapp.state import DemoState


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    app = create_app(DemoState(tmp_path_factory.mktemp("bankapp")))
    with TestClient(app) as c:
        yield c


def _login(client, username, password):
    response = client.post("/api/auth/login", json={"username": username, "password": password})
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['token']}"}


@pytest.fixture
def amina(client):
    return _login(client, "amina", "demo1234")


@pytest.fixture
def analyst(client):
    headers = _login(client, "analyst", "soc-demo")
    assert client.post("/api/lab/reset", headers=headers).status_code == 200
    return headers


def _run(client, analyst, scenario, victim="amina"):
    response = client.post("/api/lab/run", headers=analyst,
                           json={"scenario": scenario, "victim": victim})
    assert response.status_code == 200, response.text
    return response.json()


def test_acces_refuse_sans_session_et_separation_des_roles(client, amina, analyst):
    assert client.get("/api/overview").status_code == 401
    assert client.get("/api/overview", headers={"Authorization": "Bearer faux"}).status_code == 401
    assert client.get("/api/soc/alerts", headers=amina).status_code == 403     # client -> SOC
    assert client.post("/api/lab/reset", headers=amina).status_code == 403
    assert client.get("/api/overview", headers=analyst).status_code == 403     # analyste -> compte
    headers = client.get("/api/health").headers
    assert headers["x-frame-options"] == "DENY" and "default-src 'self'" in headers["content-security-policy"]


def test_un_client_ne_voit_pas_le_compte_d_un_autre(client, amina, analyst):
    overview = client.get("/api/overview", headers=amina).json()
    assert overview["user"]["name"] == "Amina Bennani" and overview["cards"][0]["last4"]
    assert "pan" not in str(overview).lower().replace("pan_", "")
    youssef = _login(client, "youssef", "demo1234")
    other = client.get("/api/overview", headers=youssef).json()
    assert client.get(f"/api/accounts/{other['accounts'][0]['id']}/statement",
                      headers=amina).status_code == 404
    assert client.post(f"/api/cards/{other['cards'][0]['id']}/freeze", headers=amina).status_code == 404


def test_paiement_legitime_traverse_toute_la_chaine(client, analyst, amina):
    overview = client.get("/api/overview", headers=amina).json()
    before = overview["accounts"][0]["balance"]
    body = {"card_id": overview["cards"][0]["id"], "merchant_id": "SB-MARCHE-CASA",
            "amount": 182.5, "method": "chip", "pin": "4821"}
    result = client.post("/api/pay", headers=amina, json=body).json()
    trace = result["trace"]
    assert trace["result"]["approved"] and trace["result"]["code"] == "00"
    assert trace["tls"]["version"] == "TLSv1.3"
    assert [s["status"] for s in trace["steps"]] == ["passed"] * 13
    assert result["overview"]["accounts"][0]["balance"] == pytest.approx(before - 182.5)
    assert "411111******" in trace["request"]["raw"]                 # PAN masque a l'ecran
    line = client.get(f"/api/accounts/{overview['accounts'][0]['id']}/statement",
                      headers=amina).json()[0]
    assert line["title"] == "Marché Central" and line["amount"] == -182.5
    # Le journal du SOC ne contient que le jeton
    event = client.get("/api/soc/events", headers=analyst).json()[-1]
    assert event["type"] == "transaction" and event["token"].startswith("411111")
    assert event["token"] != event["bin"] and "hash" not in event


def test_mauvais_pin_puis_validation_des_entrees(client, analyst, amina):
    card = client.get("/api/overview", headers=amina).json()["cards"][0]["id"]
    body = {"card_id": card, "merchant_id": "SB-ATM-CASA", "amount": 500, "method": "chip"}
    wrong = client.post("/api/pay", headers=amina, json={**body, "pin": "0000"}).json()
    assert wrong["trace"]["result"]["code"] == "55" and wrong["trace"]["result"]["blocked_by"] == "issuer"
    assert client.post("/api/pay", headers=amina, json={**body, "pin": "12"}).status_code == 422
    assert client.post("/api/pay", headers=amina, json={**body, "amount": -5, "pin": "4821"}).status_code == 422
    assert client.post("/api/pay", headers=amina, json={**body, "method": "online"}).status_code == 422
    assert client.post("/api/pay", headers=amina, json=body).status_code == 422       # PIN manquant


@pytest.mark.parametrize("scenario,step,rule", [
    ("rogue_terminal", "tls", "ROGUE_TERMINAL"),
    ("no_certificate", "tls", "ROGUE_TERMINAL"),
    ("unprovisioned", "keys", "UNPROVISIONED_TERMINAL"),
    ("tamper_amount", "mac", "MESSAGE_TAMPERING"),
    ("strip_mac", "mac", "MESSAGE_TAMPERING"),
    ("replay", "replay", "REPLAY_ATTACK"),
    ("stale", "replay", "STALE_MESSAGE"),
    ("impersonation", "identity", "TERMINAL_IMPERSONATION"),
    ("forged_pin", "pin", "FORGED_PIN_BLOCK"),
    ("flood", "rate", "FLOOD"),
])
def test_attaques_bloquees_par_la_bonne_protection(client, analyst, scenario, step, rule):
    result = _run(client, analyst, scenario)
    assert result["outcome"] == "blocked"
    assert result["trace"]["result"]["blocked_by"] == step
    assert rule in {a["rule"] for a in result["alerts"]}
    failed = [s["key"] for s in result["trace"]["steps"] if s["status"] == "failed"]
    assert failed == [step]


def test_force_brute_sur_le_sceau_met_le_terminal_en_quarantaine(client, analyst):
    result = _run(client, analyst, "mac_bruteforce")
    assert {"MAC_BRUTE_FORCE", "QUARANTINE_HIT"} <= {a["rule"] for a in result["alerts"]}
    assert result["actions"][0]["action"] == "QUARANTINE_TERMINAL" and result["actions"][0]["automatic"]
    assert result["attempts"][1]["blocked_by"] == "quarantine"
    terminals = {t["id"]: t for t in client.get("/api/soc/terminals", headers=analyst).json()}
    assert terminals["TPE-0003"]["quarantined"] and terminals["TPE-0001"]["kcv_ok"]
    assert client.post("/api/soc/terminals/TPE-0003/release", headers=analyst).json()["released"]


def test_flood_lent_vu_par_le_modele_comportemental(client, analyst):
    result = _run(client, analyst, "slow_flood")
    assert result["outcome"] == "detected"
    assert "BEHAVIOUR_ANOMALY" in {a["rule"] for a in result["alerts"]}
    assert "FLOOD" not in {a["rule"] for a in result["alerts"]}        # aucune regle violee


def test_carte_clonee_a_l_etranger_aucun_argent_ne_sort(client, analyst):
    result = _run(client, analyst, "cloned_abroad")
    fraud = [a for a in result["attempts"] if a["fraudulent"]]
    assert result["outcome"] == "blocked" and not any(a["approved"] for a in fraud)
    assert any(a["blocked_by"] == "ai" for a in fraud)
    assert result["trace"]["result"]["decision"] == "DECLINE" and result["trace"]["result"]["reasons"]


def test_test_de_carte_arrete_par_l_ia_puis_carte_gelee(client, analyst, amina):
    result = _run(client, analyst, "card_testing")
    fraud = result["attempts"]
    assert sum(a["blocked_by"] == "ai" for a in fraud) >= 5
    assert not fraud[-1]["approved"]                                   # le gros achat ne passe pas
    assert "CARD_UNDER_ATTACK" in {a["rule"] for a in result["alerts"]}
    assert "FREEZE_CARD" in {a["action"] for a in result["actions"]}
    overview = client.get("/api/overview", headers=amina).json()
    assert overview["cards"][0]["status"] == "frozen" and overview["unread"] >= 1


def test_devinette_du_pin_bloque_le_pin_puis_deblocage_avec_mot_de_passe(client, analyst, amina):
    result = _run(client, analyst, "pin_guessing")
    # 3e erreur au distributeur : code PIN verrouille ET carte retenue (38), puis carte bloquee.
    assert [a["code"] for a in result["attempts"]] == ["55", "55", "38", "62"]
    assert "PIN_GUESSING" in {a["rule"] for a in result["alerts"]}
    card = client.get("/api/overview", headers=amina).json()["cards"][0]
    assert card["pin_locked"]
    url = f"/api/cards/{card['id']}/unlock-pin"
    assert client.post(url, headers=amina, json={"password": "faux"}).status_code == 403
    assert client.post(url, headers=amina, json={"password": "demo1234"}).json()["pin_locked"] is False


def test_gros_achat_en_ligne_revue_puis_le_client_dit_non(client, analyst, amina):
    result = _run(client, analyst, "big_online")
    attempt = result["attempts"][0]
    assert attempt["decision"] in ("REVIEW", "DECLINE")
    if attempt["decision"] != "REVIEW" or not attempt["approved"]:
        return                                   # refuse par l'IA : rien a confirmer
    before = client.get("/api/overview", headers=amina).json()
    assert before["to_confirm"] == 1
    note = next(n for n in client.get("/api/notifications", headers=amina).json() if n["needs_answer"])
    answer = client.post(f"/api/reviews/{note['statement_id']}", headers=amina, json={"mine": False}).json()
    assert answer["line"]["review"] == "disputed"
    assert answer["overview"]["accounts"][0]["balance"] == pytest.approx(
        before["accounts"][0]["balance"] + 18000)
    assert answer["overview"]["cards"][0]["status"] == "frozen"
    case = client.get("/api/soc/reviews", headers=analyst).json()[0]
    assert case["status"] == "confirmed_fraud" and case["customer_answer"] == "not_mine"


def test_journal_modifie_detecte_et_journal_sans_numero_de_carte(client, analyst):
    assert client.get("/api/soc/audit", headers=analyst).json()["ok"] is True
    theft = _run(client, analyst, "data_theft")
    assert theft["outcome"] == "blocked" and theft["extra"]["sample"][0]["token"]
    tamper = _run(client, analyst, "log_tamper")
    assert tamper["outcome"] == "detected" and tamper["extra"]["verify"]["code"] == "content"
    assert "LOG_TAMPERED" in {a["rule"] for a in tamper["alerts"]}
    assert client.get("/api/soc/audit", headers=analyst).json()["ok"] is False


def test_force_brute_sur_le_mot_de_passe_verrouille_le_compte(client, analyst):
    result = _run(client, analyst, "login_bruteforce", victim="youssef")
    assert result["outcome"] == "blocked" and result["attempts"][-1]["code"] == "429"
    locked = client.post("/api/auth/login", json={"username": "youssef", "password": "demo1234"})
    assert locked.status_code == 429 and int(locked.headers["retry-after"]) > 0
    unknown = client.post("/api/auth/login", json={"username": "personne", "password": "x"})
    wrong = client.post("/api/auth/login", json={"username": "amina", "password": "x"})
    assert unknown.status_code == wrong.status_code == 401
    assert unknown.json()["detail"] == wrong.json()["detail"]          # pas d'enumeration
    client.post("/api/lab/reset", headers=analyst)
    assert client.post("/api/auth/login", json={"username": "youssef",
                                                "password": "demo1234"}).status_code == 200


def test_virement_avec_code_et_controles_de_carte(client, analyst, amina):
    overview = client.get("/api/overview", headers=amina).json()
    source = overview["accounts"][0]["id"]
    target = next(b["id"] for b in client.get("/api/beneficiaries", headers=amina).json() if not b["own"])
    start = client.post("/api/transfers", headers=amina,
                        json={"source": source, "target": target, "amount": 2500, "label": "rent"}).json()
    assert start["status"] == "otp_required"
    code = client.get("/api/notifications", headers=amina).json()[0]["code"]
    done = client.post("/api/transfers/confirm", headers=amina,
                       json={"challenge": start["challenge"], "code": code}).json()
    assert done["status"] == "done"
    assert done["overview"]["accounts"][0]["balance"] == pytest.approx(overview["accounts"][0]["balance"] - 2500)

    card = overview["cards"][0]["id"]
    off = client.patch(f"/api/cards/{card}/controls", headers=amina, json={"online_enabled": False}).json()
    assert off["online_enabled"] is False
    refused = client.post("/api/pay", headers=amina, json={"card_id": card, "merchant_id": "SB-WEB-STREAM",
                                                           "amount": 79, "method": "online"}).json()
    assert refused["trace"]["result"]["code"] == "57"


def test_agent_desactivable_et_modele_documente(client, analyst):
    assert client.post("/api/soc/agent", headers=analyst, json={"enabled": False}).json() == {"enabled": False}
    result = _run(client, analyst, "impersonation")
    assert result["actions"] == [] and not client.get("/api/soc/overview", headers=analyst).json()["quarantined"]
    client.post("/api/soc/agent", headers=analyst, json={"enabled": True})
    model = client.get("/api/soc/model", headers=analyst).json()
    assert model["meta"]["source"] == "demo" and 0 < model["policy"]["review_b"] <= model["policy"]["decline_b"]
    assert model["meta"]["test"]["pr_auc_b"] > 0.6
    assert len(client.get("/api/lab/scenarios", headers=analyst).json()) >= 20


def test_scenarios_enchaines_ne_se_contaminent_pas(client, analyst):
    """Sans reset entre deux lancements, le resultat d'un scenario ne depend pas du precedent."""
    _run(client, analyst, "slow_flood")                    # met un terminal en quarantaine
    _run(client, analyst, "mac_bruteforce")                # idem, sur le terminal du scenario suivant
    assert _run(client, analyst, "tamper_amount")["trace"]["result"]["blocked_by"] == "mac"
    _run(client, analyst, "cnp_burst")                     # rafale sur le terminal e-commerce
    big = _run(client, analyst, "big_online")
    assert all(a["blocked_by"] in (None, "ai", "issuer") for a in big["attempts"])
    _run(client, analyst, "card_testing")                  # l'agent bloque la carte
    guess = _run(client, analyst, "pin_guessing")
    assert "verrouillé après 3 essais" in guess["headline"]
    assert [a["code"] for a in guess["attempts"][:3]] == ["55", "55", "38"]
    # L'historique du SOC, lui, est conserve.
    assert len(client.get("/api/soc/alerts", headers=analyst).json()) >= 5


def test_l_attaque_ne_pollue_pas_la_velocite_du_vrai_client(client, analyst, amina):
    _run(client, analyst, "cnp_burst")
    _run(client, analyst, "replay")                        # remet la carte en service
    card = client.get("/api/overview", headers=amina).json()["cards"][0]
    body = {"card_id": card["id"], "merchant_id": "SB-MARCHE-CASA", "amount": 120,
            "method": "chip", "pin": "4821"}
    result = client.post("/api/pay", headers=amina, json=body).json()["trace"]["result"]
    assert result["approved"] and result["decision"] == "APPROVE"


def test_erreurs_de_validation_en_francais_et_iban_valide(client, analyst, amina):
    overview = client.get("/api/overview", headers=amina).json()
    body = {"card_id": overview["cards"][0]["id"], "merchant_id": "SB-MARCHE-CASA",
            "amount": 10_000_000, "method": "chip", "pin": "4821"}
    response = client.post("/api/pay", headers=amina, json=body)
    assert response.status_code == 422
    assert response.json()["detail"] == "Montant : la valeur maximale est 50 000."
    for account in overview["accounts"]:
        iban = account["iban"].replace(" ", "")
        assert len(iban) == 28 and iban.startswith("MA")
        moved = iban[4:] + iban[:4]
        assert int("".join(str(int(c, 36)) for c in moved)) % 97 == 1     # controle ISO 13616
        rib = iban[4:]
        assert 97 - int(rib[:22]) * 100 % 97 == int(rib[22:])              # cle RIB
