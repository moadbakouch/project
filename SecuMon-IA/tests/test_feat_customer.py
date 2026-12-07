"""Lot A (PLAN.md) : fonctionnalites 1 a 10 de la banque client, de bout en bout par l'API
(les paiements traversent la vraie passerelle)."""
import base64
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from bankapp.api import create_app
from bankapp.bank import make_iban
from bankapp.features_customer import TOTP_STEP, add_month, iban_valid, totp
from bankapp.state import DemoState


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    app = create_app(DemoState(tmp_path_factory.mktemp("bankapp")))
    with TestClient(app) as c:
        yield c


@pytest.fixture
def state(client):
    """Environnement remis a zero, horloges reelles restaurees apres le test."""
    demo = client.app.state.demo
    demo.reset()
    bank_clock, auth_clock = demo.bank.clock, demo.auth.clock
    yield demo
    demo.bank.clock, demo.auth.clock = bank_clock, auth_clock


def _login(client, username="amina", password="demo1234", device=None):
    headers = {"X-Device-Id": device, "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X) Chrome/130"} \
        if device else {}
    return client.post("/api/auth/login", json={"username": username, "password": password},
                       headers=headers)


def _auth(client, username="amina", device=None):
    response = _login(client, username, device=device)
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['token']}"}


def _card(client, headers):
    return client.get("/api/overview", headers=headers).json()["cards"][0]


def _pay(client, headers, merchant, amount, method="online", **extra):
    body = {"card_id": _card(client, headers)["id"], "merchant_id": merchant, "amount": amount,
            "method": method, **extra}
    response = client.post("/api/pay", headers=headers, json=body)
    assert response.status_code == 200, response.text
    return response.json()


def _shift(state, **delta):
    """Avance l'horloge de la banque."""
    start = state.bank.clock()
    state.bank.clock = lambda: start + timedelta(**delta)


# --- 1. double authentification ---------------------------------------------------------------
def test_rfc6238_vecteur_de_reference():
    assert totp(b"12345678901234567890", 59 // 30, digits=8) == "94287082"      # RFC 6238, annexe B


def test_double_authentification_code_bon_faux_rejoue(client, state):
    amina = _auth(client, device="appareil-0001")
    assert client.post("/api/security/2fa/setup", headers=amina, json={"password": "faux"}).status_code == 403
    setup = client.post("/api/security/2fa/setup", headers=amina, json={"password": "demo1234"}).json()
    secret = base64.b32decode(setup["secret"])
    now = 1_900_000_000
    state.auth.clock = lambda: now
    code = totp(secret, now // TOTP_STEP)
    assert client.post("/api/security/2fa/enable", headers=amina, json={"code": "000000"}).status_code == 400
    enabled = client.post("/api/security/2fa/enable", headers=amina, json={"code": code}).json()
    assert len(enabled["backup_codes"]) == 8

    # Mot de passe correct : pas de session, seulement un defi.
    first = _login(client, device="appareil-0001").json()
    assert first["status"] == "2fa_required" and "token" not in first
    wrong = client.post("/api/auth/2fa", json={"challenge": first["challenge"], "code": "123456"})
    assert wrong.status_code == 401
    # Le code qui a servi a l'activation ne peut pas resservir (anti-rejeu).
    replay = client.post("/api/auth/2fa", json={"challenge": first["challenge"], "code": code})
    assert replay.status_code == 401
    state.auth.clock = lambda: now + TOTP_STEP
    fresh = totp(secret, (now + TOTP_STEP) // TOTP_STEP)
    done = client.post("/api/auth/2fa", json={"challenge": first["challenge"], "code": fresh, "trust": True})
    assert done.status_code == 200 and done.json()["user"]["username"] == "amina"
    # Appareil de confiance : plus de code ; autre appareil : code exige ; code de secours : une fois.
    assert "token" in _login(client, device="appareil-0001").json()
    other = _login(client, device="appareil-0002").json()
    assert other["status"] == "2fa_required"
    backup = enabled["backup_codes"][0]
    assert client.post("/api/auth/2fa", json={"challenge": other["challenge"], "code": backup}).status_code == 200
    again = _login(client, device="appareil-0003").json()
    assert client.post("/api/auth/2fa", json={"challenge": again["challenge"], "code": backup}).status_code == 401


def test_trois_codes_faux_annulent_le_defi_et_comptent_dans_le_verrouillage(client, state):
    amina = _auth(client)
    setup = client.post("/api/security/2fa/setup", headers=amina, json={"password": "demo1234"}).json()
    secret = base64.b32decode(setup["secret"])
    step = int(state.auth.clock()) // TOTP_STEP
    assert client.post("/api/security/2fa/enable", headers=amina, json={"code": totp(secret, step)}).status_code == 200
    challenge = _login(client).json()["challenge"]
    codes = [client.post("/api/auth/2fa", json={"challenge": challenge, "code": "111111"}).status_code
             for _ in range(4)]
    assert codes == [401, 401, 401, 401]
    events = [e for e in state.soc.events_since(0, 400) if e.get("reason") == "LOGIN_FAILED"]
    assert len(events) == 3 and events[0]["user"] == "amina"


# --- 2. appareils -------------------------------------------------------------------------------
def test_nouvel_appareil_notifie_et_revocation_ferme_la_session(client, state):
    first = _auth(client, device="telephone-amina")
    assert not [n for n in client.get("/api/notifications", headers=first).json() if "appareil" in n["title"]]
    second = _auth(client, device="ordinateur-inconnu")
    notes = client.get("/api/notifications", headers=first).json()
    assert notes[0]["title"] == "Connexion depuis un nouvel appareil" and "Chrome sur macOS" in notes[0]["body"]
    devices = client.get("/api/security", headers=first).json()["devices"]
    assert {d["id"] for d in devices} == {"telephone-amina", "ordinateur-inconnu"}
    assert [d["id"] for d in devices if d["current"]] == ["telephone-amina"]

    assert client.delete("/api/security/devices/ordinateur-inconnu", headers=first).status_code == 200
    assert client.get("/api/overview", headers=second).status_code == 401       # session fermee
    assert client.get("/api/overview", headers=first).status_code == 200
    assert client.delete("/api/security/devices/ordinateur-inconnu", headers=first).status_code == 404
    youssef = _auth(client, "youssef", device="telephone-youssef")
    assert client.delete("/api/security/devices/telephone-amina", headers=youssef).status_code == 404


# --- 3. cartes virtuelles -----------------------------------------------------------------------
def test_carte_virtuelle_un_seul_paiement_en_ligne(client, state):
    amina = _auth(client)
    card = _card(client, amina)
    virtual = client.post(f"/api/cards/{card['id']}/virtual", headers=amina, json={"limit": 300}).json()
    number = virtual["number"].replace(" ", "")
    assert virtual["status"] == "active" and number.startswith(card["bin"]) and number[-4:] != card["last4"]
    assert number not in str(vars(state.bank))                         # la banque ne garde que le jeton

    refused = client.post("/api/pay", headers=amina, json={
        "card_id": card["id"], "merchant_id": "SB-MARCHE-CASA", "amount": 20, "method": "contactless",
        "virtual_id": virtual["id"]})
    assert refused.status_code == 422                                  # en magasin : impossible
    over = _pay(client, amina, "SB-WEB-GIFT", 350, virtual_id=virtual["id"])["trace"]["result"]
    assert not over["approved"] and over["code"] == "61"               # plafond de la carte virtuelle
    before = client.get("/api/overview", headers=amina).json()["accounts"][0]["balance"]
    paid = _pay(client, amina, "SB-WEB-STREAM", 79, virtual_id=virtual["id"])
    assert paid["trace"]["result"]["approved"]
    assert paid["overview"]["accounts"][0]["balance"] == pytest.approx(before - 79)
    assert "******" in paid["trace"]["request"]["raw"] and number not in paid["trace"]["request"]["raw"]
    listed = client.get(f"/api/cards/{card['id']}/virtual", headers=amina).json()[0]
    assert listed["status"] == "used" and listed["number"] is None and listed["used_for"] == "StreamBox"
    again = client.post("/api/pay", headers=amina, json={
        "card_id": card["id"], "merchant_id": "SB-WEB-STREAM", "amount": 79, "method": "online",
        "virtual_id": virtual["id"]})
    assert again.status_code == 400                                    # l'application la refuse deja

    # Un fraudeur qui a copie le numero et parle directement a la passerelle est refuse par la banque.
    from bankapp.payments import PaymentSpec, run_payment
    import asyncio

    async def attack():
        return await run_payment(state, PaymentSpec(cert="WEB-0001", terminal_id="WEB-0001", pan=number,
                                                    amount=50, merchant_id="SB-WEB-GIFT", mcc=5947,
                                                    entry_mode="810"))
    result = client.portal.call(attack)["result"]
    assert not result["approved"] and result["code"] == "54"


def test_carte_virtuelle_annulee_ou_expiree(client, state):
    amina = _auth(client)
    card = _card(client, amina)
    one = client.post(f"/api/cards/{card['id']}/virtual", headers=amina, json={"limit": 200}).json()
    assert client.delete(f"/api/virtual/{one['id']}", headers=amina).json()["status"] == "cancelled"
    two = client.post(f"/api/cards/{card['id']}/virtual", headers=amina, json={"limit": 200}).json()
    _shift(state, hours=25)
    assert client.get(f"/api/cards/{card['id']}/virtual", headers=amina).json()[0]["status"] == "expired"
    youssef = _auth(client, "youssef")
    assert client.delete(f"/api/virtual/{two['id']}", headers=youssef).status_code == 404


# --- 4. 3-D Secure ------------------------------------------------------------------------------
def test_3d_secure_confirme_refuse_expire(client, state):
    amina = _auth(client)
    small = _pay(client, amina, "SB-WEB-SOUK", 120)
    assert small["trace"]["result"]["approved"]                        # sous le seuil : pas de defi

    start = _pay(client, amina, "SB-WEB-SOUK", 750)
    assert start["status"] == "3ds_required" and "trace" not in start
    cid = start["challenge"]["id"]
    assert [c["id"] for c in client.get("/api/3ds", headers=amina).json()] == [cid]
    early = client.post("/api/pay", headers=amina, json={
        "card_id": _card(client, amina)["id"], "merchant_id": "SB-WEB-SOUK", "amount": 750,
        "method": "online", "threeds": cid})
    assert early.status_code == 400 and early.json()["code"] == "3ds_pending"
    youssef = _auth(client, "youssef")
    assert client.post(f"/api/3ds/{cid}", headers=youssef, json={"approve": True}).status_code == 404
    assert client.post(f"/api/3ds/{cid}", headers=amina, json={"approve": True}).json()["status"] == "approved"
    done = _pay(client, amina, "SB-WEB-SOUK", 750, threeds=cid)
    assert done["trace"]["result"]["approved"]
    reuse = client.post("/api/pay", headers=amina, json={
        "card_id": _card(client, amina)["id"], "merchant_id": "SB-WEB-SOUK", "amount": 750,
        "method": "online", "threeds": cid})
    assert reuse.status_code == 400 and reuse.json()["code"] == "3ds_used"

    refused = _pay(client, amina, "SB-WEB-SOUK", 640)["challenge"]["id"]
    assert client.post(f"/api/3ds/{refused}", headers=amina, json={"approve": False}).json()["status"] == "refused"
    blocked = client.post("/api/pay", headers=amina, json={
        "card_id": _card(client, amina)["id"], "merchant_id": "SB-WEB-SOUK", "amount": 640,
        "method": "online", "threeds": refused})
    assert blocked.json()["code"] == "3ds_refused"

    late = _pay(client, amina, "SB-WEB-SOUK", 910)["challenge"]["id"]
    _shift(state, minutes=3)
    assert client.post(f"/api/3ds/{late}", headers=amina, json={"approve": True}).json()["code"] == "3ds_expired"


def test_3d_secure_exige_par_la_banque_meme_sans_passer_par_l_application(client, state):
    """Des donnees de carte volees envoyees directement a la passerelle : refus 1A."""
    from bankapp.payments import PaymentSpec, run_payment
    pan = state.wallet[state.user_cards["amina"][0]]["pan"]

    async def attack():
        return await run_payment(state, PaymentSpec(cert="WEB-0001", terminal_id="WEB-0001", pan=pan,
                                                    amount=800, merchant_id="SB-WEB-SOUK", mcc=5999,
                                                    entry_mode="810"))
    result = client.portal.call(attack)["result"]
    assert not result["approved"] and result["code"] in ("1A", "59")
    if result["code"] == "1A":
        assert result["blocked_by"] == "issuer" and "3-D Secure" in result["text"]


# --- 5. categories et pays ----------------------------------------------------------------------
def test_categorie_et_pays_bloques(client, state):
    amina = _auth(client)
    card = _card(client, amina)
    rules = client.get(f"/api/cards/{card['id']}/rules", headers=amina).json()
    assert {"mcc": 5947, "label": "Cartes cadeaux", "blocked": False} in rules["categories"]
    assert "Maroc" not in [c["name"] for c in rules["countries"]]
    bad = client.put(f"/api/cards/{card['id']}/rules", headers=amina, json={"blocked_mccs": [1]})
    assert bad.status_code == 400
    saved = client.put(f"/api/cards/{card['id']}/rules", headers=amina,
                       json={"blocked_mccs": [5947], "blocked_countries": ["France"]}).json()
    assert [c["label"] for c in saved["categories"] if c["blocked"]] == ["Cartes cadeaux"]

    gift = _pay(client, amina, "SB-WEB-GIFT", 60)["trace"]["result"]
    assert gift["code"] == "57" and gift["blocked_by"] == "issuer"
    paris = _pay(client, amina, "SB-PARIS-MODE", 90, method="chip", pin="4821")["trace"]
    assert paris["result"]["code"] in ("57", "59")
    issuer = next(s for s in paris["steps"] if s["key"] == "issuer")
    if paris["result"]["code"] == "57":
        assert "France" in issuer["detail"]
    ok = _pay(client, amina, "SB-WEB-STREAM", 60)["trace"]["result"]
    assert ok["approved"]
    youssef = _auth(client, "youssef")
    assert client.get(f"/api/cards/{card['id']}/rules", headers=youssef).status_code == 404


# --- 9. avis de voyage --------------------------------------------------------------------------
def test_avis_de_voyage_leve_les_controles_et_informe_l_ia(client, state):
    amina = _auth(client)
    card = _card(client, amina)
    client.patch(f"/api/cards/{card['id']}/controls", headers=amina, json={"abroad_enabled": False})
    client.put(f"/api/cards/{card['id']}/rules", headers=amina, json={"blocked_countries": ["France"]})
    card_id = state.user_cards["amina"][0]
    bank_card, merchant = state.bank.cards[card_id], state.bank.merchant("SB-PARIS-MODE")

    from secumon.fraud.features import Tx
    from secumon.gateway.server import AuthorizationRequest
    tx = Tx(ts=state.bank.clock(), user_id="amina", card_id=card_id, amount=90, channel="chip", mcc=5651,
            merchant_id=merchant.id, merchant_country="France", merchant_lat=merchant.lat,
            merchant_lon=merchant.lon)
    assert state.features.compute(tx, bank_card.profile)["country_new"] is True

    request = AuthorizationRequest(terminal_id="TPE-0101", stan="1", token=bank_card.token, bin="411111",
                                   amount=90, currency="504", mcc="5651", entry_mode="051",
                                   merchant_id=merchant.id)
    assert state.bank.authorize(bank_card, request, None)[0] == "57"     # sans avis : pays bloque

    today = state.bank.clock().date()
    bad = client.post("/api/travel", headers=amina, json={
        "country": "France", "start": str(today), "end": str(today - timedelta(days=1))})
    assert bad.status_code == 400
    notices = client.post("/api/travel", headers=amina, json={
        "country": "France", "start": str(today), "end": str(today + timedelta(days=6))}).json()
    assert notices[0]["active"] is True
    # Avec avis : le controle pays et l'interrupteur "etranger" sont leves pour la France seulement.
    assert state.bank.authorize(bank_card, request, None)[0] in ("65", "00")
    assert state.customer.travelling("amina", "Russie") is False

    # L'IA : le pays annonce n'est plus "nouveau" dans les signaux du paiement reel.
    result = _pay(client, amina, "SB-PARIS-MODE", 90, method="chip", pin="4821")["trace"]["result"]
    event = [e for e in state.soc.events_since(0, 400) if e.get("merchant") == "SB-PARIS-MODE"][-1]
    assert event["signals"]["country_new"] is False
    assert result["code"] != "57"

    _shift(state, days=8)                                               # voyage termine
    assert client.get("/api/travel", headers=amina).json() == []
    assert state.bank.authorize(bank_card, request, None)[0] == "57"
    assert client.delete(f"/api/travel/{notices[0]['id']}", headers=amina).json() == []


# --- 6. beneficiaires ---------------------------------------------------------------------------
def test_iban_modulo_97():
    assert iban_valid(make_iban("1234567890123456"))
    assert iban_valid("FR76 3000 6000 0112 3456 7890 189")
    assert not iban_valid("FR76 3000 6000 0112 3456 7890 188") and not iban_valid("MA00")


def test_beneficiaire_iban_delai_de_securite_puis_virement(client, state):
    amina = _auth(client)
    overview = client.get("/api/overview", headers=amina).json()
    source = overview["accounts"][0]
    listed = client.get("/api/beneficiaries", headers=amina).json()
    assert [b["name"] for b in listed if not b["own"]] == ["Youssef Alaoui"]       # deja de confiance
    assert not [b for b in listed if b.get("limited")]

    bad = client.post("/api/beneficiaries", headers=amina,
                      json={"name": "Karim Tazi", "iban": "FR76 3000 6000 0112 3456 7890 188"})
    assert bad.status_code == 400 and bad.json()["code"] == "bad_iban"
    own = client.post("/api/beneficiaries", headers=amina, json={"name": "Moi", "iban": source["iban"]})
    assert own.status_code == 400
    added = client.post("/api/beneficiaries", headers=amina,
                        json={"name": "Karim Tazi", "iban": "fr7630006000011234567890189"}).json()
    assert added["limited"] is True and added["limit"] == 500 and added["bank"].startswith("Autre banque")
    assert added["iban"] == "FR76 3000 6000 0112 3456 7890 189"
    duplicate = client.post("/api/beneficiaries", headers=amina,
                            json={"name": "Karim", "iban": "FR76 3000 6000 0112 3456 7890 189"})
    assert duplicate.status_code == 400

    def send(amount):
        return client.post("/api/transfers", headers=amina, json={
            "source": source["id"], "target": added["id"], "amount": amount, "label": "Loyer"})
    held = send(900)
    assert held.status_code == 400 and held.json()["code"] == "cooling_off"
    small = send(400).json()
    assert small["status"] == "done"
    assert small["overview"]["accounts"][0]["balance"] == pytest.approx(source["balance"] - 400)
    _shift(state, hours=25)
    assert send(900).json()["status"] == "done"

    # Un compte qui n'est pas un beneficiaire enregistre est refuse, meme s'il existe.
    youssef = _auth(client, "youssef")
    stranger = client.post("/api/transfers", headers=youssef, json={
        "source": client.get("/api/overview", headers=youssef).json()["accounts"][0]["id"],
        "target": added["id"], "amount": 50})
    assert stranger.status_code == 400 and stranger.json()["code"] == "unknown_beneficiary"
    assert client.delete(f"/api/beneficiaries/{added['beneficiary_id']}", headers=youssef).status_code == 404
    assert client.delete(f"/api/beneficiaries/{added['beneficiary_id']}", headers=amina).status_code == 200
    assert send(50).json()["code"] == "unknown_beneficiary"


# --- 7. virements programmes --------------------------------------------------------------------
def test_add_month_fin_de_mois():
    from datetime import date
    assert add_month(date(2026, 1, 31)) == date(2026, 2, 28) and add_month(date(2026, 12, 5)) == date(2027, 1, 5)


def test_virement_programme_execution_recurrence_et_solde_insuffisant(client, state):
    amina = _auth(client)
    accounts = client.get("/api/overview", headers=amina).json()["accounts"]
    current, savings = accounts[0], accounts[1]
    today = state.bank.clock().date()
    past = client.post("/api/scheduled", headers=amina, json={
        "source": current["id"], "target": savings["id"], "amount": 500, "date": str(today)})
    assert past.status_code == 400
    plan = client.post("/api/scheduled", headers=amina, json={
        "source": current["id"], "target": savings["id"], "amount": 500, "label": "Épargne",
        "date": str(today + timedelta(days=2)), "frequency": "weekly"}).json()
    assert plan["status"] == "scheduled" and plan["transfer"]["target_name"] == "Compte épargne"
    assert client.get("/api/overview", headers=amina).json()["accounts"][0]["balance"] == current["balance"]

    _shift(state, days=2)
    after = client.get("/api/overview", headers=amina).json()["accounts"]
    assert after[0]["balance"] == pytest.approx(current["balance"] - 500)
    assert after[1]["balance"] == pytest.approx(savings["balance"] + 500)
    listed = client.get("/api/scheduled", headers=amina).json()[0]
    assert listed["status"] == "active" and listed["next_date"] == str(today + timedelta(days=9))
    assert listed["history"] == [{"date": str(today + timedelta(days=2)), "status": "done", "detail": "Exécuté"}]

    _shift(state, days=14)                                             # deux echeances rattrapees
    assert client.get("/api/overview", headers=amina).json()["accounts"][0]["balance"] == \
        pytest.approx(current["balance"] - 1500)
    cancelled = client.delete(f"/api/scheduled/{listed['id']}", headers=amina).json()
    assert cancelled["status"] == "cancelled" and cancelled["next_date"] is None
    _shift(state, days=30)
    assert client.get("/api/overview", headers=amina).json()["accounts"][0]["balance"] == \
        pytest.approx(current["balance"] - 1500)

    # Vers un tiers au-dessus du seuil : code a usage unique a la programmation ; solde insuffisant a l'echeance.
    youssef_account = next(b for b in client.get("/api/beneficiaries", headers=amina).json() if not b["own"])
    day = state.bank.clock().date() + timedelta(days=1)
    start = client.post("/api/scheduled", headers=amina, json={
        "source": savings["id"], "target": youssef_account["id"], "amount": 90_000, "date": str(day)}).json()
    assert start["status"] == "otp_required"
    wrong = client.post("/api/scheduled/confirm", headers=amina, json={"challenge": start["challenge"], "code": "000000"})
    code = client.get("/api/notifications", headers=amina).json()[0]["code"]
    assert wrong.status_code == 400 or code == "000000"
    done = client.post("/api/scheduled/confirm", headers=amina, json={"challenge": start["challenge"], "code": code}).json()
    assert done["status"] == "scheduled"
    _shift(state, days=1)
    failed = client.get("/api/scheduled", headers=amina).json()[0]
    assert failed["status"] == "done" and failed["history"][0]["status"] == "failed"
    assert client.get("/api/notifications", headers=amina).json()[0]["title"] == "Virement programmé non exécuté"
    youssef = _auth(client, "youssef")
    assert client.delete(f"/api/scheduled/{failed['id']}", headers=youssef).status_code == 404


# --- 8. releves ---------------------------------------------------------------------------------
def test_releve_csv_et_pdf_coherents(client, state):
    amina = _auth(client)
    account = client.get("/api/overview", headers=amina).json()["accounts"][0]
    months = client.get(f"/api/accounts/{account['id']}/months", headers=amina).json()
    assert months == sorted(months, reverse=True) and len(months) >= 2
    month = months[1]                                                   # un mois complet d'historique
    csv_response = client.get(f"/api/accounts/{account['id']}/export.csv?month={month}", headers=amina)
    assert csv_response.headers["content-type"].startswith("text/csv")
    assert "attachment" in csv_response.headers["content-disposition"]
    rows = csv_response.content.decode("utf-8-sig").strip().split("\r\n")
    assert rows[0] == "Date;Heure;Libellé;Lieu;Montant (MAD);Statut;Motif"
    data = state.customer.month_lines(state.bank.accounts[account["id"]], month)
    assert len(rows) - 1 == len(data["lines"]) > 0
    total = sum(float(r.split(";")[4].replace(",", ".")) for r in rows[1:])
    assert total == pytest.approx(data["closing"] - data["opening"])
    # Les soldes s'enchainent d'un mois a l'autre jusqu'au solde actuel.
    newer = state.customer.month_lines(state.bank.accounts[account["id"]], months[0])
    assert newer["opening"] == pytest.approx(data["closing"]) and newer["closing"] == pytest.approx(account["balance"])

    pdf = client.get(f"/api/accounts/{account['id']}/statement.pdf?month={month}", headers=amina)
    assert pdf.headers["content-type"] == "application/pdf" and pdf.content.startswith(b"%PDF-1.4")
    body = pdf.content
    assert body.rstrip().endswith(b"%%EOF") and b"Amina Bennani" in body
    assert account["iban"].encode() in body and "Relevé".encode("cp1252") in body
    xref = int(body[body.rindex(b"startxref") + 9:body.rindex(b"%%EOF")])
    assert body[xref:xref + 4] == b"xref"                               # table des objets a la bonne adresse
    assert body.count(b"/Type /Page ") == -(-(len(data["lines"]) + 14) // 54)

    assert client.get(f"/api/accounts/{account['id']}/export.csv?month=2026-13", headers=amina).status_code == 400
    youssef = _auth(client, "youssef")
    assert client.get(f"/api/accounts/{account['id']}/statement.pdf?month={month}", headers=youssef).status_code == 404


# --- 10. contestations --------------------------------------------------------------------------
def test_contestation_cycle_complet(client, state):
    analyst = {"Authorization": "Bearer " + _login(client, "analyst", "soc-demo").json()["token"]}
    amina = _auth(client)
    paid = _pay(client, amina, "SB-WEB-GIFT", 180)
    assert paid["trace"]["result"]["approved"]
    # Le paiement est mis en attente de confirmation, comme apres une decision REVIEW de l'IA.
    line = state.bank.statements[paid["overview"]["accounts"][0]["id"]][-1]
    line["review"] = "pending"
    before = paid["overview"]["accounts"][0]["balance"]
    assert client.get("/api/disputes", headers=amina).json() == []
    answer = client.post(f"/api/reviews/{line['id']}", headers=amina, json={"mine": False})
    assert answer.status_code == 200
    assert answer.json()["overview"]["accounts"][0]["balance"] == pytest.approx(before + 180)
    dispute = client.get("/api/disputes", headers=amina).json()[0]
    assert dispute["status"] == "open" and dispute["amount"] == 180 and dispute["merchant"] == "GiftCardHub"
    assert "par vous" in dispute["steps"][0]["label"]
    assert [s["key"] for s in dispute["steps"]] == ["reported", "card_blocked", "refunded"]
    assert client.get("/api/overview", headers=amina).json()["cards"][0]["status"] == "frozen"

    assert client.get("/api/soc/disputes", headers=amina).status_code == 403
    assert client.get("/api/disputes", headers=_auth(client, "youssef")).json() == []
    assert client.get("/api/soc/disputes", headers=analyst).json()[0]["id"] == dispute["id"]
    closed = client.post(f"/api/soc/disputes/{dispute['id']}/close", headers=analyst, json={"note": "Confirmé"}).json()
    assert closed["status"] == "closed" and closed["closed_by"] == "analyst"
    final = client.get("/api/disputes", headers=amina).json()[0]
    assert [s["key"] for s in final["steps"]][-1] == "closed"
    assert client.post(f"/api/soc/disputes/{dispute['id']}/close", headers=analyst, json={}).status_code == 400
    assert client.get("/api/notifications", headers=amina).json()[0]["title"] == "Contestation close"


def test_reset_efface_l_etat_des_extensions(client, state):
    amina = _auth(client, device="appareil-reset")
    card = _card(client, amina)
    client.post(f"/api/cards/{card['id']}/virtual", headers=amina, json={"limit": 100})
    client.put(f"/api/cards/{card['id']}/rules", headers=amina, json={"blocked_mccs": [5947]})
    state.reset()
    amina = _auth(client)
    assert client.get(f"/api/cards/{card['id']}/virtual", headers=amina).json() == []
    assert not [c for c in client.get(f"/api/cards/{card['id']}/rules", headers=amina).json()["categories"] if c["blocked"]]
    assert client.get("/api/security", headers=amina).json() == {"twofa": {"enabled": False, "backup_left": 0},
                                                                 "devices": []}
