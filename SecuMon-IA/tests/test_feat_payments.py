"""Lot B (PLAN.md) : annulations 0400, distributeur, revocation de certificats, rotation des
cles, cryptogramme EMV. Tout passe par la VRAIE passerelle (mTLS, sceau, HSM logiciel)."""
import secrets

import pytest
from cryptography import x509
from fastapi.testclient import TestClient

from bankapp.api import create_app
from bankapp.features_payments import CAPTURE_REASON, IMK_LABEL
from bankapp.state import DemoState
from secumon.gateway.memstore import MemoryStore
from secumon.gateway.replay import ReplayGuard
from secumon.gateway.server import AuthorizationResult, process_message
from secumon.hsm.hsm import HsmKeyNotFound
from secumon.hsm.pinblock import SoftwareAes
from secumon.hsm.software import SoftwareHsm
from secumon.iso8583.emv import EmvError, build_icc, cryptogram_input, parse_icc
from secumon.iso8583.mac import kcv, sign_message, verify_and_decode
from secumon.iso8583.messages import (
    build_auth_request, build_reversal_request, decode_balance, encode_balance,
)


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
def analyst(client):
    headers = _login(client, "analyst", "soc-demo")
    assert client.post("/api/lab/reset", headers=headers).status_code == 200
    return headers


@pytest.fixture
def amina(client):
    return _login(client, "amina", "demo1234")


def _state(client):
    return client.app.state.demo


def _overview(client, user):
    return client.get("/api/overview", headers=user).json()


def _pay(client, user, merchant, amount, method="chip", pin="4821"):
    card = _overview(client, user)["cards"][0]["id"]
    body = {"card_id": card, "merchant_id": merchant, "amount": amount, "method": method,
            "pin": pin if method == "chip" else None}
    response = client.post("/api/pay", headers=user, json=body)
    assert response.status_code == 200, response.text
    return response.json()


def _run(client, analyst, scenario):
    response = client.post("/api/lab/run", headers=analyst,
                           json={"scenario": scenario, "victim": "amina"})
    assert response.status_code == 200, response.text
    return response.json()


# --- 11. annulations --------------------------------------------------------------------------
def test_annulation_recredite_le_compte_une_seule_fois(client, analyst, amina):
    before = _overview(client, amina)
    card, account = before["cards"][0]["id"], before["accounts"][0]
    paid = _pay(client, amina, "SB-MARCHE-CASA", 182.5)["trace"]["result"]
    assert paid["approved"] and paid["reversible"] and len(paid["stan"]) == 6

    body = {"card_id": card, "stan": paid["stan"]}
    first = client.post("/api/payments/reverse", headers=amina, json=body).json()
    trace = first["trace"]
    assert trace["request"]["mti"] == "0400" and trace["result"]["approved"]
    assert trace["result"]["operation"] == "reversal"
    assert {s["key"]: s["status"] for s in trace["steps"]}["issuer"] == "passed"
    assert first["overview"]["accounts"][0]["balance"] == pytest.approx(account["balance"])

    lines = client.get(f"/api/accounts/{account['id']}/statement?limit=3", headers=amina).json()
    assert any(l["kind"] == "refund" and l["title"].startswith("Annulation") and l["amount"] == 182.5
               for l in lines)
    state = _state(client)
    assert state.bank.spent_today(state.bank.cards[card]) == 0       # plafond journalier libere

    again = client.post("/api/payments/reverse", headers=amina, json=body).json()
    assert not again["trace"]["result"]["approved"] and again["trace"]["result"]["code"] == "12"
    assert again["overview"]["accounts"][0]["balance"] == pytest.approx(account["balance"])
    assert client.post("/api/payments/reverse", headers=amina,
                       json={"card_id": card, "stan": "000001"}).status_code == 404
    youssef = _login(client, "youssef", "demo1234")
    assert client.post("/api/payments/reverse", headers=youssef, json=body).status_code == 404
    kinds = {e["type"] for e in client.get("/api/soc/events?since=0", headers=analyst).json()}
    assert "reversal" in kinds


def test_annulation_dans_la_passerelle_sans_emetteur_puis_avec():
    key, guard = secrets.token_bytes(16), ReplayGuard(MemoryStore())
    original = build_auth_request("4111110048213370", 4500, "TPE-0001", "SB-MARCHE-CASA")
    raw = sign_message(build_reversal_request(original), key)
    # Sans emetteur capable d'annuler, le type 0400 reste refuse (comportement historique).
    assert verify_and_decode(process_message(raw, "TPE-0001", key, guard), key)["39"] == "30"

    seen = []

    def reverser(request):
        seen.append(request)
        return AuthorizationResult("00")

    raw = sign_message(build_reversal_request(original), key)
    answer = verify_and_decode(process_message(raw, "TPE-0001", key, guard, reverser=reverser), key)
    assert answer["t"] == "0410" and answer["39"] == "00"
    assert (seen[0].original_stan, seen[0].original_transmitted) == (original["11"], original["7"])
    assert seen[0].amount == 45.0 and seen[0].original_mti == "0100"
    # Donnees d'origine absentes : refuse avant d'atteindre la banque.
    broken = {k: v for k, v in build_reversal_request(original).items() if k != "62"}
    answer = verify_and_decode(process_message(sign_message(broken, key), "TPE-0001", key, guard,
                                               reverser=reverser), key)
    assert answer["39"] == "30" and len(seen) == 1


# --- 12. distributeur -----------------------------------------------------------------------------
def test_retrait_par_billets_et_code_pin_obligatoire(client, analyst, amina):
    before = _overview(client, amina)["accounts"][0]["balance"]
    ok = _pay(client, amina, "SB-ATM-CASA", 300)
    assert ok["trace"]["result"]["approved"] and not ok["trace"]["result"]["reversible"]
    assert any(f["id"] == "3" and f["value"].startswith("010000") for f in ok["trace"]["request"]["fields"])
    assert ok["overview"]["accounts"][0]["balance"] == pytest.approx(before - 300)
    assert _pay(client, amina, "SB-ATM-CASA", 250)["trace"]["result"]["code"] == "13"
    assert _pay(client, amina, "SB-ATM-CASA", 200, method="contactless")["trace"]["result"]["code"] == "65"


def test_consultation_de_solde_sans_debit_ni_ligne_de_releve(client, analyst, amina):
    before = _overview(client, amina)
    account, card = before["accounts"][0], before["cards"][0]["id"]
    url = f"/api/accounts/{account['id']}/statement?limit=200"
    lines = len(client.get(url, headers=amina).json())
    body = {"card_id": card, "merchant_id": "SB-ATM-CASA", "pin": "4821"}
    result = client.post("/api/atm/balance", headers=amina, json=body).json()
    assert result["trace"]["result"]["approved"] and result["balance"] == pytest.approx(account["balance"])
    assert result["overview"]["accounts"][0]["balance"] == pytest.approx(account["balance"])
    assert len(client.get(url, headers=amina).json()) == lines
    steps = {s["key"]: s for s in result["trace"]["steps"]}
    assert steps["ai"]["status"] == "info" and steps["issuer"]["status"] == "passed"
    # Le solde voyage dans DE54, jamais dans le journal d'evenements.
    events = client.get("/api/soc/events?since=0", headers=analyst).json()
    inquiry = [e for e in events if e["type"] == "inquiry"]
    assert inquiry and "balance" not in inquiry[-1] and str(account["balance"]) not in str(inquiry[-1])
    assert client.post("/api/atm/balance", headers=amina,
                       json={**body, "merchant_id": "SB-MARCHE-CASA"}).status_code == 422
    assert decode_balance(encode_balance(24350.75)) == 24350.75
    assert decode_balance(encode_balance(-12.5)) == -12.5


def test_carte_retenue_apres_trois_codes_pin_errones_au_distributeur(client, analyst, amina):
    card = _overview(client, amina)["cards"][0]["id"]
    body = {"card_id": card, "merchant_id": "SB-ATM-CASA", "pin": "0000"}
    codes = [client.post("/api/atm/balance", headers=amina, json=body).json()["trace"]["result"]["code"]
             for _ in range(3)]
    assert codes == ["55", "55", "38"]
    state = client.get("/api/overview", headers=amina).json()["cards"][0]
    assert state["status"] == "frozen" and state["freeze_reason"] == CAPTURE_REASON and state["pin_locked"]
    assert _pay(client, amina, "SB-MARCHE-CASA", 20)["trace"]["result"]["code"] == "62"


# --- 13. revocation ---------------------------------------------------------------------------------
def test_certificat_revoque_refuse_a_la_poignee_de_main_puis_reemis(client, analyst, amina):
    view = client.get("/api/soc/pki", headers=analyst).json()
    number = view["crl"]["number"]
    assert view["crl"]["count"] == 0 and not any(t["revoked"] for t in view["terminals"])
    assert client.get("/api/soc/pki", headers=amina).status_code == 403
    assert _pay(client, amina, "SB-CAFE-RABAT", 30)["trace"]["result"]["approved"]

    url = "/api/soc/pki/TPE-0002"
    view = client.post(f"{url}/revoke", headers=analyst, json={"reason": "key_compromise"}).json()
    assert view["crl"]["number"] == number + 1 and view["revoked"][0]["terminal"] == "TPE-0002"
    assert client.post(f"{url}/revoke", headers=analyst, json={}).status_code == 409
    assert client.post("/api/soc/pki/TPE-0001/revoke", headers=analyst,
                       json={"reason": "autre"}).status_code == 422
    assert client.post("/api/soc/pki/TPE-XXXX/revoke", headers=analyst, json={}).status_code == 404

    refused = _pay(client, amina, "SB-CAFE-RABAT", 30)["trace"]
    assert not refused["result"]["approved"] and refused["result"]["reason"] == "CERT_REVOKED"
    assert refused["result"]["blocked_by"] == "tls" and refused["steps"][0]["status"] == "failed"
    assert _pay(client, amina, "SB-MARCHE-CASA", 30)["trace"]["result"]["approved"]   # les autres passent
    rules = {a["rule"] for a in client.get("/api/soc/alerts", headers=analyst).json()}
    assert "REVOKED_CERTIFICATE" in rules

    # La liste publiee est une vraie CRL X.509 signee par l'autorite.
    state = _state(client)
    crl = x509.load_pem_x509_crl(state.payx.crl.path.read_bytes())
    ca = x509.load_pem_x509_certificate((state.pki_dir / "ca" / "ca.crt").read_bytes())
    assert crl.is_signature_valid(ca.public_key()) and len(crl) == 1

    view = client.post(f"{url}/reissue", headers=analyst).json()
    terminal = next(t for t in view["terminals"] if t["id"] == "TPE-0002")
    assert not terminal["revoked"] and view["crl"]["count"] == 1
    assert _pay(client, amina, "SB-CAFE-RABAT", 30)["trace"]["result"]["approved"]
    actions = {a["action"] for a in client.get("/api/soc/overview", headers=analyst).json()["actions"]}
    assert {"REVOKE_CERT", "REISSUE_CERT"} <= actions


def test_reinitialiser_vide_la_liste_de_revocation(client, analyst, amina):
    client.post("/api/soc/pki/TPE-0001/revoke", headers=analyst, json={})
    assert not _pay(client, amina, "SB-MARCHE-CASA", 30)["trace"]["result"]["approved"]
    assert client.post("/api/lab/reset", headers=analyst).status_code == 200
    assert client.get("/api/soc/pki", headers=analyst).json()["crl"]["count"] == 0
    assert _pay(client, amina, "SB-MARCHE-CASA", 30)["trace"]["result"]["approved"]


# --- 14. rotation des cles ---------------------------------------------------------------------------
def test_rotation_des_cles_ancien_sceau_refuse_nouveau_accepte(client, analyst, amina):
    state = _state(client)
    old_key = state.fleet.mac_key("TPE-0001")
    before = next(t for t in client.get("/api/soc/terminals", headers=analyst).json()
                  if t["id"] == "TPE-0001")
    entry = client.post("/api/soc/terminals/TPE-0001/rotate-keys", headers=analyst).json()
    assert entry["ok"] and entry["tak"]["old"] == before["tak_kcv"] != entry["tak"]["new"]
    assert entry["tpk"]["old"] == before["tpk_kcv"] != entry["tpk"]["new"]
    after = next(t for t in client.get("/api/soc/terminals", headers=analyst).json()
                 if t["id"] == "TPE-0001")
    assert after["tak_kcv"] == entry["tak"]["new"] and after["kcv_ok"]
    assert state.fleet.mac_key("TPE-0001") != old_key
    assert kcv(state.hsm.terminal_key("TPE-0001")) == entry["tak"]["new"]

    assert _pay(client, amina, "SB-MARCHE-CASA", 60)["trace"]["result"]["approved"]   # puce + PIN
    view = client.get("/api/soc/pki", headers=analyst).json()
    assert view["ceremonies"][0]["terminal"] == "TPE-0001" and len(view["ceremonies"][0]["steps"]) == 4
    assert client.post("/api/soc/terminals/GAB-0002/rotate-keys", headers=analyst).status_code == 409
    assert client.post("/api/soc/terminals/TPE-0001/rotate-keys", headers=amina).status_code == 403

    result = _run(client, analyst, "stolen_key_rotation")
    assert result["outcome"] == "blocked"
    assert result["attempts"][0]["blocked_by"] == "mac" and result["attempts"][1]["approved"]


def test_hsm_rotation_les_cles_ne_sortent_que_chiffrees():
    hsm = SoftwareHsm()
    tak, tpk = secrets.token_bytes(16), secrets.token_bytes(16)
    hsm.import_terminal_key("T1", tak)
    hsm.import_terminal_pin_key("T1", tpk)
    wrapped = hsm.rotate_terminal_keys("T1")
    assert set(wrapped) == {"tak", "tpk"} and all(len(v) == 16 for v in wrapped.values())
    new_tak = SoftwareAes(tpk).decrypt_block(wrapped["tak"])
    assert new_tak not in (tak, wrapped["tak"]) and kcv(hsm.terminal_key("T1")) == kcv(new_tak)
    assert kcv(hsm.terminal_key("T1")) != kcv(tak)                    # l'ancienne cle est detruite
    with pytest.raises(HsmKeyNotFound):
        hsm.rotate_terminal_keys("INCONNU")


# --- 15. cryptogramme EMV ------------------------------------------------------------------------------
def test_hsm_cryptogramme_emv():
    hsm, pan = SoftwareHsm(), "4111110048213370"
    hsm.generate_issuer_master_key("IMK")
    chip = hsm.card_application("IMK", pan)
    data = cryptogram_input(8550, "504", b"\x01\x02\x03\x04", 7)
    arqc = chip.cmac(data)[:8]
    assert hsm.verify_cryptogram("IMK", pan, data, arqc)
    assert not hsm.verify_cryptogram("IMK", pan, cryptogram_input(9999, "504", b"\x01\x02\x03\x04", 7), arqc)
    assert not hsm.verify_cryptogram("IMK", "5555551073509123", data, arqc)     # autre carte, autre cle
    assert not hsm.verify_cryptogram("IMK", pan, data, arqc[:4])
    with pytest.raises(HsmKeyNotFound):
        hsm.mac_key("IMK")                       # une cle maitre ne sert qu'a deriver
    assert not [m for m in dir(chip) if "key" in m.lower() or "value" in m.lower()]
    icc = parse_icc(build_icc(arqc, 7, b"\x01\x02\x03\x04"))
    assert (icc.arqc, icc.atc, icc.unpredictable) == (arqc, 7, b"\x01\x02\x03\x04")
    for broken in (None, "", "9F2608", "ZZ", build_icc(arqc, 7, b"\x01\x02\x03\x04")[:30]):
        with pytest.raises(EmvError):
            parse_icc(broken)


def test_paiement_par_puce_porte_un_cryptogramme_verifie(client, analyst, amina):
    first = _pay(client, amina, "SB-MARCHE-CASA", 85.5)["trace"]
    assert first["result"]["approved"] and [s["status"] for s in first["steps"]] == ["passed"] * 13
    assert any(f["id"] == "55" and "ARQC" in f["value"] for f in first["request"]["fields"])
    issuer = next(s for s in first["steps"] if s["key"] == "issuer")
    assert "Cryptogramme EMV" in issuer["detail"] and "ATC 1" in issuer["detail"]
    second = _pay(client, amina, "SB-MARCHE-CASA", 40, method="contactless")["trace"]
    assert second["result"]["approved"]
    assert "ATC 2" in next(s for s in second["steps"] if s["key"] == "issuer")["detail"]
    online = _pay(client, amina, "SB-WEB-SOUK", 120, method="online")["trace"]
    assert online["result"]["approved"] and not any(f["id"] == "55" for f in online["request"]["fields"])
    assert _state(client).hsm.has_key(IMK_LABEL)


def test_carte_clonee_sans_puce_et_cryptogramme_rejoue(client, analyst, amina):
    before = _overview(client, amina)["accounts"][0]["balance"]
    clone = _run(client, analyst, "emv_clone")
    assert clone["outcome"] == "blocked" and [a["code"] for a in clone["attempts"]] == ["82"] * 3
    assert all(a["blocked_by"] == "issuer" for a in clone["attempts"])
    assert "CLONED_CARD" in {a["rule"] for a in clone["alerts"]}
    assert _overview(client, amina)["accounts"][0]["balance"] == pytest.approx(before)

    replay = _run(client, analyst, "emv_replay")
    assert replay["outcome"] == "blocked"
    assert [a["approved"] for a in replay["attempts"]] == [True, False, False]
    assert [a["code"] for a in replay["attempts"][1:]] == ["82", "82"]
    assert replay["trace"]["result"]["blocked_by"] == "issuer"       # et non l'anti-rejeu


# --- scenarios du laboratoire --------------------------------------------------------------------------
def test_nouveaux_scenarios_du_laboratoire(client, analyst, amina):
    scenarios = {s["id"] for s in client.get("/api/lab/scenarios", headers=analyst).json()}
    new = {"revoked_certificate", "stolen_key_rotation", "emv_clone", "emv_replay", "double_reversal"}
    assert new <= scenarios and len(scenarios) == 27

    before = _overview(client, amina)["accounts"][0]["balance"]
    double = _run(client, analyst, "double_reversal")
    assert double["outcome"] == "blocked"
    assert [a["code"] for a in double["attempts"]] == ["00", "00", "12", "25"]
    assert _overview(client, amina)["accounts"][0]["balance"] == pytest.approx(before)

    revoked = _run(client, analyst, "revoked_certificate")
    assert revoked["outcome"] == "blocked" and revoked["trace"]["result"]["reason"] == "CERT_REVOKED"
    assert revoked["attempts"][1]["approved"]                  # le terminal de remplacement paie
    assert {a["action"] for a in revoked["actions"]} >= {"REVOKE_CERT", "REISSUE_CERT"}
    # Rejouable : un deuxieme lancement donne le meme resultat.
    assert _run(client, analyst, "revoked_certificate")["outcome"] == "blocked"
