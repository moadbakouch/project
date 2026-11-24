"""Tests de la banque emettrice de demonstration."""
import secrets
from datetime import date, datetime

import pytest

from bankapp.bank import Bank, BankError
from secumon.fraud.features import Profile
from secumon.fraud.scorer import ScoreResult
from secumon.fraud.synthetic import Merchant, World
from secumon.gateway.server import AuthorizationRequest
from secumon.gateway.tokenization import PanTokenizer
from secumon.hsm import pinblock
from secumon.hsm.software import SoftwareHsm

PAN, PIN = "4111110048213371", "4821"
OK = ScoreResult(0.01, 0.3, "APPROVE", [], None)
PROFILE = Profile(1990, 33.57, -7.59, 120000, 0, 700, 20000, "debit", "visa", True, date(2020, 1, 1))


@pytest.fixture
def env():
    hsm = SoftwareHsm()
    hsm.generate_zone_pin_key()
    world = World(seed=1, per_city=10, online=5)
    world.add(Merchant("SHOP", "Shop", 5411, "Casablanca", "Morocco", 33.57, -7.59))
    world.add(Merchant("WEB", "Web shop", 5999, None, None, None, None))
    world.add(Merchant("PARIS", "Paris shop", 5651, "Paris", "France", 48.85, 2.35))
    bank = Bank(hsm, PanTokenizer(secrets.token_hex(32)), world,
                clock=lambda: datetime(2026, 11, 24, 12, 0, 0))
    account = bank.open_account("amina", "Amina", "Current", 5000.0)
    other = bank.open_account("youssef", "Youssef", "Current", 100.0)
    card = bank.issue_card(account, PAN, PIN, PROFILE, "11/29")
    return bank, hsm, account, other, card


def _request(card, hsm, amount, merchant="SHOP", pin=None):
    block = pinblock.encode(pin, PAN, hsm.zone_pin_key()) if pin else None
    return AuthorizationRequest("TPE-0001", "000001", card.token, card.bin, amount, "504", "5411",
                                "051", merchant, block)


def test_la_banque_ne_stocke_ni_pan_ni_pin(env):
    bank, _, _, _, card = env
    assert card.token != PAN and PAN not in repr(card) and PIN.encode() not in card.pvv
    assert bank.card_for_token(card.token) is card and bank.card_for_token("x") is None


def test_paiement_avec_bon_pin_debite_le_compte(env):
    bank, hsm, account, _, card = env
    assert bank.authorize(card, _request(card, hsm, 200.0, pin=PIN), OK)[0] == "00"
    assert account.balance == 4800.0


def test_trois_mauvais_pin_bloquent_meme_le_bon(env):
    bank, hsm, account, _, card = env
    codes = [bank.authorize(card, _request(card, hsm, 50.0, pin="0000"), OK)[0] for _ in range(3)]
    assert codes == ["55", "55", "75"] and card.pin_locked
    assert bank.authorize(card, _request(card, hsm, 50.0, pin=PIN), OK)[0] == "75"
    bank.unlock_pin(card)
    assert bank.authorize(card, _request(card, hsm, 50.0, pin=PIN), OK)[0] == "00"
    assert account.balance == 4950.0


def test_sans_pin_limite_sans_contact_en_magasin_mais_pas_en_ligne(env):
    bank, hsm, _, _, card = env
    assert bank.authorize(card, _request(card, hsm, 600.0), OK)[0] == "00"
    assert bank.authorize(card, _request(card, hsm, 600.01), OK)[0] == "65"
    assert bank.authorize(card, _request(card, hsm, 900.0, merchant="WEB"), OK)[0] == "00"


def test_controles_de_carte(env):
    bank, hsm, _, _, card = env
    bank.set_controls(card, online=False, abroad=False, daily_limit=None)
    assert bank.authorize(card, _request(card, hsm, 10.0, merchant="WEB"), OK)[0] == "57"
    assert bank.authorize(card, _request(card, hsm, 10.0, merchant="PARIS", pin=PIN), OK)[0] == "57"
    assert bank.authorize(card, _request(card, hsm, 10.0, pin=PIN), OK)[0] == "00"
    bank.freeze(card.card_id, "test")
    assert bank.authorize(card, _request(card, hsm, 10.0, pin=PIN), OK)[0] == "62"
    assert bank.notifications["amina"][-1].title == "Card frozen"
    with pytest.raises(BankError):
        bank.set_controls(card, None, None, 10.0)


def test_provision_insuffisante_et_plafond(env):
    bank, hsm, account, _, card = env
    assert bank.authorize(card, _request(card, hsm, 6000.0, pin=PIN), OK)[0] == "51"
    bank.set_controls(card, None, None, 300.0)
    assert bank.authorize(card, _request(card, hsm, 301.0, pin=PIN), OK)[0] == "61"
    assert account.balance == 5000.0


def test_carte_d_un_autre_client_introuvable(env):
    bank, _, _, _, card = env
    with pytest.raises(BankError):
        bank.owned_card("youssef", card.card_id)


def test_changement_de_pin(env):
    bank, hsm, _, _, card = env
    with pytest.raises(BankError):
        bank.change_pin(card, PIN, "1111")           # trop facile
    with pytest.raises(BankError):
        bank.change_pin(card, "9999", "7391")        # ancien PIN faux
    bank.change_pin(card, PIN, "7391")
    assert bank.authorize(card, _request(card, hsm, 10.0, pin=PIN), OK)[0] == "55"
    assert bank.authorize(card, _request(card, hsm, 10.0, pin="7391"), OK)[0] == "00"


def test_virement_avec_code_a_usage_unique(env):
    bank, _, account, other, _ = env
    small = bank.start_transfer("amina", account.id, other.id, 150.0, "lunch")
    assert small["status"] == "done" and other.balance == 250.0
    big = bank.start_transfer("amina", account.id, other.id, 2500.0, "rent")
    assert big["status"] == "otp_required" and other.balance == 250.0      # rien ne bouge avant le code
    code = bank.notifications["amina"][-1].code
    with pytest.raises(BankError) as wrong:
        bank.confirm_transfer("amina", big["challenge"], "000000" if code != "000000" else "111111")
    assert wrong.value.code == "wrong_code"
    with pytest.raises(BankError):
        bank.confirm_transfer("youssef", big["challenge"], code)            # code d'un autre client
    assert bank.confirm_transfer("amina", big["challenge"], code)["status"] == "done"
    assert other.balance == 2750.0 and account.balance == 2350.0
    with pytest.raises(BankError):
        bank.confirm_transfer("amina", big["challenge"], code)              # usage unique


def test_code_annule_apres_trois_erreurs_et_virements_invalides(env):
    bank, _, account, other, _ = env
    events = []
    bank.on_security = lambda **kw: events.append(kw)
    big = bank.start_transfer("amina", account.id, other.id, 3000.0, "")
    code = bank.notifications["amina"][-1].code
    bad = "000000" if code != "000000" else "111111"
    for expected in ("wrong_code", "wrong_code", "cancelled"):
        with pytest.raises(BankError) as err:
            bank.confirm_transfer("amina", big["challenge"], bad)
        assert err.value.code == expected
    assert len(events) == 3 and events[0]["reason"] == "OTP_FAILED"
    with pytest.raises(BankError):
        bank.confirm_transfer("amina", big["challenge"], code)
    for source, target, amount in ((other.id, account.id, 10.0), (account.id, account.id, 10.0),
                                   (account.id, other.id, 99999.0), (account.id, other.id, -5.0)):
        with pytest.raises(BankError):
            bank.start_transfer("amina", source, target, amount, "")


def test_c_etait_vous_non_rembourse_et_gele(env):
    bank, _, account, _, card = env
    account.balance -= 900.0
    bank.on_event({"type": "transaction", "card": card.card_id, "amount": 900.0, "seq": 7,
                   "response_code": "00", "decision": "REVIEW", "merchant": "WEB",
                   "merchant_name": "Web shop", "channel": "online"})
    note = bank.notifications["amina"][-1]
    assert note.needs_answer and account.balance == 4100.0
    line = bank.answer_review("amina", note.statement_id, mine=False)
    assert line["review"] == "disputed" and account.balance == 5000.0 and card.status == "frozen"
    with pytest.raises(BankError):
        bank.answer_review("amina", note.statement_id, mine=True)           # deja traite
