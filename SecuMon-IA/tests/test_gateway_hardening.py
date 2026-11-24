"""Tests des durcissements de la passerelle : Luhn, autorisation (IA + emetteur), refus par
defaut, quarantaine, store en memoire."""
from secumon.gateway.blocklist import TerminalBlocklist
from secumon.gateway.memstore import MemoryStore
from secumon.gateway.ratelimit import RateLimiter
from secumon.gateway.replay import ReplayGuard
from secumon.gateway.server import AuthorizationResult, process_message
from secumon.gateway.tokenization import PanTokenizer
from secumon.iso8583.mac import sign_message, verify_and_decode
from secumon.iso8583.messages import build_auth_request, luhn_complete, luhn_valid

KEY = bytes(range(16))
PAN = "4111111111111111"


def _send(pan=PAN, authorizer=None, amount=15000):
    raw = sign_message(build_auth_request(pan, amount, "TPE-0001", "MERCHANT0000001"), KEY)
    response = process_message(raw, "TPE-0001", KEY, ReplayGuard(MemoryStore()),
                               PanTokenizer("00" * 32), None, None, authorizer)
    return verify_and_decode(response, KEY)["39"]


def test_luhn():
    assert luhn_valid("4111111111111111")
    assert not luhn_valid("4111111111111112")
    assert not luhn_valid("41111111")            # trop court
    assert not luhn_valid("4111a11111111111")
    assert luhn_valid(luhn_complete("411111004821337"))


def test_pan_avec_mauvaise_cle_de_luhn_refuse():
    assert _send(pan="4111111111111112") == "14"


def test_sans_authorizer_comportement_historique():
    assert _send() == "00"


def test_authorizer_decide_du_code_reponse_et_ne_voit_jamais_le_pan():
    seen = {}

    def authorizer(request):
        seen["request"] = request
        return AuthorizationResult("59", {"decision": "DECLINE"})

    assert _send(authorizer=authorizer) == "59"
    request = seen["request"]
    assert request.amount == 150.0 and request.terminal_id == "TPE-0001"
    assert request.token != PAN and request.token[:6] == PAN[:6] and request.token[-4:] == PAN[-4:]
    assert PAN not in repr(request)


def test_panne_de_l_autorisation_refuse_par_defaut():
    def broken(_request):
        raise RuntimeError("moteur IA indisponible")

    assert _send(authorizer=broken) == "96"      # jamais d'approbation sans decision


def test_blocklist():
    blocklist = TerminalBlocklist()
    assert not blocklist.is_blocked("TPE-0001")
    blocklist.block("TPE-0001", "force brute sur le MAC", "soc")
    assert blocklist.is_blocked("TPE-0001") and not blocklist.is_blocked("TPE-0002")
    assert blocklist.entry("TPE-0001")["reason"] == "force brute sur le MAC"
    assert blocklist.unblock("TPE-0001") and not blocklist.is_blocked("TPE-0001")
    assert not blocklist.is_blocked(None)


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


def test_memstore_nx_et_expiration():
    clock = Clock()
    store = MemoryStore(clock)
    assert store.set("k", "1", nx=True, ex=10) is True
    assert store.set("k", "1", nx=True, ex=10) is None      # deja vu : rejeu
    clock.t = 11
    assert store.set("k", "1", nx=True, ex=10) is True      # expire : accepte de nouveau
    assert store.get("absent") is None


def test_memstore_compteur_et_rate_limiter():
    clock = Clock()
    store = MemoryStore(clock)
    assert [store.incr("c") for _ in range(3)] == [1, 2, 3]
    assert store.expire("c", 2)
    clock.t = 3
    assert store.incr("c") == 1                            # le compteur a disparu tout seul
    limiter = RateLimiter(MemoryStore(clock), max_per_second=2)
    assert [limiter.allow("TPE-0001", now=5.0) for _ in range(3)] == [True, True, False]
    assert limiter.allow("TPE-0001", now=6.0)


def test_rejeu_avec_le_store_en_memoire():
    guard = ReplayGuard(MemoryStore())
    raw = sign_message(build_auth_request(PAN, 100, "TPE-0001", "MERCHANT0000001"), KEY)
    first = process_message(raw, "TPE-0001", KEY, guard)
    second = process_message(raw, "TPE-0001", KEY, guard)
    assert verify_and_decode(first, KEY)["39"] == "00"
    assert verify_and_decode(second, KEY)["39"] == "94"
