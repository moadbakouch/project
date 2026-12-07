"""Tests de l'IDS (regles + modele comportemental), du SOC et de l'agent de reponse."""
from secumon.agent.responder import ResponseAgent
from secumon.gateway.blocklist import TerminalBlocklist
from secumon.ids.behaviour import MIN_MESSAGES, TerminalBehaviourModel
from secumon.ids.detector import IntrusionDetector
from secumon.soc.center import SocCenter


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def _stack(agent=True):
    clock = Clock()
    soc = SocCenter(TerminalBlocklist())
    ids = IntrusionDetector(on_alert=soc.on_alert, clock=clock)
    frozen = []
    responder = ResponseAgent(soc, freeze_card=lambda card, reason: frozen.append(card) or True,
                              notify_card_owner=lambda *a: None, enabled=agent)
    return clock, soc, ids, responder, frozen


def _sec(reason, terminal="TPE-0001", **kw):
    return {"type": "security", "reason": reason, "terminal": terminal, **kw}


def test_un_mac_invalide_alerte_haute_trois_alerte_critique_et_quarantaine():
    clock, soc, ids, _, _ = _stack()
    ids.ingest(_sec("MAC_INVALID"))
    assert [a.rule for a in soc.alerts.values()] == ["MESSAGE_TAMPERING"]
    ids.ingest(_sec("MAC_INVALID"))
    assert not soc.blocklist.is_blocked("TPE-0001")
    ids.ingest(_sec("MAC_INVALID"))
    rules = {a.rule: a for a in soc.alerts.values()}
    assert rules["MAC_BRUTE_FORCE"].severity == "critical"
    assert rules["MESSAGE_TAMPERING"].count == 2            # doublons regroupes
    assert soc.blocklist.is_blocked("TPE-0001")             # agent : quarantaine automatique
    assert soc.actions[-1]["action"] == "QUARANTINE_TERMINAL" and soc.actions[-1]["automatic"]


def test_fenetre_glissante_les_vieux_evenements_ne_comptent_plus():
    clock, soc, ids, _, _ = _stack()
    for _ in range(2):
        ids.ingest(_sec("MAC_INVALID"))
    clock.t += 3600
    ids.ingest(_sec("MAC_INVALID"))
    assert "MAC_BRUTE_FORCE" not in {a.rule for a in soc.alerts.values()}


def test_agent_desactive_aucune_action_automatique():
    _, soc, ids, _, _ = _stack(agent=False)
    for _ in range(3):
        ids.ingest(_sec("MAC_INVALID"))
    assert not soc.blocklist.is_blocked("TPE-0001") and soc.counters["alerts"] == 2


def test_usurpation_critique_des_le_premier_evenement():
    _, soc, ids, _, _ = _stack()
    ids.ingest(_sec("IMPERSONATION", terminal="TPE-0002"))
    assert soc.blocklist.is_blocked("TPE-0002")


def test_certificat_pirate_regroupe_par_adresse_et_non_par_port():
    _, soc, ids, _, _ = _stack()
    ids.ingest(_sec("TLS_REFUSED", terminal=None, peer="('10.0.0.9', 50001)"))
    ids.ingest(_sec("TLS_REFUSED", terminal=None, peer="('10.0.0.9', 50002)"))
    (alert,) = soc.alerts.values()
    assert alert.source == "10.0.0.9" and alert.source_kind == "peer" and alert.count == 2


def test_carte_attaquee_gelee_par_l_agent():
    _, soc, ids, _, frozen = _stack()
    tx = {"type": "transaction", "card": "CARD-0001", "decision": "DECLINE", "response_code": "59"}
    ids.ingest(tx)
    assert frozen == []
    ids.ingest(tx)
    assert frozen == ["CARD-0001"]
    assert {a.rule for a in soc.alerts.values()} == {"FRAUD_BLOCKED", "CARD_UNDER_ATTACK"}


def test_trois_erreurs_de_pin_alerte():
    _, soc, ids, _, _ = _stack()
    for code in ("55", "55", "75"):
        ids.ingest({"type": "transaction", "card": "CARD-0001", "decision": "APPROVE",
                    "response_code": code})
    assert [a.rule for a in soc.alerts.values()] == ["PIN_GUESSING"]


def test_soc_file_de_revue_et_compteurs():
    soc = SocCenter(TerminalBlocklist())
    soc.ingest({"type": "transaction", "seq": 4, "decision": "REVIEW", "response_code": "00",
                "card": "CARD-0001", "user": "amina", "amount": 9000.0, "prev": "x", "hash": "y"})
    soc.ingest({"type": "transaction", "seq": 5, "decision": "APPROVE", "response_code": "00"})
    soc.ingest(_sec("REPLAY"))
    (case,) = soc.reviews.values()
    assert case.status == "pending" and case.amount == 9000.0
    assert "hash" not in soc.feed[0]                        # le fil n'expose pas la chaine
    assert soc.overview()["pending_reviews"] == 1
    assert soc.counters["approved"] == 2 and soc.blocked_attacks["REPLAY"] == 1
    assert soc.close_review(case.id, "confirmed_fraud", "analyst").status == "confirmed_fraud"
    assert soc.close_review(case.id, "n'importe quoi", "analyst") is None
    assert [e["seq"] for e in soc.events_since(4)] == [5]


def test_quarantaine_manuelle_tracee():
    soc = SocCenter(TerminalBlocklist())
    soc.quarantine("GAB-0001", "skimmer suspecte", "analyst")
    assert soc.blocklist.is_blocked("GAB-0001") and soc.actions[-1]["by"] == "analyst"
    assert soc.release("GAB-0001", "analyst") and not soc.release("GAB-0001", "analyst")


def _feed(model, clock, terminal, n, per_second, declined=True):
    for i in range(n):
        clock.t += 1.0 / per_second
        model.observe({"type": "transaction", "terminal": terminal, "token": f"tok{i}",
                       "amount": 15.0, "response_code": "14" if declined else "00"})


def test_modele_comportemental_flood_lent_detecte_terminal_normal_ignore():
    clock = Clock()
    model = TerminalBehaviourModel(clock=clock)
    assert model.critical >= model.threshold
    _feed(model, clock, "TPE-CALME", 3, per_second=0.2, declined=False)   # 3 paiements en 15 s
    assert model.check() == []
    _feed(model, clock, "TPE-FOU", 40, per_second=8)                       # sous la limite de debit
    flagged = model.check()
    assert [t for t, _, _ in flagged] == ["TPE-FOU"]
    _, score, window = flagged[0]
    assert score >= model.threshold and window["messages"] >= MIN_MESSAGES
    assert model.check() == []                                             # pas de doublon immediat


def test_revue_seulement_pour_un_paiement_accepte():
    """Un paiement juge REVIEW par l'IA mais refuse par la banque n'ouvre ni dossier ni alerte."""
    from secumon.gateway.blocklist import TerminalBlocklist
    from secumon.ids.detector import IntrusionDetector
    from secumon.soc.center import SocCenter

    soc, ids = SocCenter(TerminalBlocklist()), IntrusionDetector()
    refused = {"type": "transaction", "decision": "REVIEW", "response_code": "62", "card": "C1"}
    accepted = {**refused, "response_code": "00"}
    assert soc.ingest(refused) is None and not ids.ingest(refused)
    assert soc.ingest(accepted) is not None and ids.ingest(accepted)


def test_nombres_au_format_francais():
    from secumon.common.fr import money, num, plural
    from secumon.fraud.scorer import REASONS

    assert num(1234567) == "1 234 567" and money(2010) == "2 010,00"
    assert plural(1, "tentative") == "1 tentative" and plural(3, "tentative") == "3 tentatives"
    assert REASONS["dist_home_km"](4228.4) == "À 4 228 km du domicile"
    assert REASONS["channel"]("swipe") == "Canal de paiement : piste magnétique"
    assert REASONS["secs_since_prev"](0.2).startswith("Moins d'une seconde")
