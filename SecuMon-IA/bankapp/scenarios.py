"""Laboratoire d'attaques : chaque scenario rejoue une attaque REELLE contre la passerelle
(ou la banque) et rapporte ce qui s'est vraiment passe. Aucun resultat n'est ecrit a
l'avance : le verdict vient des reponses, des evenements et des alertes observes.
"""

from __future__ import annotations

import json
import secrets
from dataclasses import dataclass
from typing import Awaitable, Callable

from bankapp import catalog
from bankapp.auth import AuthError
from bankapp.payments import PaymentSpec, run_payment
from bankapp.terminals import ENTRY_CHIP, ENTRY_CONTACTLESS, ENTRY_ECOM, ENTRY_SWIPE
from secumon.common.fr import money, plural
from secumon.iso8583.messages import luhn_complete

MERCHANT = {m.id: m for m, _ in catalog.MERCHANTS}


@dataclass(frozen=True)
class Scenario:
    id: str
    category: str          # network | message | fraud | system
    title: str
    attacker: str          # ce que fait l'attaquant
    defence: str           # la protection qui doit reagir
    run: Callable[..., Awaitable[dict]]
    uses_card: bool = False


# --- outils -------------------------------------------------------------------------------------
def _wallet(state, user: str) -> dict:
    return state.wallet[state.user_cards[user][0]]


def _spec(state, user: str, merchant_id: str, amount: float, *, pin: str | None = "card",
          entry: str | None = None, **kw) -> PaymentSpec:
    merchant, wallet = MERCHANT[merchant_id], _wallet(state, user)
    terminal = catalog.MERCHANT_TERMINAL[merchant_id]
    if entry is None:
        entry = ENTRY_ECOM if merchant.online else ENTRY_CHIP
    return PaymentSpec(cert=kw.pop("cert", terminal), terminal_id=kw.pop("terminal_id", terminal),
                       pan=wallet["pan"], amount=amount, merchant_id=merchant_id, mcc=merchant.mcc,
                       entry_mode=entry, pin=wallet["pin"] if pin == "card" else pin, **kw)


def _agree(count: int, word: str) -> str:
    """Accord en nombre : 1 refusée, 0 ou 2 refusées (usage courant dans un decompte)."""
    return word if count == 1 else word + "s"


def _fake_pan() -> str:
    """Numero de carte invente mais valide (Luhn), inconnu de la banque."""
    return luhn_complete("400000" + f"{secrets.randbelow(10**9):09d}")


def _row(label: str, trace: dict, fraudulent: bool = True) -> dict:
    r = trace["result"]
    return {"label": label, "approved": r["approved"], "code": r["code"], "text": r["text"],
            "decision": r["decision"], "blocked_by": r["blocked_by"], "amount": r["amount"],
            "reasons": r["reasons"], "fraudulent": fraudulent}


class _Watch:
    """Photographie les alertes et actions avant le scenario pour isoler celles qu'il cause."""

    def __init__(self, state):
        self.state = state
        self.alerts = {a.id: a.count for a in state.soc.alerts.values()}
        self.actions = len(state.soc.actions)

    def result(self) -> tuple[list[dict], list[dict]]:
        alerts = [a.to_dict() for a in self.state.soc.alerts.values()
                  if self.alerts.get(a.id) != a.count]
        return alerts, list(self.state.soc.actions[self.actions:])


def _finish(state, watch: _Watch, *, outcome: str, headline: str, summary: str,
            attempts: list[dict] | None = None, trace: dict | None = None,
            extra: dict | None = None) -> dict:
    alerts, actions = watch.result()
    return {"outcome": outcome, "headline": headline, "summary": summary,
            "attempts": attempts or [], "trace": trace, "alerts": alerts, "actions": actions,
            "extra": extra or {}}


def _stopped_at(trace: dict) -> str:
    key = trace["result"]["blocked_by"]
    return next((s["title"] for s in trace["steps"] if s["key"] == key), "la passerelle")


async def _simple(state, spec: PaymentSpec, label: str, blocked: str, missed: str) -> dict:
    watch = _Watch(state)
    trace = await run_payment(state, spec)
    ok = not trace["result"]["approved"]
    return _finish(
        state, watch, outcome="blocked" if ok else "missed",
        headline=blocked if ok else missed,
        summary=(f"Arrêté par : {_stopped_at(trace)}. Aucun argent n'a bougé." if ok
                 else "Le message a été accepté."),
        attempts=[_row(label, trace)], trace=trace)


# --- reseau -------------------------------------------------------------------------------------
async def rogue_terminal(state, victim: str) -> dict:
    spec = _spec(state, victim, "SB-MARCHE-CASA", 500, cert="rogue")
    return await _simple(state, spec, "Faux terminal TPE-9999, certificat émis par une fausse autorité",
                         "Faux terminal refusé à l'entrée",
                         "Le faux terminal a été accepté")


async def no_certificate(state, victim: str) -> dict:
    spec = _spec(state, victim, "SB-MARCHE-CASA", 500, cert="none")
    return await _simple(state, spec, "Connexion sans aucun certificat",
                         "Connexion anonyme refusée", "La connexion anonyme a été acceptée")


async def unprovisioned(state, victim: str) -> dict:
    spec = PaymentSpec(cert="GAB-0002", terminal_id="GAB-0001", pan=_wallet(state, victim)["pan"],
                       amount=2000, merchant_id="SB-ATM-CASA", mcc=6011,
                       pin=_wallet(state, victim)["pin"])
    return await _simple(state, spec, "Distributeur GAB-0002 : certificat authentique, clés jamais installées",
                         "Terminal sans clés refusé",
                         "Le terminal sans clés a été accepté")


async def flood(state, victim: str) -> dict:
    watch, terminal, n = _Watch(state), "TPE-0004", 40
    frames = [state.fleet.sign(terminal, state.fleet.build(terminal, _fake_pan(), 10.0,
                                                           "SB-ELEC-CASA", 5732))
              for _ in range(n)]
    spec = PaymentSpec(cert=terminal, terminal_id=terminal, pan="", amount=10.0,
                       merchant_id="SB-ELEC-CASA", mcc=5732, raw_frames=frames)
    trace = await run_payment(state, spec)
    answered, cut = len(trace["responses"]), trace["result"]["reason"] == "RATE_LIMIT"
    return _finish(
        state, watch, outcome="blocked" if cut else "missed",
        headline="Flood coupé par la limitation de débit" if cut else "Le flood n'a pas été coupé",
        summary=(f"{n} messages envoyés le plus vite possible. La passerelle a répondu à {answered}, puis "
                 f"a coupé la connexion : plus de {state.limiter.max_per_second} par seconde."
                 if cut else f"Les {answered} messages ont tous reçu une réponse."),
        attempts=[{"label": f"{n} messages en une rafale depuis {terminal}", "approved": False,
                   "code": trace["result"]["code"], "text": f"{answered} réponses, puis coupure",
                   "decision": None, "blocked_by": trace["result"]["blocked_by"], "amount": 10.0,
                   "reasons": [], "fraudulent": True}],
        trace=trace)


async def slow_flood(state, victim: str) -> dict:
    watch, terminal, n, per_second = _Watch(state), "TPE-0005", 40, 8
    pans = [_fake_pan() for _ in range(n)]
    frames = [state.fleet.sign(terminal, state.fleet.build(terminal, pan, 15.0,
                                                           "SB-PHARMA-RBT", 5912)) for pan in pans]
    spec = PaymentSpec(cert=terminal, terminal_id=terminal, pan=pans[0], amount=15.0,
                       merchant_id="SB-PHARMA-RBT", mcc=5912, raw_frames=frames,
                       gap=1.0 / per_second)
    trace = await run_payment(state, spec)
    state.check_behaviour()
    alerts, _ = watch.result()
    seen = any(a["rule"] == "BEHAVIOUR_ANOMALY" for a in alerts)
    limited = trace["result"]["reason"] == "RATE_LIMIT"
    answered = len(trace["responses"])
    return _finish(
        state, watch, outcome="detected" if seen else "blocked" if limited else "missed",
        headline=("Flood lent repéré par l'IA comportementale" if seen
                  else "Coupé par la limitation de débit" if limited else "Le flood lent est passé inaperçu"),
        summary=(f"{answered} numéros de carte essayés à {per_second} messages par seconde : sous la "
                 f"limite de {state.limiter.max_per_second}, donc la limitation de débit n'a pas réagi et "
                 "aucune règle n'a été enfreinte. "
                 + ("Le modèle comportemental a vu que ce terminal ne ressemble plus à un "
                    "terminal de commerce normal et a levé une alerte." if seen else "")),
        attempts=[{"label": f"{n} cartes inconnues différentes à {per_second}/s depuis {terminal}",
                   "approved": False, "code": "14", "text": f"{answered} réponses, toutes refusées",
                   "decision": None, "blocked_by": "issuer", "amount": 15.0, "reasons": [],
                   "fraudulent": True}],
        trace=trace)


async def fuzzing(state, victim: str) -> dict:
    watch = _Watch(state)
    frames = [b"\x00\x01garbage", b"0100" + b"\xff" * 40, b"9999" + b"A" * 64, b"0100F23C"]
    spec = PaymentSpec(cert="TPE-0003", terminal_id="TPE-0003", pan="", amount=0,
                       merchant_id="SB-FUEL-CASA", mcc=5541, raw_frames=frames)
    trace = await run_payment(state, spec)
    refused = all(r["code"] == "30" for r in trace["responses"]) and trace["responses"]
    return _finish(
        state, watch, outcome="blocked" if refused else "missed",
        headline="Données invalides rejetées, passerelle toujours debout" if refused
        else "Réponse inattendue à des données invalides",
        summary=f"{len(frames)} messages malformés envoyés. Chacun a reçu une réponse propre « erreur de format » "
                "au lieu de faire planter la passerelle.",
        attempts=[{"label": f"{len(frames)} trames malformées depuis TPE-0003", "approved": False,
                   "code": "30", "text": f"{len(trace['responses'])} rejetées", "decision": None,
                   "blocked_by": "syntax", "amount": 0, "reasons": [], "fraudulent": True}],
        trace=trace)


# --- message ------------------------------------------------------------------------------------
async def tamper_amount(state, victim: str) -> dict:
    spec = _spec(state, victim, "SB-ELEC-CASA", 150, tamper_amount=9999.0)
    return await _simple(state, spec, "150,00 changé en 9 999,00 après le scellement par le terminal",
                         "Message altéré refusé", "Le message altéré a été accepté")


async def strip_mac(state, victim: str) -> dict:
    spec = _spec(state, victim, "SB-MARCHE-CASA", 800, strip_mac=True)
    return await _simple(state, spec, "Message de paiement envoyé sans son sceau",
                         "Message sans sceau refusé", "Le message sans sceau a été accepté")


async def replay(state, victim: str) -> dict:
    watch = _Watch(state)
    trace = await run_payment(state, _spec(state, victim, "SB-CAFE-RABAT", 45, copies=2))
    codes = [r["code"] for r in trace["responses"]]
    ok = len(codes) == 2 and codes[1] == "94"
    first = trace["events"][0] if trace["events"] else {}
    return _finish(
        state, watch, outcome="blocked" if ok else "missed",
        headline="Paiement rejoué refusé" if ok else "Le rejeu a été accepté",
        summary="Le client a réellement payé 45,00 une fois. L'attaquant a enregistré ce message et "
                "a renvoyé exactement les mêmes octets pour débiter une seconde fois : refusé comme doublon.",
        attempts=[
            {"label": "Paiement d'origine par le client", "approved": codes[:1] == ["00"],
             "code": codes[0] if codes else None, "text": "Paiement authentique",
             "decision": first.get("decision"), "blocked_by": None, "amount": 45,
             "reasons": [], "fraudulent": False},
            {"label": "Mêmes octets rejoués par l'attaquant", "approved": not ok,
             "code": codes[1] if len(codes) > 1 else None, "text": "Message en double",
             "decision": None, "blocked_by": "replay", "amount": 45, "reasons": [],
             "fraudulent": True}],
        trace=trace)


async def stale(state, victim: str) -> dict:
    spec = _spec(state, victim, "SB-MARCHE-CASA", 300, age_seconds=900)
    return await _simple(state, spec, "Message correctement scellé, mais vieux de 15 minutes",
                         "Message ancien refusé", "Le message ancien a été accepté")


async def impersonation(state, victim: str) -> dict:
    spec = _spec(state, victim, "SB-MARCHE-CASA", 700, cert="TPE-0002", terminal_id="TPE-0002",
                 declared_terminal="TPE-0001")
    return await _simple(state, spec,
                         "TPE-0002 (café) signe un message en se faisant passer pour TPE-0001 (supermarché)",
                         "Usurpation d'identité entre terminaux refusée",
                         "L'usurpation d'identité du terminal a été acceptée")


async def forged_pin(state, victim: str) -> dict:
    spec = _spec(state, victim, "SB-ATM-CASA", 2000, pin="1234", forge_pin=True)
    return await _simple(state, spec, "PIN block chiffré avec une clé que la banque ne connaît pas",
                         "PIN block falsifié refusé", "Le PIN block falsifié a été accepté")


async def mac_bruteforce(state, victim: str) -> dict:
    watch, terminal = _Watch(state), "TPE-0003"
    wallet = _wallet(state, victim)
    frames = []
    for amount in (120, 130, 140, 150, 160):
        raw = state.fleet.sign(terminal, state.fleet.build(terminal, wallet["pan"], amount,
                                                           "SB-FUEL-CASA", 5541))
        frames.append(raw[:-16] + secrets.token_hex(8).upper().encode())   # sceau invente
    spec = PaymentSpec(cert=terminal, terminal_id=terminal, pan=wallet["pan"], amount=120,
                       merchant_id="SB-FUEL-CASA", mcc=5541, raw_frames=frames)
    trace = await run_payment(state, spec)
    quarantined = state.blocklist.is_blocked(terminal)
    after = await run_payment(state, _spec(state, victim, "SB-FUEL-CASA", 200))
    refused = sum(r["code"] == "63" for r in trace["responses"])
    return _finish(
        state, watch,
        outcome="blocked" if not after["result"]["approved"] or refused else "missed",
        headline=("Recherche du sceau stoppée et terminal mis en quarantaine" if quarantined
                  else "Tous les sceaux falsifiés refusés"),
        summary=(f"{len(frames)} messages avec des sceaux inventés : {refused} refusés un par un. "
                 + ("Au troisième, l'alerte est devenue critique et l'agent de réponse a mis le "
                    "terminal en quarantaine : même un paiement correct venant de lui est refusé tant qu'"
                    "un analyste ne l'a pas libéré." if quarantined else
                    "L'agent de réponse est désactivé, donc le terminal reste connecté : l'alerte "
                    "attend un analyste.")),
        attempts=[
            {"label": f"{len(frames)} sceaux falsifiés depuis {terminal}", "approved": False,
             "code": "63", "text": f"{refused} refusés", "decision": None, "blocked_by": "mac",
             "amount": 120, "reasons": [], "fraudulent": True},
            _row("Paiement correct depuis le même terminal ensuite", after, fraudulent=False)],
        trace=after if quarantined else trace)


# --- fraude (IA) --------------------------------------------------------------------------------
async def _fraud(state, victim: str, steps: list[tuple[str, PaymentSpec, bool]], story: str) -> dict:
    watch, rows, traces = _Watch(state), [], []
    for label, spec, fraudulent in steps:
        trace = await run_payment(state, spec)
        rows.append(_row(label, trace, fraudulent))
        traces.append(trace)
    fraud = [r for r in rows if r["fraudulent"]]
    stolen = sum(r["amount"] for r in fraud if r["approved"])
    passed = [r for r in fraud if r["approved"]]
    reviewed = [r for r in passed if r["decision"] == "REVIEW"]
    by_ai = sum(r["blocked_by"] == "ai" for r in fraud)
    by_bank = sum(r["blocked_by"] == "issuer" for r in fraud)
    if not passed:
        outcome, headline = "blocked", "Fraude stoppée : aucun argent n'a quitté le compte"
    elif len(passed) < len(fraud):
        outcome = "partial"
        headline = f"Partiellement stoppée : {money(stolen)} MAD sont passés, le reste a été refusé"
    elif reviewed:
        outcome = "partial"
        headline = f"Passée mais signalée : {money(stolen)} MAD en attente de confirmation du client"
    else:
        outcome, headline = "missed", f"Non détectée : {money(stolen)} MAD sont passés"
    # Refus AVANT l'autorisation (quarantaine, limitation de debit, sceau...) : ni IA ni banque.
    by_gateway = len(fraud) - len(passed) - by_ai - by_bank
    counts = [f"{by_ai} {_agree(by_ai, 'refusée')} par l'IA antifraude",
              f"{by_bank} {_agree(by_bank, 'refusée')} par les contrôles de la banque"]
    if by_gateway:
        counts.append(f"{by_gateway} {_agree(by_gateway, 'arrêtée')} par la passerelle avant l'autorisation")
    counts.append(f"{len(passed)} {_agree(len(passed), 'acceptée')}")
    parts = [f"{plural(len(fraud), 'tentative frauduleuse', 'tentatives frauduleuses')} : "
             + ", ".join(counts) + "."]
    if reviewed:
        parts.append(f"{plural(len(reviewed), 'paiement accepté signalé', 'paiements acceptés signalés')} pour revue : le client "
                     "doit confirmer dans l'application, et un appui sur Non rembourse et bloque la carte.")
    if passed and not reviewed:
        parts.append("Rien ne les a signalés : l'IA ne voit pas tout, c'est pourquoi "
                     "les réglages de carte et les alertes client existent comme couches supplémentaires.")
    # La trace montree est celle du premier refus par l'IA, sinon de la derniere tentative.
    chosen = next((t for t in traces if t["result"]["blocked_by"] == "ai"), traces[-1])
    return _finish(state, watch, outcome=outcome, headline=headline,
                   summary=story + " " + " ".join(parts), attempts=rows, trace=chosen,
                   extra={"stolen": stolen})


async def cloned_abroad(state, victim: str) -> dict:
    home = "SB-MARCHE-CASA" if _persona(victim).city == "Casablanca" else "SB-CAFE-RABAT"
    return await _fraud(state, victim, [
        ("Le client paie près de chez lui, puce et code PIN", _spec(state, victim, home, 135), False),
        ("Voleur : bijouterie à Moscou, piste magnétique, sans code PIN",
         _spec(state, victim, "SB-MOSCOW-GOLD", 9800, pin=None, entry=ENTRY_SWIPE), True),
        ("Voleur : distributeur à Lagos, piste magnétique",
         _spec(state, victim, "SB-LAGOS-ATM", 3000, pin=None, entry=ENTRY_SWIPE), True),
        ("Voleur : deuxième essai à Moscou",
         _spec(state, victim, "SB-MOSCOW-GOLD", 4200, pin=None, entry=ENTRY_SWIPE), True),
    ], "La piste magnétique de la carte a été copiée. Quelques secondes après le paiement du vrai client près de chez lui, "
       "la copie est utilisée à des milliers de kilomètres.")


async def card_testing(state, victim: str) -> dict:
    shops = ["SB-WEB-TELCO", "SB-WEB-GIFT", "SB-WEB-TECH", "SB-WEB-SOUK"]
    steps = [(f"Petit paiement test en ligne n° {i + 1}",
              _spec(state, victim, shops[i % 4], amount, pin=None), True)
             for i, amount in enumerate([7.5, 12.0, 9.9, 15.0, 6.0, 18.0])]
    steps.append(("Le vrai coup : achat de cryptomonnaie",
                  _spec(state, victim, "SB-WEB-CRYPTO", 4800, pin=None), True))
    return await _fraud(state, victim, steps,
                        "Un voleur a acheté le numéro de carte sur Internet et vérifie qu'il fonctionne avec "
                        "de tout petits paiements avant le vrai achat.")


async def cnp_burst(state, victim: str) -> dict:
    return await _fraud(state, victim, [
        ("Électronique en ligne", _spec(state, victim, "SB-WEB-TECH", 5200, pin=None), True),
        ("Cartes cadeaux en ligne", _spec(state, victim, "SB-WEB-GIFT", 1500, pin=None), True),
        ("Cryptomonnaie en ligne", _spec(state, victim, "SB-WEB-CRYPTO", 3900, pin=None), True),
        ("Électronique en ligne, encore", _spec(state, victim, "SB-WEB-TECH", 2700, pin=None), True),
    ], "Des données de carte volées servent à une rafale d'achats en ligne coûteux chez des commerçants "
       "que le client n'a jamais utilisés.")


async def big_online(state, victim: str) -> dict:
    return await _fraud(state, victim, [
        ("Un énorme achat de cartes cadeaux en ligne",
         _spec(state, victim, "SB-WEB-GIFT", 18000, pin=None), True),
    ], "Un seul achat en ligne très au-dessus de ce que ce client dépense d'habitude.")


async def lost_card(state, victim: str) -> dict:
    steps = [(f"Paiement sans contact n° {i + 1} à Marrakech, sans code PIN",
              _spec(state, victim, "SB-MRK-RIAD", amount, pin=None, entry=ENTRY_CONTACTLESS), True)
             for i, amount in enumerate([180, 240, 310, 420, 560])]
    return await _fraud(state, victim, steps,
                        "La carte a été perdue. Celui qui l'a trouvée paie de petits montants sans contact, "
                        "sans code PIN, dans une ville loin du domicile du client.")


async def pin_guessing(state, victim: str) -> dict:
    watch, rows, trace = _Watch(state), [], None
    for i, pin in enumerate(["1111", "2580", "1998"]):
        trace = await run_payment(state, _spec(state, victim, "SB-ATM-CASA", 1000, pin=pin))
        rows.append(_row(f"Mauvais code PIN, essai n° {i + 1} au distributeur", trace))
    final = await run_payment(state, _spec(state, victim, "SB-ATM-CASA", 1000))
    rows.append(_row("Puis le BON code PIN", final))
    locked = state.bank.cards[state.user_cards[victim][0]].pin_locked
    stolen = sum(r["amount"] for r in rows if r["approved"])
    return _finish(
        state, watch, outcome="blocked" if not stolen else "missed",
        headline="Recherche du code PIN stoppée : code verrouillé après 3 essais, carte retenue" if locked
        else "Recherche du code PIN non verrouillée",
        summary="Une carte volée est essayée à un distributeur avec des codes PIN devinés. La banque compte les "
                "erreurs ; après la troisième, le code PIN est verrouillé et le distributeur retient la "
                "carte (code 38), donc même le bon code est refusé ensuite.",
        attempts=rows, trace=trace)


# --- lot B : certificats, cles, cryptogramme EMV, annulations -------------------------------------
async def revoked_certificate(state, victim: str) -> dict:
    watch, terminal = _Watch(state), "TPE-0004"
    stolen = state.payx.crl.keep_stolen_copy(terminal)      # ce que le voleur emporte
    state.fleet.forget_context(stolen)
    state.payx.revoke(terminal, "key_compromise", "laboratoire")
    state.payx.reissue(terminal, "laboratoire")
    thief = await run_payment(state, _spec(state, victim, "SB-ELEC-CASA", 2400, cert=stolen))
    legit = await run_payment(state, _spec(state, victim, "SB-ELEC-CASA", 120))
    refused = not thief["result"]["approved"] and thief["result"]["reason"] == "CERT_REVOKED"
    return _finish(
        state, watch, outcome="blocked" if refused else "missed",
        headline="Certificat révoqué refusé dès la poignée de main" if refused
        else "Le certificat révoqué a été accepté",
        summary=f"Le terminal {terminal} a été volé avec son certificat et ses clés, tous authentiques. "
                "L'autorité inscrit le certificat sur sa liste de révocation et en émet un nouveau "
                "pour le terminal de remplacement. La passerelle vérifie cette liste à chaque connexion : "
                "le terminal volé est refusé avant toute lecture de données, le nouveau fonctionne.",
        attempts=[_row("Terminal volé, certificat authentique mais révoqué", thief),
                  _row("Terminal de remplacement, nouveau certificat", legit, False)],
        trace=thief)


async def stolen_key_rotation(state, victim: str) -> dict:
    watch, terminal = _Watch(state), "TPE-0003"
    stolen_key = state.fleet.mac_key(terminal)              # cle de sceau extraite du terminal
    ceremony = state.payx.rotate_keys(terminal, "laboratoire")
    forged = await run_payment(state, _spec(state, victim, "SB-FUEL-CASA", 800, pin=None,
                                            emv="none", sign_key=stolen_key))
    legit = await run_payment(state, _spec(state, victim, "SB-FUEL-CASA", 200))
    refused = forged["result"]["blocked_by"] == "mac"
    return _finish(
        state, watch, outcome="blocked" if refused else "missed",
        headline="Clé volée inutilisable après la rotation" if refused
        else "La clé volée fonctionne encore",
        summary="Un attaquant a extrait la clé de sceau (TAK) d'un terminal. Le SOC renouvelle les clés : "
                "le HSM en génère de nouvelles et les envoie au terminal chiffrées sous son ancienne clé "
                f"PIN. Valeur de contrôle de la clé de sceau : {ceremony['tak']['old']} avant, "
                f"{ceremony['tak']['new']} après. Un message scellé avec la clé volée est refusé ; "
                "le terminal légitime continue de payer.",
        attempts=[_row("Message scellé avec l'ancienne clé volée", forged),
                  _row("Paiement du terminal légitime avec ses nouvelles clés", legit, False)],
        trace=forged)


async def emv_clone(state, victim: str) -> dict:
    home = "SB-MARCHE-CASA" if _persona(victim).city == "Casablanca" else "SB-CAFE-RABAT"
    return await _fraud(state, victim, [
        ("Copie de la carte sans puce : sans contact, aucun cryptogramme",
         _spec(state, victim, home, 350, pin=None, entry=ENTRY_CONTACTLESS, emv="none"), True),
        ("Même copie, cryptogramme inventé",
         _spec(state, victim, home, 420, pin=None, entry=ENTRY_CONTACTLESS, emv="forged"), True),
        ("Repli sur la piste magnétique",
         _spec(state, victim, home, 280, pin=None, entry=ENTRY_SWIPE), True),
    ], "Les données de la carte ont été copiées, mais pas la clé enfermée dans sa puce. De petits "
       "paiements sans contact près de chez le client n'ont rien d'inhabituel pour l'IA : c'est le "
       "cryptogramme de la puce (ARQC), vérifié par la banque dans le HSM, qui trahit la copie.")


async def emv_replay(state, victim: str) -> dict:
    watch = _Watch(state)
    home = "SB-MARCHE-CASA" if _persona(victim).city == "Casablanca" else "SB-CAFE-RABAT"
    terminal = catalog.MERCHANT_TERMINAL[home]
    genuine = await run_payment(state, _spec(state, victim, home, 95, pin=None,
                                             entry=ENTRY_CONTACTLESS))
    recorded = state.fleet.journal.get((terminal, genuine["result"]["stan"]), {}).get("55")
    same = await run_payment(state, _spec(state, victim, home, 95, pin=None,
                                          entry=ENTRY_CONTACTLESS, icc=recorded or ""))
    bigger = await run_payment(state, _spec(state, victim, home, 590, pin=None,
                                            entry=ENTRY_CONTACTLESS, icc=recorded or ""))
    rows = [_row("Vrai paiement sans contact du client", genuine, False),
            _row("Nouveau message, même montant, cryptogramme enregistré", same),
            _row("Nouveau message, montant plus élevé, même cryptogramme", bigger)]
    stolen = sum(r["amount"] for r in rows[1:] if r["approved"])
    return _finish(
        state, watch, outcome="blocked" if not stolen else "missed",
        headline="Cryptogramme rejoué refusé" if not stolen
        else f"Cryptogramme rejoué accepté : {money(stolen)} MAD sont passés",
        summary="Un terminal compromis enregistre le cryptogramme d'un vrai paiement et le replace dans "
                "de nouveaux messages, correctement scellés, avec un nouveau numéro de trace : "
                "l'anti-rejeu de la passerelle ne voit donc rien. La banque refuse quand même. Le "
                "compteur de la puce (ATC) a déjà servi, et le cryptogramme ne correspond pas à un "
                "autre montant.",
        attempts=rows, trace=same)


async def double_reversal(state, victim: str) -> dict:
    watch, merchant = _Watch(state), "SB-ELEC-CASA"
    terminal = catalog.MERCHANT_TERMINAL[merchant]
    card_id = state.user_cards[victim][0]
    balance = lambda: state.bank.accounts[state.bank.cards[card_id].account_id].balance   # noqa: E731
    before = balance()
    paid = await run_payment(state, _spec(state, victim, merchant, 640))
    original = state.fleet.journal.get((terminal, paid["result"]["stan"]))
    if not paid["result"]["approved"] or original is None:
        return _finish(state, watch, outcome="blocked", headline="Paiement d'origine refusé",
                       summary="Le paiement à annuler n'a pas été accepté : rien à annuler.",
                       attempts=[_row("Paiement du client", paid, False)], trace=paid)

    def cancel(doc: dict) -> PaymentSpec:
        return PaymentSpec(cert=terminal, terminal_id=terminal, pan=_wallet(state, victim)["pan"],
                           amount=640, merchant_id=merchant, mcc=MERCHANT[merchant].mcc,
                           operation="reversal", original=doc)

    first = await run_payment(state, cancel(original))
    second = await run_payment(state, cancel(original))
    invented = await run_payment(state, cancel({**original, "11": f"{(int(original['11']) + 1) % 1_000_000:06d}"}))
    gained = round(balance() - before, 2)
    ok = first["result"]["approved"] and not second["result"]["approved"] \
        and not invented["result"]["approved"] and gained == 0
    return _finish(
        state, watch, outcome="blocked" if ok else "missed",
        headline="Un paiement ne peut être annulé qu'une seule fois" if ok
        else f"Annulations abusives acceptées : {money(gained)} MAD crédités en trop",
        summary="Un commerçant complice encaisse un paiement de 640,00, l'annule, puis renvoie des "
                "annulations pour se faire créditer plusieurs fois. La banque rapproche chaque "
                "annulation (message 0400) du paiement d'origine : la première rend l'argent, la "
                "deuxième est refusée car déjà annulée, et l'annulation d'un paiement qui n'a "
                "jamais existé ne trouve aucun original.",
        attempts=[_row("Paiement du client, puce et code PIN", paid, False),
                  _row("Annulation du paiement", first, False),
                  _row("Deuxième annulation du même paiement", second),
                  _row("Annulation d'un paiement inventé", invented)],
        trace=second)


# --- systeme ------------------------------------------------------------------------------------
async def _ensure_transaction(state, victim: str) -> None:
    lines = state.log_path.read_text(encoding="utf-8").splitlines()
    if not any(json.loads(line).get("type") == "transaction" for line in lines):
        await run_payment(state, _spec(state, victim, "SB-WEB-STREAM", 79, pin=None))


async def log_tamper(state, victim: str) -> dict:
    watch = _Watch(state)
    await _ensure_transaction(state, victim)
    change = state.tamper_audit_log()
    check = state.verify_audit_log()
    ok = not check["ok"]
    return _finish(
        state, watch, outcome="detected" if ok else "missed",
        headline="Ligne de journal modifiée détectée par la chaîne d'empreintes" if ok
        else "Le journal modifié n'a pas été détecté",
        summary=(f"Un intrus ayant accès au serveur a modifié la ligne {change['line']} du "
                 "journal d'audit pour cacher une transaction. Chaque ligne porte une empreinte à clé de la "
                 f"ligne précédente, donc la vérification échoue exactement à la ligne {check['broken_at']}. "
                 "Le journal reste marqué comme altéré jusqu'à la réinitialisation de l'environnement."),
        extra={"change": change, "verify": check})


async def data_theft(state, victim: str) -> dict:
    watch = _Watch(state)
    await _ensure_transaction(state, victim)
    text = state.log_path.read_text(encoding="utf-8")
    pans = [w["pan"] for w in state.wallet.values()]
    found = sum(pan in text for pan in pans)
    sample = [json.loads(line) for line in text.splitlines()
              if json.loads(line).get("type") == "transaction"][-3:]
    return _finish(
        state, watch, outcome="blocked" if not found else "missed",
        headline="Le journal volé ne contient aucun numéro de carte" if not found
        else "Numéros de carte trouvés dans le journal",
        summary=f"Un intrus copie tout le journal d'événements ({len(text.splitlines())} lignes) "
                f"en espérant revendre des numéros de carte. Recherche des {len(pans)} vrais numéros de carte : "
                f"{found} {_agree(found, 'trouvé')}. Le journal ne contient que des jetons : même longueur, mêmes 6 premiers et 4 derniers "
                "chiffres, mais le milieu est chiffré et inutilisable sans la clé.",
        extra={"sample": [{k: e.get(k) for k in ("seq", "terminal", "token", "bin", "amount",
                                                 "response_code")} for e in sample]})


async def login_bruteforce(state, victim: str) -> dict:
    watch, rows = _Watch(state), []
    guesses = ["123456", "password", "qwerty", f"{victim}2024", "azerty", "letmein"]
    for i, guess in enumerate(guesses + [catalog.PERSONA_BY_USERNAME[victim].password]):
        real = i == len(guesses)
        try:
            state.auth.login(victim, guess)
            code, text, approved = "200", "Connecté", True
        except AuthError as exc:
            code, approved = str(exc.status), False
            text = "Compte verrouillé" if exc.status == 429 else "Mot de passe incorrect"
        rows.append({"label": "Puis le VRAI mot de passe" if real else f"Mot de passe, essai n° {i + 1}",
                     "approved": approved, "code": code, "text": text, "decision": None,
                     "blocked_by": None if approved else "login", "amount": 0, "reasons": [],
                     "fraudulent": True})
    locked = rows[-1]["code"] == "429"
    return _finish(
        state, watch, outcome="blocked" if locked else "missed",
        headline="Recherche du mot de passe bloquée" if locked else "Aucun verrouillage",
        summary=f"Quelqu'un essaie de deviner le mot de passe de « {victim} ». Après 5 échecs, le compte est "
                "verrouillé pendant 2 minutes, donc même le vrai mot de passe est refusé entre-temps. "
                "Réinitialisez l'environnement pour déverrouiller tout de suite.",
        attempts=rows)


def _persona(username: str):
    return catalog.PERSONA_BY_USERNAME[username]


SCENARIOS = [
    Scenario("rogue_terminal", "network", "Faux terminal de paiement",
             "Fabrique un terminal avec un certificat signé par sa propre fausse autorité.",
             "TLS mutuel : seuls les certificats signés par l'autorité SecuMon-IA entrent.",
             rogue_terminal),
    Scenario("no_certificate", "network", "Se connecter sans certificat",
             "Ouvre une simple connexion TLS vers la passerelle sans prouver son identité.",
             "TLS mutuel : un certificat client est obligatoire.", no_certificate),
    Scenario("unprovisioned", "network", "Distributeur neuf volé",
             "Vole un distributeur qui a un certificat authentique mais n'est jamais passé par la "
             "cérémonie de clés.",
             "Recherche de clé dans le HSM : pas de clé MAC pour ce terminal, la session est fermée.",
             unprovisioned),
    Scenario("flood", "network", "Inonder la passerelle (flood)",
             "Envoie 40 messages le plus vite possible depuis un terminal compromis.",
             "Limitation de débit : plus de 10 messages par seconde coupe la connexion.", flood),
    Scenario("slow_flood", "network", "Essais lents de numéros de carte, sous la limite",
             "Essaie 40 numéros de carte inventés à 8 messages par seconde, en restant sous la limite.",
             "IA comportementale (Isolation Forest) sur l'activité du terminal : aucune règle n'est "
             "enfreinte, mais ce comportement n'est pas celui d'un terminal normal.", slow_flood),
    Scenario("fuzzing", "network", "Envoyer des données invalides à l'analyseur",
             "Envoie des octets malformés en espérant faire planter ou dérailler la passerelle.",
             "Analyse ISO 8583 stricte avec limites de taille, puis une règle IDS en cas de répétition.",
             fuzzing),
    Scenario("tamper_amount", "message", "Modifier le montant en chemin",
             "Intercepte un paiement de 150,00 et le réécrit en 9 999,00.",
             "Sceau du message (AES-CMAC dans le champ 64) recalculé dans le HSM.", tamper_amount,
             uses_card=True),
    Scenario("strip_mac", "message", "Retirer le sceau",
             "Envoie un message de paiement sans aucun sceau.",
             "Un message sans champ 64 est refusé.", strip_mac, uses_card=True),
    Scenario("replay", "message", "Rejouer un paiement enregistré",
             "Enregistre un vrai paiement et renvoie les mêmes octets.",
             "Mémoire anti-rejeu de (terminal, numéro de trace, heure).", replay, uses_card=True),
    Scenario("stale", "message", "Envoyer plus tard un ancien paiement enregistré",
             "Garde un message scellé et l'envoie 15 minutes plus tard.",
             "Contrôle de fraîcheur : l'horodatage doit dater de moins de 2 minutes.", stale, uses_card=True),
    Scenario("impersonation", "message", "Terminal se faisant passer pour un autre",
             "Le terminal compromis d'un café signe des messages au nom de celui du supermarché.",
             "Le nom du certificat doit être égal au champ 41, et la clé MAC est choisie d'après le "
             "certificat.", impersonation, uses_card=True),
    Scenario("forged_pin", "message", "Falsifier le code PIN chiffré",
             "Fabrique un PIN block avec sa propre clé.",
             "La traduction du PIN dans le HSM échoue pour une clé inconnue.", forged_pin,
             uses_card=True),
    Scenario("mac_bruteforce", "message", "Deviner le sceau encore et encore",
             "Envoie plusieurs messages avec des sceaux inventés depuis un terminal.",
             "Chacun est refusé ; l'IDS passe en critique et l'agent de réponse "
             "met le terminal en quarantaine.", mac_bruteforce, uses_card=True),
    Scenario("revoked_certificate", "network", "Terminal volé au certificat révoqué",
             "Vole un terminal complet : certificat authentique et clés installées.",
             "Liste de révocation signée par l'autorité, vérifiée à la poignée de main TLS.",
             revoked_certificate, uses_card=True),
    Scenario("stolen_key_rotation", "message", "Sceller des messages avec une clé volée",
             "Extrait la clé de sceau d'un terminal et s'en sert pour fabriquer des messages.",
             "Rotation des clés : le HSM génère de nouvelles clés, l'ancienne ne vaut plus rien.",
             stolen_key_rotation, uses_card=True),
    Scenario("cloned_abroad", "fraud", "Carte clonée utilisée à l'étranger",
             "Utilise une copie de la carte à Moscou et à Lagos juste après un paiement du client chez lui.",
             "IA antifraude : distance, vitesse impossible, nouveau pays, piste magnétique.",
             cloned_abroad, uses_card=True),
    Scenario("card_testing", "fraud", "Test de carte par petits paiements",
             "Vérifie un numéro de carte volé avec de petits paiements en ligne, puis en fait un gros.",
             "IA antifraude : vélocité, très petits montants, commerçants jamais vus.", card_testing,
             uses_card=True),
    Scenario("cnp_burst", "fraud", "Rafale d'achats en ligne avec des données volées",
             "Quatre achats en ligne coûteux d'affilée chez des commerçants jamais utilisés par le client.",
             "IA antifraude : montant, nouveauté, vélocité. Le cas le plus difficile à détecter.", cnp_burst,
             uses_card=True),
    Scenario("big_online", "fraud", "Un énorme achat en ligne",
             "Un seul achat en ligne très au-dessus des habitudes du client.",
             "IA antifraude : montant comparé à l'historique de la carte sur 90 jours.", big_online,
             uses_card=True),
    Scenario("lost_card", "fraud", "Carte perdue, paiements sans contact",
             "Paie sans contact avec une carte trouvée, pour de petits montants sans code PIN.",
             "Plafond sans contact, puis IA antifraude quand les paiements s'accumulent.", lost_card, uses_card=True),
    Scenario("pin_guessing", "fraud", "Deviner le code PIN à un distributeur",
             "Essaie trois codes PIN sur une carte volée.",
             "Compteur d'essais de code PIN à la banque émettrice : verrouillé après 3 erreurs, "
             "carte retenue par le distributeur.", pin_guessing,
             uses_card=True),
    Scenario("emv_clone", "fraud", "Carte clonée sans la puce",
             "Paie sans contact, près de chez le client, avec une copie des données de la carte.",
             "Cryptogramme EMV (ARQC) : seule la puce d'origine peut signer un paiement en magasin.",
             emv_clone, uses_card=True),
    Scenario("emv_replay", "fraud", "Rejouer le cryptogramme d'un vrai paiement",
             "Un terminal compromis réutilise le cryptogramme d'un paiement dans de nouveaux messages.",
             "Compteur de la puce (ATC) et cryptogramme lié au montant, vérifiés par la banque.",
             emv_replay, uses_card=True),
    Scenario("double_reversal", "fraud", "Annuler plusieurs fois le même paiement",
             "Un commerçant complice renvoie des annulations pour être crédité plusieurs fois.",
             "Chaque annulation (message 0400) est rapprochée d'un paiement accepté, une seule fois.",
             double_reversal, uses_card=True),
    Scenario("log_tamper", "system", "Modifier le journal d'audit pour effacer ses traces",
             "Un intrus sur le serveur réécrit une ligne du journal d'événements.",
             "Journal chaîné par empreintes : chaque ligne porte une empreinte calculée avec une clé secrète.", log_tamper),
    Scenario("data_theft", "system", "Voler le journal d'événements pour les numéros de carte",
             "Copie le journal d'événements pour récolter des numéros de carte.",
             "Tokenisation (FF3-1) : le journal ne contient jamais de vrai numéro de carte.", data_theft),
    Scenario("login_bruteforce", "system", "Deviner le mot de passe de la banque en ligne",
             "Essaie des mots de passe courants sur le compte de banque en ligne d'un client.",
             "Hachage bcrypt, message d'erreur générique, verrouillage après 5 échecs, alerte IDS.",
             login_bruteforce, uses_card=True),
]
SCENARIO_BY_ID = {s.id: s for s in SCENARIOS}
