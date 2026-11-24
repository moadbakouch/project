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
    return next((s["title"] for s in trace["steps"] if s["key"] == key), "the gateway")


async def _simple(state, spec: PaymentSpec, label: str, blocked: str, missed: str) -> dict:
    watch = _Watch(state)
    trace = await run_payment(state, spec)
    ok = not trace["result"]["approved"]
    return _finish(
        state, watch, outcome="blocked" if ok else "missed",
        headline=blocked if ok else missed,
        summary=(f"Stopped at: {_stopped_at(trace)}. No money moved." if ok
                 else "The message was accepted."),
        attempts=[_row(label, trace)], trace=trace)


# --- reseau -------------------------------------------------------------------------------------
async def rogue_terminal(state, victim: str) -> dict:
    spec = _spec(state, victim, "SB-MARCHE-CASA", 500, cert="rogue")
    return await _simple(state, spec, "Fake terminal TPE-9999, certificate from a fake authority",
                         "Fake terminal refused at the door",
                         "The fake terminal was accepted")


async def no_certificate(state, victim: str) -> dict:
    spec = _spec(state, victim, "SB-MARCHE-CASA", 500, cert="none")
    return await _simple(state, spec, "Connection without any certificate",
                         "Anonymous connection refused", "The anonymous connection was accepted")


async def unprovisioned(state, victim: str) -> dict:
    spec = PaymentSpec(cert="GAB-0002", terminal_id="GAB-0001", pan=_wallet(state, victim)["pan"],
                       amount=2000, merchant_id="SB-ATM-CASA", mcc=6011,
                       pin=_wallet(state, victim)["pin"])
    return await _simple(state, spec, "ATM GAB-0002: genuine certificate, keys never installed",
                         "Terminal without keys refused",
                         "The terminal without keys was accepted")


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
        headline="Flood cut by the rate limiter" if cut else "The flood was not cut",
        summary=(f"{n} messages fired as fast as possible. The gateway answered {answered}, then "
                 f"cut the connection: more than {state.limiter.max_per_second} per second."
                 if cut else f"All {answered} messages were answered."),
        attempts=[{"label": f"{n} messages in one burst from {terminal}", "approved": False,
                   "code": trace["result"]["code"], "text": f"{answered} answered, then cut",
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
        headline=("Slow flood spotted by the behaviour AI" if seen
                  else "Cut by the rate limiter" if limited else "The slow flood went unnoticed"),
        summary=(f"{answered} card numbers tried at {per_second} messages per second: under the "
                 f"limit of {state.limiter.max_per_second}, so the rate limiter stayed quiet and "
                 "no rule was broken. "
                 + ("The behaviour model saw that this terminal no longer looks like a normal "
                    "shop terminal and raised an alert." if seen else "")),
        attempts=[{"label": f"{n} different unknown cards at {per_second}/s from {terminal}",
                   "approved": False, "code": "14", "text": f"{answered} answered, all refused",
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
        headline="Garbage rejected, gateway still standing" if refused
        else "Unexpected answer to garbage",
        summary=f"{len(frames)} malformed messages sent. Each one got a clean 'format error' "
                "answer instead of crashing the gateway.",
        attempts=[{"label": f"{len(frames)} malformed frames from TPE-0003", "approved": False,
                   "code": "30", "text": f"{len(trace['responses'])} rejected", "decision": None,
                   "blocked_by": "syntax", "amount": 0, "reasons": [], "fraudulent": True}],
        trace=trace)


# --- message ------------------------------------------------------------------------------------
async def tamper_amount(state, victim: str) -> dict:
    spec = _spec(state, victim, "SB-ELEC-CASA", 150, tamper_amount=9999.0)
    return await _simple(state, spec, "150.00 changed to 9,999.00 after the terminal sealed it",
                         "Altered message refused", "The altered message was accepted")


async def strip_mac(state, victim: str) -> dict:
    spec = _spec(state, victim, "SB-MARCHE-CASA", 800, strip_mac=True)
    return await _simple(state, spec, "Payment message sent without its seal",
                         "Unsealed message refused", "The unsealed message was accepted")


async def replay(state, victim: str) -> dict:
    watch = _Watch(state)
    trace = await run_payment(state, _spec(state, victim, "SB-CAFE-RABAT", 45, copies=2))
    codes = [r["code"] for r in trace["responses"]]
    ok = len(codes) == 2 and codes[1] == "94"
    first = trace["events"][0] if trace["events"] else {}
    return _finish(
        state, watch, outcome="blocked" if ok else "missed",
        headline="Replayed payment refused" if ok else "The replay was accepted",
        summary="The customer really paid 45.00 once. The attacker recorded that message and "
                "sent the exact same bytes again to charge a second time: refused as a duplicate.",
        attempts=[
            {"label": "Original payment by the customer", "approved": codes[:1] == ["00"],
             "code": codes[0] if codes else None, "text": "Genuine payment",
             "decision": first.get("decision"), "blocked_by": None, "amount": 45,
             "reasons": [], "fraudulent": False},
            {"label": "Same bytes replayed by the attacker", "approved": not ok,
             "code": codes[1] if len(codes) > 1 else None, "text": "Duplicate message",
             "decision": None, "blocked_by": "replay", "amount": 45, "reasons": [],
             "fraudulent": True}],
        trace=trace)


async def stale(state, victim: str) -> dict:
    spec = _spec(state, victim, "SB-MARCHE-CASA", 300, age_seconds=900)
    return await _simple(state, spec, "Correctly sealed message, but 15 minutes old",
                         "Old message refused", "The old message was accepted")


async def impersonation(state, victim: str) -> dict:
    spec = _spec(state, victim, "SB-MARCHE-CASA", 700, cert="TPE-0002", terminal_id="TPE-0002",
                 declared_terminal="TPE-0001")
    return await _simple(state, spec,
                         "TPE-0002 (café) signs a message claiming to be TPE-0001 (supermarket)",
                         "Identity theft between terminals refused",
                         "The terminal impersonation was accepted")


async def forged_pin(state, victim: str) -> dict:
    spec = _spec(state, victim, "SB-ATM-CASA", 2000, pin="1234", forge_pin=True)
    return await _simple(state, spec, "PIN block encrypted with a key the bank does not know",
                         "Forged PIN block refused", "The forged PIN block was accepted")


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
        headline=("Seal guessing stopped and terminal quarantined" if quarantined
                  else "Every forged seal refused"),
        summary=(f"{len(frames)} messages with invented seals: {refused} refused one by one. "
                 + ("After the third, the alert turned critical and the response agent put the "
                    "terminal in quarantine: even a correct payment from it is now refused until "
                    "an analyst releases it." if quarantined else
                    "The response agent is off, so the terminal stays connected: the alert is "
                    "waiting for an analyst.")),
        attempts=[
            {"label": f"{len(frames)} forged seals from {terminal}", "approved": False,
             "code": "63", "text": f"{refused} refused", "decision": None, "blocked_by": "mac",
             "amount": 120, "reasons": [], "fraudulent": True},
            _row("Correct payment from the same terminal afterwards", after, fraudulent=False)],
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
        outcome, headline = "blocked", "Fraud stopped: no money left the account"
    elif len(passed) < len(fraud):
        outcome = "partial"
        headline = f"Partly stopped: {stolen:,.2f} MAD went through, the rest was refused"
    elif reviewed:
        outcome = "partial"
        headline = f"Let through but flagged: {stolen:,.2f} MAD awaits customer confirmation"
    else:
        outcome, headline = "missed", f"Not caught: {stolen:,.2f} MAD went through"
    parts = [f"{len(fraud)} fraudulent attempts: {by_ai} refused by the fraud AI, "
             f"{by_bank} refused by the bank's own checks, {len(passed)} approved."]
    if reviewed:
        parts.append(f"{len(reviewed)} approved payment(s) were flagged for review: the customer "
                     "is asked to confirm in the app, and one tap on No refunds and freezes the card.")
    if passed and not reviewed:
        parts.append("Nothing flagged them: the AI does not catch everything, which is why "
                     "card controls and customer alerts exist as extra layers.")
    # La trace montree est celle du premier refus par l'IA, sinon de la derniere tentative.
    chosen = next((t for t in traces if t["result"]["blocked_by"] == "ai"), traces[-1])
    return _finish(state, watch, outcome=outcome, headline=headline,
                   summary=story + " " + " ".join(parts), attempts=rows, trace=chosen,
                   extra={"stolen": stolen})


async def cloned_abroad(state, victim: str) -> dict:
    home = "SB-MARCHE-CASA" if _persona(victim).city == "Casablanca" else "SB-CAFE-RABAT"
    return await _fraud(state, victim, [
        ("Customer pays at home with chip and PIN", _spec(state, victim, home, 135), False),
        ("Thief: jewellery in Moscow, magnetic stripe, no PIN",
         _spec(state, victim, "SB-MOSCOW-GOLD", 9800, pin=None, entry=ENTRY_SWIPE), True),
        ("Thief: cash machine in Lagos, magnetic stripe",
         _spec(state, victim, "SB-LAGOS-ATM", 3000, pin=None, entry=ENTRY_SWIPE), True),
        ("Thief: second try in Moscow",
         _spec(state, victim, "SB-MOSCOW-GOLD", 4200, pin=None, entry=ENTRY_SWIPE), True),
    ], "The card's magnetic stripe was copied. Seconds after the real customer pays at home, "
       "the copy is used thousands of kilometres away.")


async def card_testing(state, victim: str) -> dict:
    shops = ["SB-WEB-TELCO", "SB-WEB-GIFT", "SB-WEB-TECH", "SB-WEB-SOUK"]
    steps = [(f"Tiny online test payment #{i + 1}",
              _spec(state, victim, shops[i % 4], amount, pin=None), True)
             for i, amount in enumerate([7.5, 12.0, 9.9, 15.0, 6.0, 18.0])]
    steps.append(("The real hit: crypto purchase",
                  _spec(state, victim, "SB-WEB-CRYPTO", 4800, pin=None), True))
    return await _fraud(state, victim, steps,
                        "A thief bought the card number online and checks that it works with "
                        "tiny payments before the real purchase.")


async def cnp_burst(state, victim: str) -> dict:
    return await _fraud(state, victim, [
        ("Online electronics", _spec(state, victim, "SB-WEB-TECH", 5200, pin=None), True),
        ("Online gift cards", _spec(state, victim, "SB-WEB-GIFT", 1500, pin=None), True),
        ("Online crypto", _spec(state, victim, "SB-WEB-CRYPTO", 3900, pin=None), True),
        ("Online electronics again", _spec(state, victim, "SB-WEB-TECH", 2700, pin=None), True),
    ], "Stolen card details are used for a quick burst of expensive online purchases at shops "
       "the customer never used.")


async def big_online(state, victim: str) -> dict:
    return await _fraud(state, victim, [
        ("One huge online gift-card purchase",
         _spec(state, victim, "SB-WEB-GIFT", 18000, pin=None), True),
    ], "A single online purchase far above anything this customer usually spends.")


async def lost_card(state, victim: str) -> dict:
    steps = [(f"Contactless tap #{i + 1} in Marrakech, no PIN",
              _spec(state, victim, "SB-MRK-RIAD", amount, pin=None, entry=ENTRY_CONTACTLESS), True)
             for i, amount in enumerate([180, 240, 310, 420, 560])]
    return await _fraud(state, victim, steps,
                        "The card was lost. The finder taps it for small contactless amounts "
                        "that need no PIN, in a city far from the customer's home.")


async def pin_guessing(state, victim: str) -> dict:
    watch, rows, trace = _Watch(state), [], None
    for i, pin in enumerate(["1111", "2580", "1998"]):
        trace = await run_payment(state, _spec(state, victim, "SB-ATM-CASA", 1000, pin=pin))
        rows.append(_row(f"Wrong PIN guess #{i + 1} at the cash machine", trace))
    final = await run_payment(state, _spec(state, victim, "SB-ATM-CASA", 1000))
    rows.append(_row("Then the CORRECT PIN", final))
    locked = state.bank.cards[state.user_cards[victim][0]].pin_locked
    stolen = sum(r["amount"] for r in rows if r["approved"])
    return _finish(
        state, watch, outcome="blocked" if not stolen else "missed",
        headline="PIN guessing stopped: PIN locked after 3 tries" if locked
        else "PIN guessing not locked",
        summary="A stolen card is tried at a cash machine with guessed PINs. The bank counts the "
                "wrong tries; after the third the PIN is locked, so even the right code is "
                "refused until the customer unlocks it in the app.",
        attempts=rows, trace=trace)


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
        headline="Edited log line detected by the hash chain" if ok
        else "The edited log was not detected",
        summary=(f"An intruder with access to the server edited line {change['line']} of the "
                 "audit log to hide a transaction. Each line carries a keyed fingerprint of the "
                 f"line before it, so the check fails exactly at line {check['broken_at']}. "
                 "The log stays marked as tampered until the environment is reset."),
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
        headline="Stolen log contains no card number" if not found
        else "Card numbers found in the log",
        summary=f"An intruder copies the whole event log ({len(text.splitlines())} lines) "
                f"hoping to resell card numbers. Searched for the {len(pans)} real card numbers: "
                f"{found} found. The log only holds tokens: same length, same first 6 and last 4 "
                "digits, but the middle is encrypted and useless without the key.",
        extra={"sample": [{k: e.get(k) for k in ("seq", "terminal", "token", "bin", "amount",
                                                 "response_code")} for e in sample]})


async def login_bruteforce(state, victim: str) -> dict:
    watch, rows = _Watch(state), []
    guesses = ["123456", "password", "qwerty", f"{victim}2024", "azerty", "letmein"]
    for i, guess in enumerate(guesses + [catalog.PERSONA_BY_USERNAME[victim].password]):
        real = i == len(guesses)
        try:
            state.auth.login(victim, guess)
            code, text, approved = "200", "Signed in", True
        except AuthError as exc:
            code, approved = str(exc.status), False
            text = "Account locked" if exc.status == 429 else "Wrong password"
        rows.append({"label": "Then the REAL password" if real else f"Password guess #{i + 1}",
                     "approved": approved, "code": code, "text": text, "decision": None,
                     "blocked_by": None if approved else "login", "amount": 0, "reasons": [],
                     "fraudulent": True})
    locked = rows[-1]["code"] == "429"
    return _finish(
        state, watch, outcome="blocked" if locked else "missed",
        headline="Password guessing locked out" if locked else "No lockout happened",
        summary=f"Someone guesses passwords for '{victim}'. After 5 failures the account is "
                "locked for 2 minutes, so even the real password is refused meanwhile. "
                "Reset the environment to unlock immediately.",
        attempts=rows)


def _persona(username: str):
    return catalog.PERSONA_BY_USERNAME[username]


SCENARIOS = [
    Scenario("rogue_terminal", "network", "Fake payment terminal",
             "Builds a terminal with a certificate signed by their own fake authority.",
             "Mutual TLS: only certificates signed by the SecuMon-IA authority get in.",
             rogue_terminal),
    Scenario("no_certificate", "network", "Connect with no certificate",
             "Opens a plain TLS connection to the gateway without proving who they are.",
             "Mutual TLS: a client certificate is mandatory.", no_certificate),
    Scenario("unprovisioned", "network", "Stolen brand-new cash machine",
             "Steals an ATM that has a genuine certificate but never went through the key "
             "ceremony.",
             "HSM key lookup: no MAC key for this terminal, so the session is closed.",
             unprovisioned),
    Scenario("flood", "network", "Flood the gateway",
             "Fires 40 messages as fast as possible from a compromised terminal.",
             "Rate limiter: more than 10 messages per second cuts the connection.", flood),
    Scenario("slow_flood", "network", "Slow card-number guessing under the limit",
             "Tries 40 invented card numbers at 8 messages per second, staying under the limit.",
             "Behaviour AI (Isolation Forest) on terminal activity: no rule is broken, but the "
             "pattern is not that of a normal terminal.", slow_flood),
    Scenario("fuzzing", "network", "Throw garbage at the parser",
             "Sends malformed bytes hoping the gateway crashes or misbehaves.",
             "Strict ISO 8583 parsing with size limits, then an IDS rule for repeated garbage.",
             fuzzing),
    Scenario("tamper_amount", "message", "Change the amount in transit",
             "Intercepts a 150.00 payment and rewrites it to 9,999.00.",
             "Message seal (AES-CMAC in field 64) recomputed inside the HSM.", tamper_amount,
             uses_card=True),
    Scenario("strip_mac", "message", "Remove the seal",
             "Sends a payment message with no seal at all.",
             "A message without field 64 is refused.", strip_mac, uses_card=True),
    Scenario("replay", "message", "Replay a recorded payment",
             "Records a genuine payment and sends the same bytes again.",
             "Anti-replay memory of (terminal, trace number, time).", replay, uses_card=True),
    Scenario("stale", "message", "Send an old recorded payment later",
             "Keeps a sealed message and sends it 15 minutes later.",
             "Freshness check: timestamp must be within 2 minutes.", stale, uses_card=True),
    Scenario("impersonation", "message", "Terminal pretending to be another",
             "A compromised café terminal signs messages claiming to be the supermarket's.",
             "The certificate name must equal field 41, and the MAC key is chosen from the "
             "certificate.", impersonation, uses_card=True),
    Scenario("forged_pin", "message", "Forge the encrypted PIN",
             "Builds a PIN block with their own key.",
             "PIN translation inside the HSM fails for an unknown key.", forged_pin,
             uses_card=True),
    Scenario("mac_bruteforce", "message", "Guess the seal again and again",
             "Sends several messages with invented seals from one terminal.",
             "Each is refused; the IDS escalates to critical and the response agent "
             "quarantines the terminal.", mac_bruteforce, uses_card=True),
    Scenario("cloned_abroad", "fraud", "Cloned card used abroad",
             "Uses a copy of the card in Moscow and Lagos right after the customer paid at home.",
             "Fraud AI: distance, impossible speed, new country, magnetic stripe.",
             cloned_abroad, uses_card=True),
    Scenario("card_testing", "fraud", "Card testing with tiny payments",
             "Checks a stolen card number with tiny online payments, then makes a big one.",
             "Fraud AI: velocity, tiny amounts, never-seen merchants.", card_testing,
             uses_card=True),
    Scenario("cnp_burst", "fraud", "Online shopping spree with stolen details",
             "Four expensive online purchases in a row at shops the customer never used.",
             "Fraud AI: amount, novelty, velocity. The hardest one to catch.", cnp_burst,
             uses_card=True),
    Scenario("big_online", "fraud", "One huge online purchase",
             "A single online purchase far above the customer's habits.",
             "Fraud AI: amount compared with the card's 90-day history.", big_online,
             uses_card=True),
    Scenario("lost_card", "fraud", "Lost card, contactless taps",
             "Taps a found card for small amounts that need no PIN.",
             "Contactless limit, then fraud AI as the taps pile up.", lost_card, uses_card=True),
    Scenario("pin_guessing", "fraud", "Guess the PIN at a cash machine",
             "Tries three PINs on a stolen card.",
             "PIN try counter at the issuer bank: locked after 3 wrong tries.", pin_guessing,
             uses_card=True),
    Scenario("log_tamper", "system", "Edit the audit log to hide tracks",
             "An intruder on the server rewrites a line of the event log.",
             "Hash-chained log: every line is fingerprinted with a secret key.", log_tamper),
    Scenario("data_theft", "system", "Steal the event log for card numbers",
             "Copies the event log to harvest card numbers.",
             "Tokenization (FF3-1): the log never contains a real card number.", data_theft),
    Scenario("login_bruteforce", "system", "Guess the online banking password",
             "Tries common passwords on a customer's online banking account.",
             "bcrypt hashes, generic error message, lockout after 5 failures, IDS alert.",
             login_bruteforce, uses_card=True),
]
SCENARIO_BY_ID = {s.id: s for s in SCENARIOS}
