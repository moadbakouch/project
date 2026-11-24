"""Execution d'un paiement (ou d'une attaque) et construction de la TRACE pedagogique :
pour chaque controle de la passerelle, a-t-il reussi, echoue, ou n'a-t-il pas ete atteint ?

La trace est reconstruite a partir de faits observes : resultat de la connexion TLS,
evenements ecrits par la passerelle dans son journal, reponse ISO 8583 signee.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from bankapp.bank import RC_TEXT
from bankapp.catalog import TERMINAL_BY_ID
from secumon.iso8583.messages import decode_message, mask_pan

FIELD_NAMES = {
    "t": "Message type", "2": "Card number (PAN)", "3": "Processing code", "4": "Amount",
    "7": "Transmission date and time", "11": "Trace number (STAN)", "12": "Local time",
    "13": "Local date", "18": "Merchant category (MCC)", "22": "Card entry mode",
    "39": "Response code", "41": "Terminal ID", "42": "Merchant ID", "49": "Currency",
    "52": "Encrypted PIN block", "64": "Seal (MAC)",
}
ENTRY_MODES = {"051": "chip", "021": "magnetic stripe", "071": "contactless", "812": "e-commerce"}

STEPS = [
    ("tls", "Secure channel (mutual TLS 1.3)"),
    ("quarantine", "Terminal not in quarantine"),
    ("keys", "Terminal keys present in the HSM"),
    ("rate", "Rate limit"),
    ("syntax", "ISO 8583 format"),
    ("mac", "Message seal (AES-CMAC, checked in the HSM)"),
    ("identity", "Terminal identity (certificate = field 41)"),
    ("replay", "Anti-replay (fresh and never seen)"),
    ("card", "Card number check and tokenization"),
    ("pin", "PIN block translation in the HSM"),
    ("ai", "Fraud AI (engines B and A)"),
    ("issuer", "Issuer bank (PIN, card settings, limits, balance)"),
    ("response", "Signed response to the terminal"),
]
REASON_STEP = {
    "TLS_REFUSED": "tls", "TERMINAL_BLOCKED": "quarantine", "NO_KEY": "keys",
    "RATE_LIMIT": "rate", "MALFORMED": "syntax", "MTI_UNSUPPORTED": "syntax",
    "MAC_INVALID": "mac", "IMPERSONATION": "identity", "REPLAY": "replay", "STALE": "replay",
    "PAN_INVALID": "card", "PIN_CRYPTO_ERROR": "pin", "AUTHORIZER_ERROR": "ai",
}
FAIL_TEXT = {
    "TLS_REFUSED": "Handshake refused: the certificate is missing or not signed by the "
                   "SecuMon-IA authority. No payment data was read.",
    "TERMINAL_BLOCKED": "The SOC placed this terminal in quarantine: connection closed.",
    "NO_KEY": "The certificate is genuine but the HSM holds no key for this terminal.",
    "RATE_LIMIT": "Too many messages per second: the gateway cut the connection.",
    "MALFORMED": "The bytes are not a valid ISO 8583 message.",
    "MTI_UNSUPPORTED": "Message type not accepted by the gateway.",
    "MAC_INVALID": "The seal does not match the message: it was altered or not signed with "
                   "this terminal's key.",
    "IMPERSONATION": "The certificate and field 41 name two different terminals.",
    "REPLAY": "This exact message was already processed: duplicate refused.",
    "STALE": "The message timestamp is too far from the gateway clock.",
    "PAN_INVALID": "The card number fails the Luhn check.",
    "PIN_CRYPTO_ERROR": "The HSM could not open the PIN block with this terminal's PIN key.",
    "AUTHORIZER_ERROR": "The authorization engine failed: refused by default (fail closed).",
}


@dataclass
class PaymentSpec:
    cert: str                         # certificat presente : id terminal, "rogue" ou "none"
    terminal_id: str                  # terminal dont on utilise les cles (TAK / TPK)
    pan: str
    amount: float
    merchant_id: str
    mcc: int
    entry_mode: str = "051"
    pin: str | None = None
    declared_terminal: str | None = None   # attaque : DE41 different du certificat
    forge_pin: bool = False                # attaque : PIN block sous une cle inconnue
    age_seconds: int = 0                   # attaque : message vieux de N secondes
    tamper_amount: float | None = None     # attaque : montant modifie apres signature
    strip_mac: bool = False                # attaque : message sans sceau
    copies: int = 1                        # attaque : meme message envoye N fois (rejeu)
    raw_frames: list[bytes] = field(default_factory=list)   # attaque : trames brutes
    gap: float = 0.0


def describe_request(raw: bytes, pan: str | None) -> dict:
    """Champs lisibles du message. Le PAN est masque : l'ecran ne montre jamais la carte."""
    try:
        doc = decode_message(raw)
    except Exception:
        return {"mti": None, "fields": [], "bytes": len(raw),
                "raw": raw[:120].decode("latin-1", "replace")}
    fields = []
    for key, value in doc.items():
        if key in ("p", "1"):
            continue
        shown = str(value)
        if key == "2":
            shown = mask_pan(shown)
        elif key == "4" and shown.isdigit():
            shown = f"{shown}  ({int(shown) / 100:,.2f})"
        elif key == "22":
            shown = f"{shown}  ({ENTRY_MODES.get(shown, 'other')})"
        fields.append({"id": key, "name": FIELD_NAMES.get(key, f"Field {key}"), "value": shown})
    text = raw.decode("latin-1", "replace")
    if pan:
        text = text.replace(pan, mask_pan(pan))
    return {"mti": doc.get("t"), "fields": fields, "bytes": len(raw), "raw": text}


def _tamper(raw: bytes, original_cents: int, forged_cents: int) -> bytes:
    return raw.replace(f"{original_cents:012d}".encode(), f"{forged_cents:012d}".encode(), 1)


def _matching(events: list[dict], cert: str, local_port: int | None) -> list[dict]:
    out = []
    for e in events:
        if e.get("type") not in ("security", "transaction"):
            continue
        if e.get("terminal") == cert or (
                local_port and str(e.get("peer", "")).rstrip(")").endswith(f", {local_port}")):
            out.append(e)
    return out


def _public_event(e: dict) -> dict:
    keep = ("seq", "ts", "type", "reason", "detail", "terminal", "stan", "token", "bin",
            "amount", "mcc", "response_code", "decision", "score_b", "score_a", "reasons",
            "triggered_by", "issuer", "merchant_name", "merchant_country", "channel", "signals")
    return {k: e[k] for k in keep if k in e}


async def run_payment(state, spec: PaymentSpec) -> dict:
    """Envoie les trames et renvoie la trace complete."""
    fleet = state.fleet
    if spec.raw_frames:
        frames, request_view = list(spec.raw_frames), describe_request(spec.raw_frames[0],
                                                                    spec.pan or None)
    else:
        request = fleet.build(spec.terminal_id, spec.pan, spec.amount, spec.merchant_id, spec.mcc,
                              spec.entry_mode, spec.pin, declared_terminal=spec.declared_terminal,
                              forge_pin=spec.forge_pin, age_seconds=spec.age_seconds)
        raw = fleet.unsigned(request) if spec.strip_mac else fleet.sign(spec.terminal_id, request)
        if spec.tamper_amount is not None:
            raw = _tamper(raw, round(spec.amount * 100), round(spec.tamper_amount * 100))
        frames, request_view = [raw] * spec.copies, describe_request(raw, spec.pan)

    seq_before = state.events.last_seq
    exchange = await fleet.exchange(spec.cert, frames, gap=spec.gap)
    events = _matching(state.soc.events_since(seq_before, limit=400), spec.cert,
                       exchange.local_port)
    return build_trace(state, spec, request_view, exchange, events, len(frames))


def build_trace(state, spec: PaymentSpec, request_view: dict, exchange, events: list[dict],
                n_frames: int) -> dict:
    key_owner = spec.terminal_id if spec.terminal_id in state.fleet._keys else None
    responses = []
    for raw in exchange.responses:
        if key_owner:
            parsed = state.fleet.read_response(key_owner, raw)
        else:
            parsed = {"code": None, "mac_valid": False}
        responses.append({"code": parsed["code"], "mac_valid": parsed["mac_valid"],
                          "text": RC_TEXT.get(parsed["code"] or "", "No readable response")})

    decisive = events[-1] if events else None
    security = decisive if decisive and decisive.get("type") == "security" else None
    transaction = decisive if decisive and decisive.get("type") == "transaction" else None
    failed_key = REASON_STEP.get(security["reason"]) if security else None
    if not exchange.connected and failed_key is None:
        failed_key = "tls"
    spec_terminal = TERMINAL_BY_ID.get(spec.cert)

    details = {
        "tls": (f"{exchange.tls_version}, {exchange.tls_cipher}. The gateway proved its identity "
                f"and the terminal presented certificate {spec.cert}."
                if exchange.connected else "No secure channel could be opened."),
        "quarantine": "This terminal is allowed to talk to the gateway.",
        "keys": f"MAC key TAK-{spec.cert} and PIN key TPK-{spec.cert} found. They never leave the HSM.",
        "rate": f"At most {state.limiter.max_per_second} messages per second per terminal.",
        "syntax": f"Valid {request_view.get('mti') or '0100'} authorization request, "
                  f"{request_view.get('bytes')} bytes.",
        "mac": "The seal recomputed inside the HSM equals field 64: nothing was changed in transit.",
        "identity": f"Certificate and field 41 both say {spec.cert}.",
        "replay": "Timestamp within 2 minutes and (terminal, trace number, time) never seen before.",
        "card": "Luhn check passed. The card number was replaced by a token before any logging.",
        "pin": ("PIN block decrypted with the terminal key and re-encrypted with the bank zone "
                "key, all inside the HSM." if spec.pin else "No PIN in this message."),
    }
    steps, reached_fail = [], False
    for key, title in STEPS:
        if reached_fail:
            steps.append({"key": key, "title": title, "status": "skipped",
                          "detail": "Not reached: the message was already refused."})
            continue
        if key == failed_key:
            reached_fail = True
            reason = security["reason"] if security else "TLS_REFUSED"
            detail = FAIL_TEXT.get(reason, "Refused.")
            if security and security.get("detail"):
                detail += f" Detail: {security['detail']}."
            steps.append({"key": key, "title": title, "status": "failed", "detail": detail})
            continue
        if key == "pin" and not spec.pin:
            steps.append({"key": key, "title": title, "status": "info", "detail": details[key]})
            continue
        if key == "ai":
            steps.append(_ai_step(title, transaction))
            if transaction and transaction.get("decision") == "DECLINE":
                reached_fail = True
            continue
        if key == "issuer":
            steps.append(_issuer_step(title, transaction))
            continue
        if key == "response":
            last = responses[-1] if responses else None
            ok = bool(last and last["mac_valid"])
            steps.append({"key": key, "title": title, "status": "passed" if ok else "info",
                          "detail": (f"Response code {last['code']} ({last['text']}), sealed by "
                                     "the gateway and verified by the terminal.") if ok
                          else "No sealed response received."})
            continue
        steps.append({"key": key, "title": title, "status": "passed", "detail": details[key]})

    # Meme refuse (controle de securite ou IA), le message recoit une reponse signee.
    if steps[-1]["status"] == "skipped" and responses and responses[-1]["mac_valid"]:
        steps[-1] = {"key": "response", "title": STEPS[-1][1], "status": "passed",
                     "detail": f"Refusal code {responses[-1]['code']} sealed by the gateway."}

    final_code = (transaction or {}).get("response_code") or (
        security.get("response_code") if security else None) or (
        responses[-1]["code"] if responses else None)
    approved = bool(transaction and transaction.get("response_code") == "00")
    blocked_by = failed_key or (
        "ai" if transaction and transaction.get("decision") == "DECLINE" else
        "issuer" if transaction and not approved else None)
    return {
        "terminal": {"id": spec.cert, "label": spec_terminal.label if spec_terminal else spec.cert,
                     "kind": spec_terminal.kind if spec_terminal else "unknown"},
        "request": request_view,
        "frames_sent": exchange.sent, "frames_planned": n_frames,
        "tls": {"connected": exchange.connected and failed_key != "tls",
                "version": exchange.tls_version,
                "cipher": exchange.tls_cipher, "error": exchange.error},
        "steps": steps,
        "responses": responses,
        "events": [_public_event(e) for e in events[-12:]],
        "result": {
            "approved": approved, "code": final_code,
            "text": RC_TEXT.get(final_code or "", "Connection refused" if not exchange.responses
                                else "Refused"),
            "decision": (transaction or {}).get("decision"),
            "score_b": (transaction or {}).get("score_b"),
            "score_a": (transaction or {}).get("score_a"),
            "reasons": (transaction or {}).get("reasons") or [],
            "blocked_by": blocked_by,
            "reason": security["reason"] if security else None,
            "connection_cut": exchange.error is not None,
            "amount": spec.amount, "merchant": spec.merchant_id,
        },
        "elapsed_ms": exchange.elapsed_ms,
    }


def _ai_step(title: str, transaction: dict | None) -> dict:
    if not transaction or transaction.get("decision") is None:
        detail = ("Card unknown to the bank: nothing to score." if transaction
                  else "Not reached.")
        return {"key": "ai", "title": title, "status": "info" if transaction else "skipped",
                "detail": detail}
    decision = transaction["decision"]
    scores = (f"Engine B (supervised) score {transaction.get('score_b')}, "
              f"engine A (anomaly) score {transaction.get('score_a')}.")
    if decision == "DECLINE":
        return {"key": "ai", "title": title, "status": "failed",
                "detail": f"DECLINE. {scores}", "reasons": transaction.get("reasons") or []}
    if decision == "REVIEW":
        return {"key": "ai", "title": title, "status": "warning",
                "detail": f"REVIEW: allowed, but an analyst and the customer are asked to "
                          f"confirm. {scores}", "reasons": transaction.get("reasons") or []}
    return {"key": "ai", "title": title, "status": "passed", "detail": f"APPROVE. {scores}"}


def _issuer_step(title: str, transaction: dict | None) -> dict:
    if not transaction or "issuer" not in transaction:
        return {"key": "issuer", "title": title, "status": "skipped",
                "detail": "Not reached: the issuer bank was not asked."}
    code = transaction.get("response_code")
    ok = code == "00"
    return {"key": "issuer", "title": title, "status": "passed" if ok else "failed",
            "detail": f"{RC_TEXT.get(code, code)} ({transaction['issuer']})."}
