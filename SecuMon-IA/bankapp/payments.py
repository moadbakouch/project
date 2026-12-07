"""Execution d'un paiement (ou d'une attaque) et construction de la TRACE pedagogique :
pour chaque controle de la passerelle, a-t-il reussi, echoue, ou n'a-t-il pas ete atteint ?

La trace est reconstruite a partir de faits observes : resultat de la connexion TLS,
evenements ecrits par la passerelle dans son journal, reponse ISO 8583 signee.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass, field

from bankapp.bank import RC_TEXT
from bankapp.catalog import TERMINAL_BY_ID
from secumon.common.fr import money
from secumon.iso8583.emv import EmvError, build_icc, parse_icc
from secumon.iso8583.messages import PROC_BALANCE, decode_balance, decode_message, mask_pan

# Codes reponse des nouvelles operations (annulation, distributeur, cryptogramme EMV).
for _code, _text in {
    "12": "Opération déjà annulée", "13": "Montant invalide",
    "25": "Opération d'origine introuvable", "38": "Carte retenue par le distributeur",
    "82": "Cryptogramme de la carte absent ou invalide",
}.items():
    RC_TEXT.setdefault(_code, _text)

FIELD_NAMES = {
    "t": "Type de message", "2": "Numéro de carte (PAN)", "3": "Code de traitement", "4": "Montant",
    "7": "Date et heure de transmission", "11": "Numéro de trace (STAN)", "12": "Heure locale",
    "13": "Date locale", "18": "Catégorie du commerçant (MCC)", "22": "Mode de lecture de la carte",
    "39": "Code réponse", "41": "Identifiant du terminal", "42": "Identifiant du commerçant", "49": "Devise",
    "52": "PIN block chiffré", "54": "Solde du compte", "55": "Données de la puce (EMV)",
    "62": "Opération d'origine (type, trace, heure)", "64": "Sceau (MAC)",
}
PROCESSING_CODES = {"000000": "achat", "010000": "retrait d'espèces", "310000": "consultation de solde"}
ENTRY_WITH_CHIP = ("05", "07")       # puce avec contact, sans contact : la puce signe le paiement
MESSAGE_KINDS = {"0100": "Demande d'autorisation", "0400": "Annulation"}
ENTRY_MODES = {"051": "puce", "021": "piste magnétique", "071": "sans contact", "812": "e-commerce"}

STEPS = [
    ("tls", "Canal sécurisé (TLS 1.3 mutuel)"),
    ("quarantine", "Terminal hors quarantaine"),
    ("keys", "Clés du terminal présentes dans le HSM"),
    ("rate", "Limitation de débit"),
    ("syntax", "Format ISO 8583"),
    ("mac", "Sceau du message (AES-CMAC, vérifié dans le HSM)"),
    ("identity", "Identité du terminal (certificat = champ 41)"),
    ("replay", "Anti-rejeu (récent et jamais vu)"),
    ("card", "Contrôle du numéro de carte et tokenisation"),
    ("pin", "Traduction du PIN block dans le HSM"),
    ("ai", "IA antifraude (moteurs B et A)"),
    ("issuer", "Banque émettrice (code PIN, réglages de la carte, plafonds, solde)"),
    ("response", "Réponse signée au terminal"),
]
REASON_STEP = {
    "TLS_REFUSED": "tls", "CERT_REVOKED": "tls", "TERMINAL_BLOCKED": "quarantine", "NO_KEY": "keys",
    "RATE_LIMIT": "rate", "MALFORMED": "syntax", "MTI_UNSUPPORTED": "syntax",
    "MAC_INVALID": "mac", "IMPERSONATION": "identity", "REPLAY": "replay", "STALE": "replay",
    "PAN_INVALID": "card", "PIN_CRYPTO_ERROR": "pin", "AUTHORIZER_ERROR": "ai",
}
FAIL_TEXT = {
    "TLS_REFUSED": "Poignée de main refusée : le certificat est absent ou n'est pas signé par "
                   "l'autorité SecuMon-IA. Aucune donnée de paiement n'a été lue.",
    "CERT_REVOKED": "Poignée de main refusée : ce certificat est authentique mais l'autorité l'a "
                    "inscrit sur sa liste de révocation. Aucune donnée de paiement n'a été lue.",
    "TERMINAL_BLOCKED": "Le SOC a mis ce terminal en quarantaine : connexion fermée.",
    "NO_KEY": "Le certificat est authentique mais le HSM ne détient aucune clé pour ce terminal.",
    "RATE_LIMIT": "Trop de messages par seconde : la passerelle a coupé la connexion.",
    "MALFORMED": "Ces octets ne forment pas un message ISO 8583 valide.",
    "MTI_UNSUPPORTED": "Type de message non accepté par la passerelle.",
    "MAC_INVALID": "Le sceau ne correspond pas au message : il a été altéré ou n'a pas été signé "
                   "avec la clé de ce terminal.",
    "IMPERSONATION": "Le certificat et le champ 41 désignent deux terminaux différents.",
    "REPLAY": "Ce message exact a déjà été traité : doublon refusé.",
    "STALE": "L'horodatage du message est trop éloigné de l'horloge de la passerelle.",
    "PAN_INVALID": "Le numéro de carte échoue au contrôle de Luhn.",
    "PIN_CRYPTO_ERROR": "Le HSM n'a pas pu ouvrir le PIN block avec la clé PIN de ce terminal.",
    "AUTHORIZER_ERROR": "Le moteur d'autorisation est en panne : refus par défaut (fail closed).",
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
    operation: str = "purchase"            # purchase | balance | reversal
    original: dict | None = None           # annulation : la demande 0100 d'origine
    emv: str = "auto"                      # auto (la puce signe) | none | forged
    icc: str | None = None                 # attaque : DE55 enregistre lors d'un vrai paiement
    sign_key: bytes | None = None          # attaque : sceau calcule avec une cle volee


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
            shown = f"{shown}  ({money(int(shown) / 100)})"
        elif key == "22":
            shown = f"{shown}  ({ENTRY_MODES.get(shown, 'autre')})"
        elif key == "3":
            shown = f"{shown}  ({PROCESSING_CODES.get(shown, 'autre')})"
        elif key == "55":
            try:
                icc = parse_icc(shown)
                shown = f"ARQC {icc.arqc.hex().upper()}, compteur ATC {icc.atc}, aléa {icc.unpredictable.hex().upper()}"
            except EmvError:
                shown = f"{shown[:40]}  (illisible)"
        elif key == "62" and len(shown) == 20:
            shown = f"{shown}  ({shown[:4]}, trace {shown[4:10]}, {shown[10:]})"
        fields.append({"id": key, "name": FIELD_NAMES.get(key, f"Champ {key}"), "value": shown})
    text = raw.decode("latin-1", "replace")
    if pan:
        text = text.replace(pan, mask_pan(pan))
    return {"mti": doc.get("t"), "fields": fields, "bytes": len(raw), "raw": text}


def _tamper(raw: bytes, original_cents: int, forged_cents: int) -> bytes:
    return raw.replace(f"{original_cents:012d}".encode(), f"{forged_cents:012d}".encode(), 1)


def _matching(events: list[dict], cert: str, local_port: int | None) -> list[dict]:
    out = []
    for e in events:
        if e.get("type") not in ("security", "transaction", "reversal", "inquiry"):
            continue
        if e.get("terminal") == cert or (
                local_port and str(e.get("peer", "")).rstrip(")").endswith(f", {local_port}")):
            out.append(e)
    return out


def _public_event(e: dict) -> dict:
    keep = ("seq", "ts", "type", "reason", "detail", "terminal", "stan", "token", "bin",
            "amount", "mcc", "response_code", "decision", "score_b", "score_a", "reasons",
            "triggered_by", "issuer", "merchant_name", "merchant_country", "channel", "signals",
            "emv", "original_stan", "processing_code")
    return {k: e[k] for k in keep if k in e}


async def run_payment(state, spec: PaymentSpec) -> dict:
    """Envoie les trames et renvoie la trace complete."""
    fleet = state.fleet
    if spec.raw_frames:
        frames, request_view = list(spec.raw_frames), describe_request(spec.raw_frames[0],
                                                                    spec.pan or None)
    else:
        if spec.operation == "reversal":
            request = fleet.build_reversal(spec.original)
        else:
            # La puce de la VRAIE carte signe le paiement. Une copie (piste magnetique, donnees
            # volees) n'a pas de puce : `emv` vaut alors "none" ou "forged".
            chip, icc = None, spec.icc
            if icc is None and spec.entry_mode[:2] in ENTRY_WITH_CHIP:
                if spec.emv == "forged":
                    icc = build_icc(secrets.token_bytes(8), 1, secrets.token_bytes(4))
                elif spec.emv == "auto":
                    chip = getattr(state, "chips", {}).get(spec.pan)
            request = fleet.build(spec.terminal_id, spec.pan, spec.amount, spec.merchant_id,
                                  spec.mcc, spec.entry_mode, spec.pin,
                                  declared_terminal=spec.declared_terminal,
                                  forge_pin=spec.forge_pin, age_seconds=spec.age_seconds,
                                  processing_code=PROC_BALANCE if spec.operation == "balance" else None,
                                  chip=chip, icc=icc)
            fleet.remember(spec.terminal_id, request)
        raw = (fleet.unsigned(request) if spec.strip_mac
               else fleet.sign(spec.terminal_id, request, spec.sign_key))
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
    responses, balance = [], None
    for raw in exchange.responses:
        if key_owner:
            parsed = state.fleet.read_response(key_owner, raw)
        else:
            parsed = {"code": None, "mac_valid": False}
        if parsed["mac_valid"] and parsed.get("fields", {}).get("54"):
            balance = decode_balance(parsed["fields"]["54"])     # lu par le terminal dans DE54
        responses.append({"code": parsed["code"], "mac_valid": parsed["mac_valid"],
                          "text": RC_TEXT.get(parsed["code"] or "", "Aucune réponse lisible")})

    decisive = events[-1] if events else None
    security = decisive if decisive and decisive.get("type") == "security" else None
    transaction = decisive if decisive and decisive.get("type") in (
        "transaction", "reversal", "inquiry") else None
    failed_key = REASON_STEP.get(security["reason"]) if security else None
    if not exchange.connected and failed_key is None:
        failed_key = "tls"
    spec_terminal = TERMINAL_BY_ID.get(spec.cert)

    details = {
        "tls": (f"{exchange.tls_version}, {exchange.tls_cipher}. La passerelle a prouvé son identité "
                f"et le terminal a présenté le certificat {spec.cert}."
                if exchange.connected else "Aucun canal sécurisé n'a pu être ouvert."),
        "quarantine": "Ce terminal est autorisé à parler à la passerelle.",
        "keys": f"Clé MAC TAK-{spec.cert} et clé PIN TPK-{spec.cert} trouvées. Elles ne quittent jamais le HSM.",
        "rate": f"Au plus {state.limiter.max_per_second} messages par seconde et par terminal.",
        "syntax": f"{MESSAGE_KINDS.get(request_view.get('mti'), 'Message')} {request_view.get('mti') or '0100'} valide, "
                  f"{request_view.get('bytes')} octets.",
        "mac": "Le sceau recalculé dans le HSM est égal au champ 64 : rien n'a été modifié en chemin.",
        "identity": f"Le certificat et le champ 41 indiquent tous deux {spec.cert}.",
        "replay": "Horodatage à moins de 2 minutes et (terminal, numéro de trace, heure) jamais vu.",
        "card": "Contrôle de Luhn réussi. Le numéro de carte a été remplacé par un jeton avant toute journalisation.",
        "pin": ("PIN block déchiffré avec la clé du terminal puis rechiffré avec la clé de zone "
                "de la banque, le tout dans le HSM." if spec.pin else "Pas de code PIN dans ce message."),
    }
    steps, reached_fail = [], False
    for key, title in STEPS:
        if reached_fail:
            steps.append({"key": key, "title": title, "status": "skipped",
                          "detail": "Non atteint : le message était déjà refusé."})
            continue
        if key == failed_key:
            reached_fail = True
            reason = security["reason"] if security else "TLS_REFUSED"
            detail = FAIL_TEXT.get(reason, "Refusé.")
            if security and security.get("detail"):
                detail += f" Détail : {security['detail']}."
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
                          "detail": (f"Code réponse {last['code']} ({last['text']}), scellé par "
                                     "la passerelle et vérifié par le terminal.") if ok
                          else "Aucune réponse scellée reçue."})
            continue
        steps.append({"key": key, "title": title, "status": "passed", "detail": details[key]})

    # Meme refuse (controle de securite ou IA), le message recoit une reponse signee.
    if steps[-1]["status"] == "skipped" and responses and responses[-1]["mac_valid"]:
        steps[-1] = {"key": "response", "title": STEPS[-1][1], "status": "passed",
                     "detail": f"Code de refus {responses[-1]['code']} scellé par la passerelle."}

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
            "text": RC_TEXT.get(final_code or "", "Connexion refusée" if not exchange.responses
                                else "Refusé"),
            "decision": (transaction or {}).get("decision"),
            "score_b": (transaction or {}).get("score_b"),
            "score_a": (transaction or {}).get("score_a"),
            "reasons": (transaction or {}).get("reasons") or [],
            "blocked_by": blocked_by,
            "reason": security["reason"] if security else None,
            "connection_cut": exchange.error is not None,
            "amount": spec.amount, "merchant": spec.merchant_id,
            "operation": spec.operation, "balance": balance if approved else None,
            "stan": next((f["value"] for f in request_view.get("fields", []) if f["id"] == "11"), None),
            "reversible": approved and spec.operation == "purchase"
                          and (transaction or {}).get("processing_code") == "000000",
        },
        "elapsed_ms": exchange.elapsed_ms,
    }


def _ai_step(title: str, transaction: dict | None) -> dict:
    if transaction and transaction.get("type") in ("reversal", "inquiry"):
        what = ("Une annulation ne peut que rendre de l'argent" if transaction["type"] == "reversal"
                else "Une consultation de solde ne déplace pas d'argent")
        return {"key": "ai", "title": title, "status": "info",
                "detail": f"{what} : l'IA antifraude n'est pas interrogée."}
    if not transaction or transaction.get("decision") is None:
        detail = ("Carte inconnue de la banque : rien à évaluer." if transaction
                  else "Non atteint.")
        return {"key": "ai", "title": title, "status": "info" if transaction else "skipped",
                "detail": detail}
    decision = transaction["decision"]
    scores = (f"Moteur B (supervisé) : score {transaction.get('score_b')}, "
              f"moteur A (anomalies) : score {transaction.get('score_a')}.")
    if decision == "DECLINE":
        return {"key": "ai", "title": title, "status": "failed",
                "detail": f"Refusé : le score du moteur B dépasse le seuil de refus. {scores}", "reasons": transaction.get("reasons") or []}
    if decision == "REVIEW":
        return {"key": "ai", "title": title, "status": "warning",
                "detail": f"Revue : autorisé, mais un analyste et le client doivent "
                          f"confirmer. {scores}", "reasons": transaction.get("reasons") or []}
    return {"key": "ai", "title": title, "status": "passed", "detail": f"Rien d'inhabituel. {scores}"}


def _issuer_step(title: str, transaction: dict | None) -> dict:
    if not transaction or "issuer" not in transaction:
        return {"key": "issuer", "title": title, "status": "skipped",
                "detail": "Non atteint : la banque émettrice n'a pas été interrogée."}
    code = transaction.get("response_code")
    ok = code == "00"
    text, why = RC_TEXT.get(code, str(code)), str(transaction["issuer"])
    if ok:
        detail = transaction.get("issuer_detail") or (
            "Accepté : carte active, réglages, plafond et solde vérifiés. Le compte est débité.")
        if transaction.get("emv"):
            detail += f" Cryptogramme EMV de la puce vérifié ({transaction['emv']})."
    else:
        detail = f"{text}." if why.lower() in text.lower() else f"{text} ({why})."
    return {"key": "issuer", "title": title, "status": "passed" if ok else "failed", "detail": detail}
