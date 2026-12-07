"""Construction, encodage et decodage des messages ISO 8583 de SecuMon-IA."""
import copy
import secrets
from datetime import datetime, timezone

import iso8583
from iso8583.specs import default_ascii

SPEC = copy.deepcopy(default_ascii)
# DE52 : PIN block AES (ISO 9564-1 format 4) = 16 octets, transmis en 32 caracteres hex.
# Adaptation du champ 64 bits historique (ISO 8583:1987) a un bloc AES de 128 bits.
SPEC["52"] = {**SPEC["64"], "max_len": 32, "desc": "PIN Data (ISO 9564-1 format 4)"}

MTI_AUTH_REQUEST = "0100"
MTI_AUTH_RESPONSE = "0110"
MTI_REVERSAL_REQUEST = "0400"     # annulation d'une autorisation deja accordee
MTI_REVERSAL_RESPONSE = "0410"

# DE3, code de traitement : nature de l'operation demandee.
PROC_PURCHASE = "000000"       # achat
PROC_WITHDRAWAL = "010000"     # retrait d'especes au distributeur
PROC_BALANCE = "310000"        # consultation de solde

RC_APPROVED = "00"            # transaction approuvee
RC_INVALID_TRANSACTION = "12" # operation invalide (ex. paiement deja annule)
RC_INVALID_AMOUNT = "13"      # montant invalide
RC_INVALID_CARD = "14"        # numero de carte invalide (cle de Luhn) ou carte inconnue
RC_FORMAT_ERROR = "30"        # erreur de format
RC_NOT_FOUND = "25"           # operation d'origine introuvable
RC_PICK_UP_CARD = "38"        # essais PIN epuises au distributeur : carte retenue
RC_INSUFFICIENT_FUNDS = "51"  # provision insuffisante
RC_EXPIRED_CARD = "54"        # carte expiree
RC_INCORRECT_PIN = "55"       # PIN errone
RC_SUSPECTED_FRAUD = "59"     # fraude suspectee (refus du moteur de decision IA)
RC_EXCEEDS_LIMIT = "61"       # plafond depasse
RC_RESTRICTED_CARD = "62"     # carte bloquee / gelee
RC_SECURITY_VIOLATION = "63"  # violation de securite
RC_PIN_TRIES_EXCEEDED = "75"  # nombre d'essais PIN depasse
RC_CRYPTOGRAM = "82"          # cryptogramme de la carte (EMV) absent ou invalide
RC_SYSTEM_ERROR = "96"        # erreur systeme (refus par defaut : "fail closed")

# Champs recopies dans la reponse. Le PAN (DE2) n'est volontairement PAS renvoye :
# principe de minimisation des donnees sensibles.
ECHO_FIELDS = ("3", "4", "7", "11", "12", "13", "41", "42", "49")


def new_stan() -> str:
    """STAN : numero de trace sur 6 chiffres, genere de facon cryptographiquement sure."""
    return f"{secrets.randbelow(1_000_000):06d}"


def build_auth_request(pan: str, amount_cents: int, terminal_id: str, merchant_id: str,
                       mcc: str = "5411", currency: str = "504", entry_mode: str = "051",
                       processing_code: str = PROC_PURCHASE) -> dict:
    """Construit une demande d'autorisation 0100."""
    now = datetime.now(timezone.utc)
    return {
        "t": MTI_AUTH_REQUEST,
        "2": pan,
        "3": processing_code,
        "4": f"{amount_cents:012d}",
        "7": now.strftime("%m%d%H%M%S"),
        "11": new_stan(),
        "12": now.strftime("%H%M%S"),
        "13": now.strftime("%m%d"),
        "18": mcc,
        "22": entry_mode,
        "41": terminal_id.ljust(8)[:8],
        "42": merchant_id.ljust(15)[:15],
        "49": currency,
    }


ORIGINAL_DATA_LEN = 20     # DE62 d'une annulation : MTI (4) + STAN (6) + DE7 (10) de l'original


def build_reversal_request(original: dict) -> dict:
    """Construit l'annulation 0400 d'une demande 0100. Les donnees de l'operation d'origine
    (ce que la norme place en DE90) voyagent en DE62 : le sceau DE64 impose le bitmap primaire."""
    now = datetime.now(timezone.utc)
    request = {k: original[k] for k in ("2", "3", "4", "18", "41", "42", "49") if k in original}
    request.update({
        "t": MTI_REVERSAL_REQUEST, "7": now.strftime("%m%d%H%M%S"), "11": new_stan(),
        "12": now.strftime("%H%M%S"), "13": now.strftime("%m%d"),
        "62": f"{original['t']}{original['11']}{original['7']}",
    })
    return request


def response_mti(request_mti: str | None) -> str:
    """0100 -> 0110, 0400 -> 0410."""
    return MTI_REVERSAL_RESPONSE if request_mti == MTI_REVERSAL_REQUEST else MTI_AUTH_RESPONSE


def build_auth_response(request: dict, response_code: str, extra: dict | None = None) -> dict:
    """Construit la reponse (0110 ou 0410) correspondant a une demande (0100 ou 0400).
    `extra` : champs ajoutes par l'emetteur (ex. DE54, solde du compte)."""
    response = {"t": response_mti(request.get("t")), "39": response_code}
    for field in ECHO_FIELDS:
        if field in request:
            response[field] = request[field]
    response.update(extra or {})
    return response


def encode_balance(amount: float, currency: str = "504") -> str:
    """DE54 : type de compte (10 = courant), type de montant (02 = solde disponible), devise,
    signe (C credit / D debit) et montant en centimes sur 12 chiffres."""
    return f"1002{currency}{'C' if amount >= 0 else 'D'}{round(abs(amount) * 100):012d}"


def decode_balance(field: str | None) -> float | None:
    if not field or len(field) < 20 or not field[8:20].isdigit():
        return None
    return (-1 if field[7] == "D" else 1) * int(field[8:20]) / 100


def encode_message(doc: dict) -> bytes:
    raw, _ = iso8583.encode(doc, SPEC)
    return bytes(raw)


def decode_message(raw: bytes) -> dict:
    doc, _ = iso8583.decode(raw, SPEC)
    return doc


def luhn_valid(pan: str) -> bool:
    """Cle de Luhn (ISO/IEC 7812) : elimine les numeros de carte inventes ou mal saisis."""
    if not pan.isdigit() or not 12 <= len(pan) <= 19:
        return False
    total = 0
    for i, ch in enumerate(reversed(pan)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def luhn_complete(partial: str) -> str:
    """Ajoute le chiffre de controle de Luhn a un numero sans cle (cartes de TEST)."""
    for check in "0123456789":
        if luhn_valid(partial + check):
            return partial + check
    raise ValueError("numero invalide")


def mask_pan(pan: str) -> str:
    """Masque le PAN : 6 premiers + 4 derniers chiffres visibles (regle PCI DSS)."""
    if len(pan) < 13:
        return "*" * len(pan)
    return pan[:6] + "*" * (len(pan) - 10) + pan[-4:]
