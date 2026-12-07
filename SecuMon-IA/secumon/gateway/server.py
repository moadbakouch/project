"""Passerelle acquereur SecuMon-IA (M2) - mTLS + ISO 8583 + MAC verifie par le HSM + anti-rejeu
+ rate limiting + tokenisation du PAN + journal d'evenements pour les modules IA
+ quarantaine des terminaux + cle de Luhn + autorisation (scoring IA puis banque emettrice)."""
import asyncio
import contextlib
import logging
import os
import ssl
import struct
from dataclasses import dataclass, field
from typing import Callable

import iso8583

from secumon.common.config import load_dotenv
from secumon.gateway.blocklist import TerminalBlocklist
from secumon.gateway.events import EventLog
from secumon.gateway.ratelimit import RateLimiter
from secumon.gateway.replay import RC_DUPLICATE, ReplayError, ReplayGuard
from secumon.gateway.tls import build_server_context, peer_common_name
from secumon.gateway.tokenization import PanTokenizer, TokenizationError, load_token_key
from secumon.hsm.hsm import Hsm, HsmKeyNotFound
from secumon.hsm.pinblock import PinBlockError
from secumon.hsm.pinblock import translate as translate_pin_block
from secumon.iso8583.mac import MacError, sign_message, verify_and_decode
from secumon.iso8583.messages import (
    MTI_AUTH_REQUEST, MTI_AUTH_RESPONSE, MTI_REVERSAL_REQUEST, ORIGINAL_DATA_LEN, PROC_BALANCE,
    PROC_PURCHASE, RC_APPROVED, RC_FORMAT_ERROR, RC_INVALID_CARD, RC_SECURITY_VIOLATION,
    RC_SYSTEM_ERROR, build_auth_response, luhn_valid, mask_pan,
)

HOST, PORT = "127.0.0.1", 8583
CERT, KEY, CA = "pki/gateway/gateway.crt", "pki/gateway/gateway.key", "pki/ca/ca.crt"
MAX_MESSAGE = 4096
RC_PIN_ERROR = "81"  # erreur cryptographique sur le PIN

log = logging.getLogger("secumon.gateway")


@dataclass(frozen=True)
class AuthorizationRequest:
    """Ce que la passerelle transmet a l'autorisation (moteurs IA puis banque emettrice).
    Aucun PAN en clair : uniquement le jeton. Le PIN block est deja traduit sous ZPK."""
    terminal_id: str
    stan: str | None
    token: str | None
    bin: str
    amount: float
    currency: str | None
    mcc: str | None
    entry_mode: str | None
    merchant_id: str | None
    pin_block: bytes | None = None
    processing_code: str = PROC_PURCHASE   # DE3 : achat, retrait, consultation de solde
    icc: str | None = None                 # DE55 : donnees de la puce (cryptogramme EMV)
    transmitted: str | None = None         # DE7 : date et heure de transmission


@dataclass(frozen=True)
class ReversalRequest:
    """Annulation (0400) d'une autorisation deja accordee, identifiee par son STAN et son DE7."""
    terminal_id: str
    stan: str | None
    token: str | None
    bin: str
    amount: float
    merchant_id: str | None
    original_mti: str
    original_stan: str
    original_transmitted: str


@dataclass(frozen=True)
class AuthorizationResult:
    response_code: str
    fields: dict = field(default_factory=dict)   # ajoutes a l'evenement (decision, scores...)
    response_fields: dict = field(default_factory=dict)   # ajoutes a la reponse (ex. DE54)


Authorizer = Callable[[AuthorizationRequest], AuthorizationResult]
Reverser = Callable[[ReversalRequest], AuthorizationResult]


async def read_frame(reader: asyncio.StreamReader) -> bytes:
    (length,) = struct.unpack(">H", await reader.readexactly(2))
    if length == 0 or length > MAX_MESSAGE:
        raise ValueError(f"longueur de message invalide : {length}")
    return await reader.readexactly(length)


def write_frame(writer: asyncio.StreamWriter, payload: bytes) -> None:
    writer.write(struct.pack(">H", len(payload)) + payload)


def process_message(raw: bytes, terminal_id: str, mac_key, guard: ReplayGuard,
                    tokenizer: PanTokenizer | None = None, events: EventLog | None = None,
                    pin_keys: tuple | None = None,
                    authorizer: Authorizer | None = None,
                    reverser: Reverser | None = None,
                    inquirer: Authorizer | None = None) -> bytes:
    """Chaine de controles : syntaxe -> MAC -> MTI -> identite -> anti-rejeu -> Luhn ->
    tokenisation -> PIN block -> autorisation (IA + emetteur).
    'mac_key' = cle HSM en production (le MAC est calcule DANS le HSM), ou bytes dans les tests.
    'authorizer' = decision finale ; sans lui la passerelle approuve (comportement historique).
    'reverser' = traitement des annulations 0400 ; sans lui ce type de message est refuse.
    'inquirer' = consultation de solde (DE3 = 31xxxx) : ni IA ni debit, la banque repond seule."""

    def reject(label: str, reason: str, response_code: str, request: dict | None = None,
               detail: object = "") -> bytes:
        log.warning("[%s] %s : %s", terminal_id, label, detail)
        if events:
            events.write(type="security", terminal=terminal_id, reason=reason,
                         detail=str(detail), stan=(request or {}).get("11"),
                         response_code=response_code)
        response = (build_auth_response(request, response_code) if request
                    else {"t": MTI_AUTH_RESPONSE, "39": response_code})
        return sign_message(response, mac_key)

    # 1. Syntaxe + integrite (MAC verifie par le HSM)
    try:
        request = verify_and_decode(raw, mac_key)
    except iso8583.DecodeError as exc:
        return reject("MALFORME", "MALFORMED", RC_FORMAT_ERROR, detail=exc)
    except MacError as exc:
        return reject("INTEGRITE", "MAC_INVALID", RC_SECURITY_VIOLATION, detail=exc)

    # 2. Type de message
    mti = request.get("t")
    reversal = mti == MTI_REVERSAL_REQUEST and reverser is not None
    if mti != MTI_AUTH_REQUEST and not reversal:
        return reject("MTI NON SUPPORTE", "MTI_UNSUPPORTED", RC_FORMAT_ERROR,
                      request, request.get("t"))

    # 3. Liaison certificat <-> DE41
    declared_terminal = request.get("41", "").strip()
    if declared_terminal != terminal_id:
        return reject("USURPATION", "IMPERSONATION", RC_SECURITY_VIOLATION, request,
                      f"certificat={terminal_id} DE41={declared_terminal}")

    # 4. Anti-rejeu
    try:
        guard.check(terminal_id, request.get("11"), request.get("7"))
    except ReplayError as exc:
        reason = "REPLAY" if exc.response_code == RC_DUPLICATE else "STALE"
        return reject("ANTI-REJEU", reason, exc.response_code, request, exc)

    # 5. Cle de Luhn puis tokenisation : le PAN en clair ne sort jamais de la passerelle
    pan = request.get("2", "")
    if not luhn_valid(pan):
        return reject("PAN INVALIDE", "PAN_INVALID", RC_INVALID_CARD, request,
                      "cle de Luhn incorrecte")
    try:
        token = tokenizer.tokenize(pan) if tokenizer else None
    except TokenizationError as exc:
        return reject("PAN INVALIDE", "PAN_INVALID", RC_FORMAT_ERROR, request, exc)

    # 5 bis. Annulation : rapprochee de l'autorisation d'origine par la banque emettrice.
    #         Ni code PIN ni IA : une annulation ne peut que rendre de l'argent.
    if reversal:
        original, raw_amount = request.get("62", ""), request.get("4", "")
        if len(original) != ORIGINAL_DATA_LEN or not original.isdigit() or not raw_amount.isdigit():
            return reject("ANNULATION MAL FORMEE", "MALFORMED", RC_FORMAT_ERROR, request,
                          "donnees de l'operation d'origine absentes ou invalides (DE62)")
        try:
            result = reverser(ReversalRequest(
                terminal_id=terminal_id, stan=request.get("11"), token=token, bin=pan[:6],
                amount=int(raw_amount) / 100, merchant_id=(request.get("42") or "").strip(),
                original_mti=original[:4], original_stan=original[4:10],
                original_transmitted=original[10:]))
        except Exception as exc:  # "fail closed"
            log.exception("[%s] annulation en echec", terminal_id)
            return reject("ANNULATION", "AUTHORIZER_ERROR", RC_SYSTEM_ERROR, request,
                          type(exc).__name__)
        log.info("[%s] 0400 STAN=%s annule STAN=%s montant=%.2f -> DE39=%s", terminal_id,
                 request.get("11"), original[4:10], int(raw_amount) / 100, result.response_code)
        if events:
            events.write(**{**result.fields, "type": "reversal", "terminal": terminal_id,
                            "stan": request.get("11"), "token": token, "bin": pan[:6],
                            "amount": int(raw_amount) / 100, "original_stan": original[4:10],
                            "merchant": (request.get("42") or "").strip(),
                            "response_code": result.response_code})
        return sign_message(build_auth_response(request, result.response_code,
                                                result.response_fields), mac_key)

    # 6. PIN block (DE52) : traduit TPK -> ZPK dans le HSM, jamais journalise
    pin_present = "52" in request
    zone_pin_block = None
    if pin_present:
        if pin_keys is None:
            return reject("PIN BLOCK", "PIN_CRYPTO_ERROR", RC_PIN_ERROR, request,
                          "aucune cle PIN pour ce terminal")
        try:
            # Le bloc traduit (ZPK) est transmis a la banque emettrice
            zone_pin_block = translate_pin_block(bytes.fromhex(request["52"]), pan, *pin_keys)
        except (PinBlockError, ValueError) as exc:
            return reject("PIN BLOCK", "PIN_CRYPTO_ERROR", RC_PIN_ERROR, request, exc)

    # 7. Montant : DE4 doit etre numerique (un terminal compromis ne fait pas planter la passerelle)
    raw_amount = request.get("4", "0")
    if not raw_amount.isdigit():
        return reject("MONTANT INVALIDE", "MALFORMED", RC_FORMAT_ERROR, request, raw_amount)
    amount = int(raw_amount) / 100

    processing_code = request.get("3") or PROC_PURCHASE
    auth_request = AuthorizationRequest(
        terminal_id=terminal_id, stan=request.get("11"), token=token, bin=pan[:6],
        amount=amount, currency=request.get("49"), mcc=request.get("18"),
        entry_mode=request.get("22"), merchant_id=(request.get("42") or "").strip(),
        pin_block=zone_pin_block, processing_code=processing_code, icc=request.get("55"),
        transmitted=request.get("7"))

    # 7 bis. Consultation de solde : la banque repond seule (ni IA, ni debit, ni releve).
    if inquirer and processing_code[:2] == PROC_BALANCE[:2]:
        try:
            result = inquirer(auth_request)
        except Exception as exc:  # "fail closed"
            log.exception("[%s] consultation de solde en echec", terminal_id)
            return reject("CONSULTATION", "AUTHORIZER_ERROR", RC_SYSTEM_ERROR, request,
                          type(exc).__name__)
        log.info("[%s] 0100 solde STAN=%s PAN=%s -> DE39=%s", terminal_id, request.get("11"),
                 mask_pan(pan), result.response_code)
        if events:
            events.write(**{**result.fields, "type": "inquiry", "terminal": terminal_id,
                            "stan": request.get("11"), "token": token, "bin": pan[:6],
                            "merchant": (request.get("42") or "").strip(),
                            "pin_present": pin_present, "response_code": result.response_code})
        return sign_message(build_auth_response(request, result.response_code,
                                                result.response_fields), mac_key)

    # 8. Autorisation : moteurs IA (fraude) puis banque emettrice. Toute panne = refus.
    response_code, extra, response_fields = RC_APPROVED, {}, {}
    if authorizer:
        try:
            result = authorizer(auth_request)
            response_code, extra = result.response_code, dict(result.fields)
            response_fields = dict(getattr(result, "response_fields", None) or {})
        except Exception as exc:  # "fail closed" : sans decision, on n'approuve jamais
            log.exception("[%s] autorisation en echec", terminal_id)
            return reject("AUTORISATION", "AUTHORIZER_ERROR", RC_SYSTEM_ERROR, request,
                          type(exc).__name__)

    # 9. Journal technique : PAN masque uniquement. Le jeton va seulement dans le journal
    #    d'evenements dedie a l'IA (principe de minimisation des donnees).
    log.info("[%s] %s STAN=%s PAN=%s montant=%.2f devise=%s MCC=%s -> DE39=%s",
             terminal_id, request["t"], request.get("11"), mask_pan(pan),
             amount, request.get("49"), request.get("18"), response_code)
    if events:
        events.write(**{**extra, "type": "transaction", "terminal": terminal_id,
                        "stan": request.get("11"), "token": token, "bin": pan[:6],
                        "amount": amount, "currency": request.get("49"),
                        "mcc": request.get("18"), "entry_mode": request.get("22"),
                        "merchant": (request.get("42") or "").strip(),
                        "processing_code": processing_code, "transmitted": request.get("7"),
                        "pin_present": pin_present, "response_code": response_code})
    return sign_message(build_auth_response(request, response_code, response_fields), mac_key)


async def handle_connection(reader, writer, tls_ctx: ssl.SSLContext, hsm: Hsm,
                            guard: ReplayGuard, limiter: RateLimiter,
                            tokenizer: PanTokenizer, events: EventLog, zpk=None,
                            blocklist: TerminalBlocklist | None = None,
                            authorizer: Authorizer | None = None,
                            reverser: Reverser | None = None,
                            inquirer: Authorizer | None = None) -> None:
    peer = writer.get_extra_info("peername")

    async def close() -> None:
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()

    def quarantined() -> bool:
        if blocklist is None or not blocklist.is_blocked(terminal_id):
            return False
        entry = blocklist.entry(terminal_id) or {}
        log.warning("[%s] TERMINAL EN QUARANTAINE -> connexion refusee", terminal_id)
        events.write(type="security", terminal=terminal_id, reason="TERMINAL_BLOCKED",
                     detail=str(entry.get("reason", "")), peer=str(peer))
        return True
    try:
        await writer.start_tls(tls_ctx)
    except (ssl.SSLError, ConnectionError, OSError) as exc:
        reason = getattr(exc, "reason", None) or str(exc)
        # 23 = X509_V_ERR_CERT_REVOKED : certificat authentique mais inscrit sur la liste de
        # revocation de l'autorite (terminal vole, cle compromise, materiel remplace).
        revoked = getattr(exc, "verify_code", None) == 23 or "revoked" in str(exc).lower()
        log.warning("REFUS mTLS depuis %s : %s", peer, "certificat revoque" if revoked else reason)
        events.write(type="security", terminal=None,
                     reason="CERT_REVOKED" if revoked else "TLS_REFUSED",
                     detail="certificat révoqué par l'autorité" if revoked else str(reason),
                     peer=str(peer))
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()
        return

    ssl_obj = writer.get_extra_info("ssl_object")
    terminal_id = peer_common_name(ssl_obj)

    # Quarantaine : certificat valide mais terminal coupe par le SOC
    if quarantined():
        await close()
        return

    # Cle MAC choisie d'apres le CERTIFICAT (jamais DE41), et elle reste DANS le HSM
    try:
        mac_key = hsm.terminal_key(terminal_id)
    except HsmKeyNotFound:
        log.warning("[%s] AUCUNE CLE dans le HSM pour ce terminal -> connexion refusee",
                    terminal_id)
        events.write(type="security", terminal=terminal_id, reason="NO_KEY",
                     detail="certificat valide mais terminal non provisionne", peer=str(peer))
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()
        return

    try:
        pin_keys = (hsm.terminal_pin_key(terminal_id), zpk) if zpk else None
    except HsmKeyNotFound:
        pin_keys = None  # terminal sans TPK : ses transactions avec PIN seront refusees

    log.info("Connexion ACCEPTEE : terminal=%s ip=%s %s %s",
             terminal_id, peer, ssl_obj.version(), ssl_obj.cipher()[0])

    try:
        while True:
            raw = await read_frame(reader)
            if quarantined():   # mis en quarantaine pendant la session : coupure immediate
                break
            if not limiter.allow(terminal_id):
                log.warning("[%s] RATE LIMIT : plus de %d messages/s -> connexion coupee "
                            "(flood suspect)", terminal_id, limiter.max_per_second)
                events.write(type="security", terminal=terminal_id, reason="RATE_LIMIT",
                             detail=f"> {limiter.max_per_second} msg/s")
                break
            response = process_message(raw, terminal_id, mac_key, guard, tokenizer, events,
                                       pin_keys, authorizer, reverser, inquirer)
            write_frame(writer, response)
            await writer.drain()
    except asyncio.IncompleteReadError:
        log.info("[%s] deconnexion", terminal_id)
    except ValueError as exc:
        log.warning("[%s] trame rejetee : %s", terminal_id, exc)
        events.write(type="security", terminal=terminal_id, reason="MALFORMED",
                     detail=str(exc))
    finally:
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()


async def main() -> None:
    import redis   # import local : le mode demonstration (MemoryStore) n'a pas besoin de Redis

    load_dotenv()
    hsm = Hsm.from_env()                       # session en lecture seule : la passerelle
    tokenizer = PanTokenizer(load_token_key())  # ne peut ni creer ni supprimer de cles
    log_key = os.environ.get("SECUMON_LOG_KEY", "")
    events = EventLog(chain_key=bytes.fromhex(log_key) if log_key else None)
    if not log_key:
        log.warning("SECUMON_LOG_KEY absente : journal chaine en SHA-256 simple (sans cle)")
    try:
        zpk = hsm.zone_pin_key()
    except HsmKeyNotFound:
        zpk = None
        log.warning("ZPK absente du HSM : les transactions avec PIN seront refusees")

    store = redis.Redis.from_url(os.environ.get("REDIS_URL", "redis://127.0.0.1:6379/0"),
                                 decode_responses=True)
    try:
        store.ping()
    except redis.ConnectionError:
        log.error("Redis injoignable : lancez 'sudo service redis-server start'")
        hsm.close()
        return
    guard = ReplayGuard(store)
    limiter = RateLimiter(store, int(os.environ.get("RATE_LIMIT_PER_SECOND", "10")))

    tls_ctx = build_server_context(CERT, KEY, CA)
    server = await asyncio.start_server(
        lambda r, w: handle_connection(r, w, tls_ctx, hsm, guard, limiter, tokenizer, events, zpk),
        HOST, PORT,
    )
    log.info("Passerelle SecuMon-IA en ecoute sur %s:%d (TLS 1.3 + mTLS + ISO 8583 + MAC HSM "
             "+ anti-rejeu + rate limiting %d/s + tokenisation + PIN block)", HOST, PORT,
             limiter.max_per_second)
    log.info("Journal d'evenements : %s", events.path)
    try:
        async with server:
            await server.serve_forever()
    finally:
        hsm.close()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(levelname)-7s %(name)s - %(message)s")
    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(main())