"""Parc de terminaux simules (TPE, GAB, passerelle e-commerce).

Chaque terminal possede son certificat client et ses deux cles (TAK pour le MAC, TPK pour le
PIN), recues lors de la ceremonie de cles. Un paiement = un VRAI message ISO 8583 signe,
envoye a la VRAIE passerelle par une VRAIE connexion mTLS (TLS 1.3) sur la boucle locale.
Les memes fonctions servent aux attaques du laboratoire (message altere, rejoue, etc.).
"""

from __future__ import annotations

import asyncio
import contextlib
import secrets
import socket
import ssl
import struct
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

from bankapp.catalog import CURRENCY_NUMERIC, TerminalSpec
from bankapp.pki import ROGUE_TERMINAL, STOLEN_PREFIX
from secumon.gateway.tls import build_client_context
from secumon.hsm.pinblock import SoftwareAes, pin_key_kcv
from secumon.hsm.pinblock import encode as encode_pin_block
from secumon.iso8583.mac import MacError, kcv, sign_message, verify_and_decode
from secumon.iso8583.emv import build_icc, cryptogram_input
from secumon.iso8583.messages import (
    PROC_PURCHASE, PROC_WITHDRAWAL, build_auth_request, build_reversal_request, decode_message,
    encode_message,
)

ENTRY_CHIP, ENTRY_SWIPE, ENTRY_CONTACTLESS, ENTRY_ECOM = "051", "021", "071", "812"


@dataclass
class Exchange:
    """Resultat brut d'une session terminal -> passerelle."""
    terminal_cert: str
    local_port: int | None = None
    connected: bool = False
    tls_version: str | None = None
    tls_cipher: str | None = None
    responses: list[bytes] = field(default_factory=list)
    sent: int = 0
    error: str | None = None
    elapsed_ms: float = 0.0


class TerminalFleet:
    def __init__(self, pki_dir: str | Path, specs: list[TerminalSpec], host: str = "127.0.0.1",
                 port: int = 8583):
        self.pki = Path(pki_dir)
        self.specs = {s.id: s for s in specs}
        self.host, self.port = host, port
        self._keys: dict[str, dict[str, bytes]] = {}      # memoire securisee des terminaux
        self._contexts: dict[str, ssl.SSLContext] = {}
        self.journal: dict[tuple[str, str], dict] = {}     # (terminal, STAN) -> demande envoyee

    # --- ceremonie de cles (meme principe que secumon.hsm.provision) ---------------------------
    def provision(self, hsm) -> list[dict]:
        """Pour chaque terminal provisionne : TAK et TPK aleatoires, injectees dans le HSM et
        dans le terminal. Les KCV prouvent que les deux cotes ont la meme cle sans la montrer."""
        report = []
        for spec in self.specs.values():
            if not spec.provisioned:
                report.append({"terminal": spec.id, "provisioned": False})
                continue
            hsm.delete_terminal_key(spec.id)
            hsm.delete_key(f"TPK-{spec.id}")
            tak, tpk = secrets.token_bytes(16), secrets.token_bytes(16)
            hsm_tak = hsm.import_terminal_key(spec.id, tak)
            hsm_tpk = hsm.import_terminal_pin_key(spec.id, tpk)
            self._keys[spec.id] = {"tak": tak, "tpk": tpk}
            report.append({
                "terminal": spec.id, "provisioned": True,
                "tak_kcv": kcv(hsm_tak), "tak_ok": kcv(hsm_tak) == kcv(tak),
                "tpk_kcv": pin_key_kcv(hsm_tpk),
                "tpk_ok": pin_key_kcv(hsm_tpk) == pin_key_kcv(SoftwareAes(tpk)),
            })
        return report

    def rotate(self, hsm, terminal_id: str) -> dict:
        """Rotation des cles d'un terminal : le HSM genere de nouvelles TAK et TPK et les envoie
        chiffrees sous l'ancienne TPK. Le terminal les dechiffre, les installe et efface les
        anciennes. Les KCV prouvent que les deux cotes detiennent bien les memes nouvelles cles."""
        old = self._keys[terminal_id]
        before = {"tak_kcv": kcv(old["tak"]), "tpk_kcv": pin_key_kcv(SoftwareAes(old["tpk"]))}
        wrapped = hsm.rotate_terminal_keys(terminal_id)
        transport = SoftwareAes(old["tpk"])
        tak, tpk = transport.decrypt_block(wrapped["tak"]), transport.decrypt_block(wrapped["tpk"])
        self._keys[terminal_id] = {"tak": tak, "tpk": tpk}      # les anciennes cles sont effacees
        hsm_tak, hsm_tpk = hsm.terminal_key(terminal_id), hsm.terminal_pin_key(terminal_id)
        return {
            "terminal": terminal_id, "provisioned": True,
            "tak_kcv": kcv(hsm_tak), "tak_ok": kcv(hsm_tak) == kcv(tak),
            "tpk_kcv": pin_key_kcv(hsm_tpk),
            "tpk_ok": pin_key_kcv(hsm_tpk) == pin_key_kcv(SoftwareAes(tpk)),
            "old_tak_kcv": before["tak_kcv"], "old_tpk_kcv": before["tpk_kcv"],
        }

    def mac_key(self, terminal_id: str) -> bytes:
        return self._keys[terminal_id]["tak"]

    def pin_key(self, terminal_id: str) -> bytes:
        return self._keys[terminal_id]["tpk"]

    # --- construction des messages ---------------------------------------------------------------
    def build(self, terminal_id: str, pan: str, amount: float, merchant_id: str, mcc: int,
              entry_mode: str = ENTRY_CHIP, pin: str | None = None, *,
              declared_terminal: str | None = None, forge_pin: bool = False,
              age_seconds: int = 0, processing_code: str | None = None, chip=None,
              icc: str | None = None) -> dict:
        """Demande d'autorisation 0100. Les options servent aux attaques du laboratoire.
        `chip` : la puce de la carte presentee ; elle signe le paiement (ARQC, DE55).
        `icc` : DE55 impose tel quel (attaque : cryptogramme enregistre ou invente)."""
        if processing_code is None:      # un distributeur delivre des especes
            atm = terminal_id in self.specs and self.specs[terminal_id].kind == "atm"
            processing_code = PROC_WITHDRAWAL if atm else PROC_PURCHASE
        request = build_auth_request(pan, round(amount * 100), declared_terminal or terminal_id,
                                     merchant_id, mcc=f"{mcc:04d}", currency=CURRENCY_NUMERIC,
                                     entry_mode=entry_mode, processing_code=processing_code)
        if icc is not None:
            request["55"] = icc
        elif chip is not None:
            unpredictable = secrets.token_bytes(4)       # alea du terminal : interdit le pre-calcul
            atc = chip.next_counter()
            data = cryptogram_input(round(amount * 100), CURRENCY_NUMERIC, unpredictable, atc)
            request["55"] = build_icc(chip.sign(data)[:8], atc, unpredictable)
        if age_seconds:
            sent = datetime.now(timezone.utc) - timedelta(seconds=age_seconds)
            request.update({"7": sent.strftime("%m%d%H%M%S"), "12": sent.strftime("%H%M%S"),
                            "13": sent.strftime("%m%d")})
        if pin:
            tpk = secrets.token_bytes(16) if forge_pin else self.pin_key(terminal_id)
            request["52"] = encode_pin_block(pin, pan, SoftwareAes(tpk)).hex().upper()
        return request

    @staticmethod
    def build_reversal(original: dict) -> dict:
        """Annulation 0400 de la demande `original` (meme carte, meme montant, meme terminal)."""
        return build_reversal_request(original)

    def sign(self, terminal_id: str, request: dict, key: bytes | None = None) -> bytes:
        """`key` : attaque, sceau calcule avec une cle volee (ex. ancienne TAK apres rotation)."""
        return sign_message(request, key or self.mac_key(terminal_id))

    @staticmethod
    def unsigned(request: dict) -> bytes:
        return encode_message(request)

    # --- connexion mTLS -----------------------------------------------------------------------------
    def _context(self, cert: str) -> ssl.SSLContext:
        """cert = identifiant d'un terminal, "rogue" (fausse CA) ou "none" (aucun certificat)."""
        if cert not in self._contexts:
            ca = str(self.pki / "ca" / "ca.crt")
            if cert == "none":
                ctx = build_client_context(ca)
            elif cert.startswith(STOLEN_PREFIX):      # copie d'un certificat depuis revoque
                name = cert[len(STOLEN_PREFIX):]
                ctx = build_client_context(ca, str(self.pki / "revoked" / f"{name}.crt"),
                                           str(self.pki / "revoked" / f"{name}.key"))
            elif cert == "rogue":
                ctx = build_client_context(ca, str(self.pki / "rogue" / f"{ROGUE_TERMINAL}.crt"),
                                           str(self.pki / "rogue" / f"{ROGUE_TERMINAL}.key"))
            else:
                ctx = build_client_context(ca, str(self.pki / "terminals" / f"{cert}.crt"),
                                           str(self.pki / "terminals" / f"{cert}.key"))
            self._contexts[cert] = ctx
        return self._contexts[cert]

    def remember(self, terminal_id: str, request: dict) -> None:
        """Journal du terminal : il garde ses dernieres demandes pour pouvoir les annuler."""
        self.journal[(terminal_id, request.get("11", ""))] = dict(request)
        while len(self.journal) > 300:
            self.journal.pop(next(iter(self.journal)))

    def forget_context(self, cert: str) -> None:
        """A appeler quand le certificat d'un terminal change sur le disque."""
        self._contexts.pop(cert, None)

    async def exchange(self, cert: str, frames: list[bytes], *, gap: float = 0.0,
                       timeout: float = 5.0) -> Exchange:
        """Ouvre une session, envoie les trames une a une et lit chaque reponse."""
        result, t0 = Exchange(terminal_cert=cert), time.perf_counter()
        writer = None
        try:
            sock = socket.create_connection((self.host, self.port), timeout=timeout)
            result.local_port = sock.getsockname()[1]
            sock.setblocking(False)
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(sock=sock, ssl=self._context(cert),
                                        server_hostname="localhost"), timeout)
            ssl_obj = writer.get_extra_info("ssl_object")
            result.connected = True
            result.tls_version, result.tls_cipher = ssl_obj.version(), ssl_obj.cipher()[0]
            for i, frame in enumerate(frames):
                if i and gap:
                    await asyncio.sleep(gap)
                writer.write(struct.pack(">H", len(frame)) + frame)
                await writer.drain()
                result.sent += 1
                (n,) = struct.unpack(">H", await asyncio.wait_for(reader.readexactly(2), timeout))
                result.responses.append(await asyncio.wait_for(reader.readexactly(n), timeout))
        except (ssl.SSLError, ConnectionError, asyncio.IncompleteReadError, OSError,
                asyncio.TimeoutError) as exc:
            reason = getattr(exc, "reason", None) or str(exc) or type(exc).__name__
            result.error = f"{type(exc).__name__}: {reason}"
        finally:
            if writer is not None:
                writer.close()
                with contextlib.suppress(Exception):
                    await asyncio.wait_for(writer.wait_closed(), 1.0)
        result.elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
        return result

    def read_response(self, terminal_id: str, raw: bytes) -> dict:
        """Le terminal verifie lui aussi le sceau de la reponse (authenticite de la passerelle)."""
        try:
            doc = verify_and_decode(raw, self.mac_key(terminal_id))
            return {"fields": doc, "mac_valid": True, "code": doc.get("39")}
        except MacError as exc:
            doc = decode_message(raw)
            return {"fields": doc, "mac_valid": False, "code": doc.get("39"), "mac_error": str(exc)}
        except Exception as exc:   # reponse illisible
            return {"fields": {}, "mac_valid": False, "code": None, "mac_error": str(exc)}


class CardChip:
    """La puce d'une carte de TEST : une cle que personne ne peut lire (poignee HSM) et un
    compteur de transactions (ATC). Une copie de la piste magnetique n'a ni l'une ni l'autre."""

    def __init__(self, application):
        self._application = application
        self.counter = 0

    def next_counter(self) -> int:
        self.counter += 1
        return self.counter

    def sign(self, data: bytes) -> bytes:
        return self._application.cmac(data)
