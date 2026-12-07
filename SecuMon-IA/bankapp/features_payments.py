"""Lot B (PLAN.md) : paiements et passerelle.

11. Annulations 0400/0410 rapprochees de l'autorisation d'origine, compte recredite.
12. Distributeur : retrait par billets, consultation de solde, carte retenue apres 3 codes faux.
13. Revocation de certificats : liste signee par l'autorite, verifiee a la poignee de main TLS.
14. Rotation des cles d'un terminal, avec journal de ceremonie.
15. Cryptogramme EMV (ARQC, DE55) verifie par la banque emettrice dans le HSM.

attach(state) : etat reinitialisable, appele a la fin de DemoState._build_runtime().
register(app, state, deps) : routes web, appele dans create_app().
"""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import Depends, HTTPException
from pydantic import BaseModel, Field

from bankapp import catalog
from bankapp.bank import MAX_PIN_TRIES, RC_PIN_REQUIRED, RC_TEXT
from bankapp.payments import PaymentSpec, run_payment
from bankapp.pki import REVOCATION_REASONS, RevocationList
from bankapp.terminals import ENTRY_CHIP, CardChip
from secumon.common.fr import money
from secumon.gateway.server import AuthorizationRequest, AuthorizationResult, ReversalRequest
from secumon.gateway.tls import build_server_context
from secumon.iso8583.emv import EmvError, cryptogram_input, parse_icc
from secumon.iso8583.messages import (
    MTI_AUTH_REQUEST, PROC_PURCHASE, PROC_WITHDRAWAL, RC_APPROVED, RC_CRYPTOGRAM,
    RC_INCORRECT_PIN, RC_INVALID_AMOUNT, RC_INVALID_CARD, RC_INVALID_TRANSACTION, RC_NOT_FOUND,
    RC_PICK_UP_CARD, RC_PIN_TRIES_EXCEEDED, RC_RESTRICTED_CARD, encode_balance,
)

IMK_LABEL = "IMK-SECUBANK-AC"        # cle maitre emetteur : derive la cle de chaque puce
ATM_NOTE = 100                        # le distributeur delivre des billets de 100 MAD
CAPTURE_REASON = "Carte retenue par le distributeur après 3 codes PIN erronés"
ENTRY_CHIP_MODES, ENTRY_STRIPE_MODES = ("05", "07"), ("02", "90")
REVOCATION_LABELS = {
    "key_compromise": "terminal volé ou clé compromise",
    "cessation_of_operation": "terminal retiré du parc",
    "superseded": "remplacé par un nouveau certificat",
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class PaymentsExtension:
    def __init__(self, state):
        self.state = state
        self.originals: dict[tuple[str, str, str], dict] = {}   # (terminal, STAN, DE7) -> paiement
        self.atc_seen: dict[str, int] = {}                      # carte -> dernier compteur accepte
        self.personalized: set[str] = set()                     # cartes dont la puce a une cle
        self.ceremonies: list[dict] = []                        # journal des rotations de cles
        self.crl: RevocationList | None = None

    # --- 15. EMV ---------------------------------------------------------------------------------
    def personalize_cards(self) -> None:
        """Chaque carte de TEST recoit sa puce : une cle derivee de la cle maitre emetteur, que
        seule la puce peut utiliser, et un compteur de transactions remis a zero."""
        state = self.state
        if not state.hsm.has_key(IMK_LABEL):
            state.hsm.generate_issuer_master_key(IMK_LABEL)
        state.chips = {wallet["pan"]: CardChip(state.hsm.card_application(IMK_LABEL, wallet["pan"]))
                       for wallet in state.wallet.values()}
        self.personalized = set(state.wallet)

    def _emv_refusal(self, card, request: AuthorizationRequest, why: str) -> tuple[str, dict]:
        self.state.events.write(type="security", terminal=request.terminal_id, reason="EMV_INVALID",
                                detail=why, card=card.card_id, stan=request.stan,
                                response_code=RC_CRYPTOGRAM)
        return RC_CRYPTOGRAM, {"issuer": why}

    def check_emv(self, card, request: AuthorizationRequest) -> tuple[str | None, dict]:
        """La carte a une puce : c'est elle qui doit signer un paiement en magasin. Renvoie
        (code de refus, champs) ou (None, champs a ajouter a l'evenement)."""
        entry = (request.entry_mode or "")[:2]
        if card.card_id not in self.personalized or not card.profile.has_chip:
            return None, {}
        if entry in ENTRY_STRIPE_MODES:
            return self._emv_refusal(card, request, "piste magnétique refusée : cette carte a une "
                                                    "puce, et c'est elle qui doit signer le paiement")
        if entry not in ENTRY_CHIP_MODES:
            return None, {}                                  # en ligne : pas de puce presente
        try:
            icc = parse_icc(request.icc)
        except EmvError:
            return self._emv_refusal(card, request, "aucun cryptogramme de la puce dans le message")
        bank, hsm = self.state.bank, self.state.hsm
        data = cryptogram_input(round(request.amount * 100), request.currency, icc.unpredictable,
                                icc.atc)
        if not hsm.verify_cryptogram(IMK_LABEL, bank.tokenizer.detokenize(card.token), data,
                                     icc.arqc):
            return self._emv_refusal(card, request, "cryptogramme de la puce invalide : il n'a pas "
                                                    "été calculé par cette carte pour ce paiement")
        if icc.atc <= self.atc_seen.get(card.card_id, 0):
            return self._emv_refusal(card, request, f"cryptogramme déjà utilisé (compteur ATC {icc.atc})")
        self.atc_seen[card.card_id] = icc.atc
        return None, {"emv": f"compteur ATC {icc.atc}"}

    # --- 12. distributeur + 15. EMV : autour de l'autorisation de la banque ---------------------
    def _capture(self, card) -> tuple[str, dict]:
        self.state.bank.freeze(card.card_id, CAPTURE_REASON)
        return RC_PICK_UP_CARD, {"issuer": "trois codes PIN erronés : carte retenue par le distributeur"}

    @staticmethod
    def _is_atm(terminal_id: str) -> bool:
        spec = catalog.TERMINAL_BY_ID.get(terminal_id)
        return bool(spec and spec.kind == "atm")

    def wrap_authorize(self, authorize):
        def extended(card, request: AuthorizationRequest, score):
            extra, atm = {}, self._is_atm(request.terminal_id)
            if card.status == "active":
                refusal, extra = self.check_emv(card, request)
                if refusal:
                    return refusal, extra
                if atm and request.pin_block is None:
                    return RC_PIN_REQUIRED, {"issuer": "code PIN obligatoire au distributeur"}
                if (atm and request.processing_code[:2] == PROC_WITHDRAWAL[:2]
                        and round(request.amount * 100) % (ATM_NOTE * 100)):
                    return RC_INVALID_AMOUNT, {"issuer": f"le distributeur délivre des billets de "
                                                         f"{ATM_NOTE} MAD"}
            code, fields = authorize(card, request, score)
            if atm and code == RC_PIN_TRIES_EXCEEDED and card.status == "active":
                code, fields = self._capture(card)
            return code, {**fields, **extra}
        return extended

    def inquire(self, request: AuthorizationRequest) -> AuthorizationResult:
        """Consultation de solde : memes controles de carte et de code PIN qu'un retrait, mais
        aucun debit. Le solde part dans DE54 ; il n'est PAS ecrit dans le journal."""
        bank = self.state.bank
        card = bank.card_for_token(request.token)
        if card is None:
            return AuthorizationResult(RC_INVALID_CARD, {"detail": "consultation de solde : carte inconnue"})
        base = {"card": card.card_id, "user": card.user_id}

        def answer(code: str, why: str, **response) -> AuthorizationResult:
            return AuthorizationResult(code, {
                **base, "issuer": why,
                "detail": f"consultation de solde, code {code} ({RC_TEXT.get(code, 'refusé')})",
            }, response)

        if card.status != "active":
            return answer(RC_RESTRICTED_CARD, "carte bloquée")
        refusal, extra = self.check_emv(card, request)
        if refusal:
            return answer(refusal, extra["issuer"])
        if request.pin_block is None:
            return answer(RC_PIN_REQUIRED, "code PIN obligatoire au distributeur")
        if card.pin_locked:
            return answer(RC_PIN_TRIES_EXCEEDED, "code PIN verrouillé")
        if not bank._pin_ok(card, request.pin_block):
            card.pin_tries += 1
            if card.pin_tries >= MAX_PIN_TRIES:
                card.pin_locked = True
                code, fields = self._capture(card)
                return answer(code, fields["issuer"])
            return answer(RC_INCORRECT_PIN, f"code PIN incorrect ({card.pin_tries}/{MAX_PIN_TRIES})")
        card.pin_tries = 0
        result = answer(RC_APPROVED, "solde communiqué",
                        **{"54": encode_balance(bank.accounts[card.account_id].balance,
                                                request.currency or catalog.CURRENCY_NUMERIC)})
        result.fields.update(extra)
        result.fields["issuer_detail"] = ("Code PIN vérifié. Le solde est renvoyé au distributeur dans "
                                          "le champ 54, sans aucun débit.")
        return result

    # --- 11. annulations --------------------------------------------------------------------------
    def on_event(self, event: dict) -> None:
        """Memorise chaque paiement accepte : une annulation devra le retrouver a l'identique."""
        if (event.get("type") != "transaction" or event.get("response_code") != RC_APPROVED
                or not event.get("card")):
            return
        key = (event.get("terminal"), event.get("stan"), event.get("transmitted"))
        self.originals[key] = {
            "card": event["card"], "token": event.get("token"), "seq": event.get("seq"),
            "amount": float(event.get("amount") or 0), "stan": event.get("stan"),
            "terminal": event.get("terminal"), "merchant": event.get("merchant"),
            "merchant_name": event.get("merchant_name"),
            "processing_code": event.get("processing_code") or PROC_PURCHASE, "reversed": False,
        }

    def find_original(self, card_id: str, stan: str) -> dict | None:
        return next((r for r in reversed(list(self.originals.values()))
                     if r["card"] == card_id and r["stan"] == stan), None)

    def reverse(self, request: ReversalRequest) -> AuthorizationResult:
        bank = self.state.bank
        record = self.originals.get((request.terminal_id, request.original_stan,
                                     request.original_transmitted))

        def answer(code: str, why: str, **fields) -> AuthorizationResult:
            return AuthorizationResult(code, {
                "issuer": why, **fields,
                "detail": f"annulation de {money(request.amount)} MAD, trace d'origine "
                          f"{request.original_stan}, code {code} ({RC_TEXT.get(code, 'refusé')})",
            })

        if (request.original_mti != MTI_AUTH_REQUEST or record is None
                or record["token"] != request.token):
            return answer(RC_NOT_FOUND, "aucun paiement accepté ne correspond à cette annulation")
        base = {"card": record["card"], "user": bank.cards[record["card"]].user_id,
                "merchant_name": record["merchant_name"]}
        if record["processing_code"] != PROC_PURCHASE:
            return answer(RC_INVALID_TRANSACTION, "seul un achat peut être annulé par le commerçant", **base)
        if abs(record["amount"] - request.amount) > 0.005:
            return answer(RC_INVALID_AMOUNT, "montant différent de celui du paiement d'origine", **base)
        card = bank.cards[record["card"]]
        account = bank.accounts[card.account_id]
        line = next((l for l in bank.statements[account.id] if l.get("seq") == record["seq"]
                     and l.get("kind") == "card"), None)
        if record["reversed"] or (line and line.get("review") == "disputed"):
            return answer(RC_INVALID_TRANSACTION, "ce paiement a déjà été annulé ou remboursé", **base)

        record["reversed"] = True
        account.balance = round(account.balance + request.amount, 2)
        title = (line or {}).get("title") or record["merchant_name"] or "paiement par carte"
        if line:
            line["reversed"] = True            # ne compte plus dans le plafond journalier
            if line.get("review") == "pending":
                line["review"] = None          # plus rien a confirmer : l'argent est revenu
                for note in bank.notifications.get(card.user_id, []):
                    if note.statement_id == line["id"]:
                        note.needs_answer, note.read = False, True
        bank.statements[account.id].append({
            "id": bank._id("TX"), "seq": None, "ts": bank.clock().isoformat(timespec="seconds"),
            "kind": "refund", "title": f"Annulation : {title}", "place": "",
            "amount": round(request.amount, 2), "amount_abs": round(request.amount, 2),
            "status": "approved", "rc": RC_APPROVED, "reason": "Annulé par le commerçant",
            "decision": None, "reasons": [], "review": None, "card": card.card_id,
            "last4": card.last4, "channel": None, "mcc": None, "terminal": request.terminal_id})
        bank.notify(card.user_id, "info", "Paiement annulé",
                    f"{money(request.amount)} MAD chez {title} vous ont été recrédités : "
                    "le commerçant a annulé le paiement.")
        return answer(RC_APPROVED, "annulation acceptée", **base,
                      issuer_detail=f"Paiement d'origine retrouvé (trace {request.original_stan}). "
                                    f"{money(request.amount)} MAD recrédités sur le compte.")

    # --- 13. revocation -------------------------------------------------------------------------
    def load_revocations(self) -> None:
        """Nouvelle liste de revocation (vide) et contexte TLS de la passerelle qui la verifie."""
        self.crl = RevocationList(self.state.pki_dir)
        self.refresh_tls()

    def refresh_tls(self) -> None:
        pki = self.state.pki_dir
        self.state.tls_ctx = build_server_context(
            str(pki / "gateway" / "gateway.crt"), str(pki / "gateway" / "gateway.key"),
            str(pki / "ca" / "ca.crt"), crl=str(self.crl.path))

    def revoke(self, terminal_id: str, reason: str, by: str) -> dict:
        entry = self.crl.revoke(terminal_id, reason, by)
        self.refresh_tls()
        label = REVOCATION_LABELS[reason]
        self.state.soc.record_action("REVOKE_CERT", terminal_id, label, by, False)
        self.state.events.write(type="system", action="CERT_REVOKED", terminal=terminal_id, by=by,
                                detail=f"certificat {entry['serial']} révoqué ({label}), "
                                       f"liste n° {self.crl.number} publiée")
        return entry

    def reissue(self, terminal_id: str, by: str) -> dict:
        described = self.crl.reissue(terminal_id, by)
        self.refresh_tls()
        self.state.fleet.forget_context(terminal_id)       # le terminal charge son nouveau certificat
        self.state.soc.record_action("REISSUE_CERT", terminal_id, "nouveau certificat émis", by, False)
        self.state.events.write(type="system", action="CERT_REISSUED", terminal=terminal_id, by=by,
                                detail=f"nouveau certificat {described['serial']} émis, "
                                       "l'ancien est révoqué")
        return described

    def pki_view(self) -> dict:
        crl = self.crl
        terminals = [{"id": spec.id, "kind": spec.kind, "label": spec.label, **crl.describe(spec.id)}
                     for spec in catalog.TERMINALS]
        return {
            "crl": {"number": crl.number, "updated": crl.updated.isoformat(timespec="seconds"),
                    "count": len(crl.revoked), "file": "ca/ca.crl"},
            "terminals": terminals,
            "revoked": sorted(crl.revoked.values(), key=lambda e: e["since"], reverse=True),
            "reasons": REVOCATION_LABELS,
            "ceremonies": list(reversed(self.ceremonies)),
        }

    # --- 14. rotation des cles ------------------------------------------------------------------
    def rotate_keys(self, terminal_id: str, by: str) -> dict:
        state = self.state
        report = state.fleet.rotate(state.hsm, terminal_id)
        ok = report["tak_ok"] and report["tpk_ok"]
        state.ceremony = [report if c["terminal"] == terminal_id else c for c in state.ceremony]
        entry = {"ts": _now(), "terminal": terminal_id, "by": by, "ok": ok,
                 "tak": {"old": report["old_tak_kcv"], "new": report["tak_kcv"]},
                 "tpk": {"old": report["old_tpk_kcv"], "new": report["tpk_kcv"]},
                 "steps": ["Nouvelles clés TAK et TPK générées dans le HSM",
                           "Envoi au terminal, chiffrées sous son ancienne clé TPK",
                           "Installation dans le terminal, anciennes clés détruites des deux côtés",
                           "Valeurs de contrôle (KCV) identiques côté HSM et côté terminal" if ok
                           else "Valeurs de contrôle (KCV) DIFFÉRENTES : cérémonie à refaire"]}
        self.ceremonies.append(entry)
        state.soc.record_action("ROTATE_KEYS", terminal_id, "rotation des clés TAK et TPK", by, False)
        state.events.write(type="system", action="KEY_ROTATION", terminal=terminal_id, by=by,
                           detail=f"clés renouvelées, KCV TAK {report['old_tak_kcv']} -> "
                                  f"{report['tak_kcv']}, KCV TPK {report['old_tpk_kcv']} -> "
                                  f"{report['tpk_kcv']}")
        return entry


def attach(state) -> None:
    ext = PaymentsExtension(state)
    state.payx = ext
    ext.personalize_cards()
    state.bank.authorize = ext.wrap_authorize(state.bank.authorize)
    state.reverser, state.inquirer = ext.reverse, ext.inquire
    state.events.subscribe(ext.on_event)
    ext.load_revocations()


# --- routes ------------------------------------------------------------------------------------
class BalanceIn(BaseModel):
    card_id: str = Field(max_length=32)
    merchant_id: str = Field(max_length=15)
    pin: str = Field(pattern=r"^\d{4,6}$")


class ReverseIn(BaseModel):
    card_id: str = Field(max_length=32)
    stan: str = Field(pattern=r"^\d{6}$")


class RevokeIn(BaseModel):
    reason: str = Field(default="key_compromise", max_length=40)


def register(app, state, deps) -> None:
    def terminal_or_404(terminal_id: str):
        spec = catalog.TERMINAL_BY_ID.get(terminal_id)
        if spec is None:
            raise HTTPException(404, "Terminal introuvable")
        return spec

    # --- client : distributeur et annulation ---------------------------------------------------
    @app.post("/api/atm/balance")
    async def atm_balance(body: BalanceIn, user=Depends(deps.customer)):
        card = state.bank.owned_card(user.username, body.card_id)
        found = next(((m, t) for m, t in catalog.MERCHANTS if m.id == body.merchant_id), None)
        if found is None or catalog.TERMINAL_BY_ID[found[1]].kind != "atm":
            raise HTTPException(422, "La consultation de solde se fait à un distributeur")
        merchant, terminal_id = found
        spec = PaymentSpec(cert=terminal_id, terminal_id=terminal_id,
                           pan=state.wallet[card.card_id]["pan"], amount=0.0,
                           merchant_id=merchant.id, mcc=merchant.mcc, entry_mode=ENTRY_CHIP,
                           pin=body.pin, operation="balance")
        async with deps.lab_lock:
            trace = await run_payment(state, spec)
        return {"trace": trace, "balance": trace["result"]["balance"], "overview": deps.overview(user)}

    @app.post("/api/payments/reverse")
    async def reverse_payment(body: ReverseIn, user=Depends(deps.customer)):
        """Le commerçant annule le paiement a sa caisse : le terminal envoie un message 0400."""
        card = state.bank.owned_card(user.username, body.card_id)
        record = state.payx.find_original(card.card_id, body.stan)
        original = state.fleet.journal.get((record["terminal"], body.stan)) if record else None
        if record is None or original is None:
            raise HTTPException(404, "Paiement introuvable")
        merchant = state.bank.merchant(record["merchant"])
        spec = PaymentSpec(cert=record["terminal"], terminal_id=record["terminal"],
                           pan=state.wallet[card.card_id]["pan"], amount=record["amount"],
                           merchant_id=record["merchant"] or "", mcc=merchant.mcc if merchant else 0,
                           operation="reversal", original=original)
        async with deps.lab_lock:
            trace = await run_payment(state, spec)
        return {"trace": trace, "overview": deps.overview(user)}

    # --- analyste : certificats et cles ---------------------------------------------------------
    @app.get("/api/soc/pki")
    def pki_view(_=Depends(deps.analyst)):
        return state.payx.pki_view()

    @app.post("/api/soc/pki/{terminal_id}/revoke")
    def pki_revoke(terminal_id: str, body: RevokeIn, user=Depends(deps.analyst)):
        terminal_or_404(terminal_id)
        if body.reason not in REVOCATION_REASONS:
            raise HTTPException(422, "Motif de révocation inconnu")
        if state.payx.crl.is_revoked(terminal_id):
            raise HTTPException(409, "Ce certificat est déjà révoqué")
        state.payx.revoke(terminal_id, body.reason, user.username)
        return state.payx.pki_view()

    @app.post("/api/soc/pki/{terminal_id}/reissue")
    def pki_reissue(terminal_id: str, user=Depends(deps.analyst)):
        terminal_or_404(terminal_id)
        state.payx.reissue(terminal_id, user.username)
        return state.payx.pki_view()

    @app.post("/api/soc/terminals/{terminal_id}/rotate-keys")
    def rotate_keys(terminal_id: str, user=Depends(deps.analyst)):
        spec = terminal_or_404(terminal_id)
        if not spec.provisioned:
            raise HTTPException(409, "Ce terminal n'a pas encore reçu de clés : rien à renouveler")
        return state.payx.rotate_keys(terminal_id, user.username)
