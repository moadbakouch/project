"""Banque emettrice de demonstration : comptes, cartes, controles d'autorisation, releve,
notifications, virements avec code a usage unique.

Regles de securite cote banque :
- la base ne contient NI numero de carte en clair (jeton FF3-1 uniquement) NI code PIN
  (valeur de verification calculee dans le HSM avec la cle PVK) ;
- le PIN arrive chiffre sous ZPK ; 3 erreurs bloquent le PIN ;
- controles de carte pilotes par le client : gel, paiements en ligne, paiements a l'etranger ;
- sans PIN, un paiement en magasin est limite au plafond sans contact ;
- un virement important exige un code a usage unique lie au montant et au beneficiaire.
"""

from __future__ import annotations

import hmac
import secrets
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from typing import Callable
from zoneinfo import ZoneInfo

from secumon.common.fr import money
from secumon.fraud.features import Profile
from secumon.fraud.scorer import ScoreResult
from secumon.fraud.synthetic import Merchant, World
from secumon.gateway.server import AuthorizationRequest
from secumon.gateway.tokenization import PanTokenizer
from secumon.hsm import pinblock
from secumon.iso8583.messages import (
    RC_APPROVED, RC_EXCEEDS_LIMIT, RC_INCORRECT_PIN, RC_INSUFFICIENT_FUNDS,
    RC_PIN_TRIES_EXCEEDED, RC_RESTRICTED_CARD,
)

TZ = ZoneInfo("Africa/Casablanca")
PVK_LABEL = "PVK-SECUBANK"
RC_NOT_PERMITTED = "57"          # operation non autorisee pour ce porteur (controles de carte)
RC_PIN_REQUIRED = "65"           # authentification supplementaire requise (PIN)
CONTACTLESS_LIMIT = 600.0
MAX_PIN_TRIES = 3
OTP_THRESHOLD = 2000.0
OTP_TTL = timedelta(minutes=2)
OTP_MAX_TRIES = 3
HOME_COUNTRY = "Maroc"
SELF_FREEZE = "Vous avez bloqué cette carte"

RC_TEXT = {
    "00": "Accepté", "14": "Carte inconnue ou invalide", "30": "Erreur de format",
    "51": "Solde insuffisant", "54": "Carte expirée", "55": "Code PIN incorrect",
    "57": "Bloqué par les réglages de votre carte", "59": "Bloqué : fraude suspectée",
    "61": "Plafond journalier dépassé", "62": "Carte bloquée", "63": "Violation de sécurité",
    "65": "Code PIN requis pour ce montant", "1A": "Confirmation 3-D Secure requise", "75": "Code PIN verrouillé après 3 erreurs",
    "81": "Erreur de chiffrement du code PIN", "94": "Message en double", "96": "Erreur système",
}


def make_iban(account_number: str, bank: str = "011", city: str = "780") -> str:
    """IBAN marocain VALIDE (donnees de test) : MA + cle IBAN + RIB de 24 chiffres
    (banque 3, ville 3, compte 16, cle RIB 2). Les deux cles sont calculees (modulo 97)."""
    body = f"{bank}{city}{account_number:0>16}"
    rib = body + f"{97 - int(body) * 100 % 97:02d}"
    check = 98 - int(rib + "221000") % 97            # M = 22, A = 10
    iban = f"MA{check:02d}{rib}"
    return " ".join(iban[i:i + 4] for i in range(0, len(iban), 4))


def local_now() -> datetime:
    """Heure locale (naive) : c'est elle que voient les features `hour` et `day_of_week`."""
    return datetime.now(TZ).replace(tzinfo=None)


@dataclass
class Account:
    id: str
    user_id: str
    label: str
    iban: str
    balance: float
    kind: str = "current"       # current | savings


@dataclass
class BankCard:
    card_id: str
    user_id: str
    account_id: str
    token: str                  # PAN tokenise (FF3-1) : jamais le PAN en clair
    bin: str
    last4: str
    brand: str
    card_type: str
    expiry: str
    profile: Profile
    pvv: bytes                  # valeur de verification du PIN (calculee dans le HSM)
    daily_limit: float
    status: str = "active"      # active | frozen
    freeze_reason: str | None = None
    pin_tries: int = 0
    pin_locked: bool = False
    online_enabled: bool = True
    abroad_enabled: bool = True

    def public(self) -> dict:
        return {"id": self.card_id, "account": self.account_id, "brand": self.brand,
                "type": self.card_type, "last4": self.last4, "bin": self.bin,
                "masked": f"{self.bin[:4]} {self.bin[4:]}** **** {self.last4}",
                "expiry": self.expiry, "status": self.status, "freeze_reason": self.freeze_reason,
                "pin_locked": self.pin_locked, "pin_tries_left": MAX_PIN_TRIES - self.pin_tries,
                "online_enabled": self.online_enabled, "abroad_enabled": self.abroad_enabled,
                "daily_limit": self.daily_limit, "contactless_limit": CONTACTLESS_LIMIT}


@dataclass
class Challenge:
    id: str
    user_id: str
    code: str
    binding: str                # montant|compte source|compte destination
    payload: dict
    expires: datetime
    tries: int = 0


@dataclass
class Notification:
    id: str
    ts: str
    kind: str                   # review | fraud | card | pin | otp | info
    title: str
    body: str
    statement_id: str | None = None
    needs_answer: bool = False
    read: bool = False
    code: str | None = None     # code a usage unique (simule le SMS)

    def to_dict(self) -> dict:
        return asdict(self)


class BankError(Exception):
    def __init__(self, message: str, code: str = "bad_request"):
        super().__init__(message)
        self.code = code


class Bank:
    def __init__(self, hsm, tokenizer: PanTokenizer, world: World,
                 clock: Callable[[], datetime] = local_now):
        self.hsm, self.tokenizer, self.world, self.clock = hsm, tokenizer, world, clock
        try:
            self._pvk = hsm.mac_key(PVK_LABEL)
        except KeyError:
            self._pvk = hsm.generate_mac_key(PVK_LABEL)
        self.accounts: dict[str, Account] = {}
        self.cards: dict[str, BankCard] = {}
        self._by_token: dict[str, BankCard] = {}
        self.statements: dict[str, list[dict]] = {}       # compte -> lignes (ordre chronologique)
        self.notifications: dict[str, list[Notification]] = {}
        self.challenges: dict[str, Challenge] = {}
        self.names: dict[str, str] = {}
        self._n = 0
        self.on_dispute: Callable[[dict, bool], None] | None = None   # (ligne, c'etait moi)
        self.on_security: Callable[..., None] | None = None           # evenement de securite
        # Extensions lot A (bankapp/features_customer.py) : regles de carte et beneficiaires.
        self.customer_rules = None
        self.transfer_guard: Callable[..., None] | None = None

    def _id(self, prefix: str) -> str:
        self._n += 1
        return f"{prefix}-{self._n:06d}"

    # --- ouverture de compte / carte ------------------------------------------------------------
    def open_account(self, user_id: str, name: str, label: str, balance: float,
                     kind: str = "current") -> Account:
        number = len(self.accounts) + 1
        account = Account(f"ACC-{number:04d}", user_id, label,
                          make_iban(f"{secrets.randbelow(10**10):010d}{number:06d}"), balance, kind)
        self.accounts[account.id] = account
        self.statements[account.id] = []
        self.names[user_id] = name
        self.notifications.setdefault(user_id, [])
        return account

    def _pvv(self, token: str, pin: str) -> bytes:
        return self._pvk.cmac(f"{token}|{pin}".encode())[:8]

    def issue_card(self, account: Account, pan: str, pin: str, profile: Profile,
                   expiry: str) -> BankCard:
        """Le PAN et le PIN ne sont lus qu'ici, a l'emission : seuls le jeton et la valeur de
        verification sont conserves."""
        token = self.tokenizer.tokenize(pan)
        card = BankCard(
            card_id=f"CARD-{len(self.cards) + 1:04d}", user_id=account.user_id,
            account_id=account.id, token=token, bin=pan[:6], last4=pan[-4:],
            brand=profile.card_brand, card_type=profile.card_type, expiry=expiry, profile=profile,
            pvv=self._pvv(token, pin), daily_limit=20_000.0)
        self.cards[card.card_id] = card
        self._by_token[token] = card
        return card

    # --- annuaire utilise par le pipeline d'autorisation ---------------------------------------
    def card_for_token(self, token: str | None) -> BankCard | None:
        card = self._by_token.get(token) if token else None
        if card is None and self.customer_rules is not None:
            card = self.customer_rules.card_for_virtual(token)      # carte virtuelle -> carte reelle
        return card

    def merchant(self, merchant_id: str | None) -> Merchant | None:
        return self.world.merchants.get(merchant_id) if merchant_id else None

    # --- autorisation (role de la banque emettrice) ----------------------------------------------
    def authorize(self, card: BankCard, request: AuthorizationRequest,
                  score: ScoreResult) -> tuple[str, dict]:
        merchant = self.merchant(request.merchant_id)
        online = bool(merchant and merchant.online)
        abroad = bool(merchant and not online and merchant.country != HOME_COUNTRY)

        if card.status != "active":
            return RC_RESTRICTED_CARD, {"issuer": "carte bloquée"}
        if online and not card.online_enabled:
            return RC_NOT_PERMITTED, {"issuer": "paiements en ligne désactivés par le porteur"}
        rules = self.customer_rules     # carte virtuelle, categories, pays, 3-D Secure, voyage
        refusal = rules.check(card, request, merchant, online, abroad) if rules else None
        if refusal:
            return refusal
        travelling = bool(rules and abroad and rules.travelling(card.user_id, merchant.country))
        if abroad and not card.abroad_enabled and not travelling:
            return RC_NOT_PERMITTED, {"issuer": "paiements à l'étranger désactivés par le porteur"}

        if request.pin_block is not None:
            if card.pin_locked:
                return RC_PIN_TRIES_EXCEEDED, {"issuer": "code PIN verrouillé"}
            if not self._pin_ok(card, request.pin_block):
                card.pin_tries += 1
                if card.pin_tries >= MAX_PIN_TRIES:
                    card.pin_locked = True
                    return RC_PIN_TRIES_EXCEEDED, {"issuer": "code PIN verrouillé après 3 erreurs"}
                return RC_INCORRECT_PIN, {"issuer": f"code PIN incorrect ({card.pin_tries}/{MAX_PIN_TRIES})"}
            card.pin_tries = 0
        elif not online and request.amount > CONTACTLESS_LIMIT:
            return RC_PIN_REQUIRED, {"issuer": "code PIN requis au-delà du plafond sans contact"}

        if request.amount > 0 and self.spent_today(card) + request.amount > card.daily_limit:
            return RC_EXCEEDS_LIMIT, {"issuer": "plafond journalier de la carte dépassé"}
        account = self.accounts[card.account_id]
        if request.amount > account.balance:
            return RC_INSUFFICIENT_FUNDS, {"issuer": "solde insuffisant"}
        account.balance = round(account.balance - request.amount, 2)
        return RC_APPROVED, {"issuer": "accepté"}

    def _pin_ok(self, card: BankCard, zone_pin_block: bytes) -> bool:
        """Dechiffre le PIN block (ZPK, dans le HSM) et compare la valeur de verification.
        Dans un vrai HSM cette comparaison se fait a l'interieur : le PIN n'en sort jamais."""
        try:
            pan = self.tokenizer.detokenize(card.token)
            pin = pinblock.decode(zone_pin_block, pan, self.hsm.zone_pin_key())
        except (pinblock.PinBlockError, ValueError):
            return False
        return hmac.compare_digest(self._pvv(card.token, pin), card.pvv)

    def spent_today(self, card: BankCard) -> float:
        today = self.clock().date().isoformat()
        return sum(-line["amount"] for line in self.statements[card.account_id]
                   if line.get("card") == card.card_id and line["status"] == "approved"
                   and not line.get("reversed")              # paiement annule (message 0400)
                   and line["amount"] < 0 and line["ts"][:10] == today)

    # --- releve : alimente par le journal d'evenements de la passerelle ---------------------------
    def on_event(self, event: dict) -> None:
        if event.get("type") != "transaction":
            return
        card = self.cards.get(event.get("card") or "")
        if card is None:
            return
        approved = event.get("response_code") == RC_APPROVED
        decision = event.get("decision")
        merchant = self.merchant(event.get("merchant"))
        line = self._line(
            card, self.clock(), merchant, event.get("merchant_name") or event.get("merchant"),
            float(event.get("amount") or 0), approved, event.get("response_code"),
            event.get("channel"), decision=decision, seq=event.get("seq"),
            reasons=list(event.get("reasons") or []), terminal=event.get("terminal"))
        if decision == "DECLINE":
            self.notify(card.user_id, "fraud", "Paiement bloqué",
                        f"Nous avons bloqué {money(line['amount_abs'])} MAD chez {line['title']} : ce paiement "
                        "ressemblait à une fraude. Votre argent n'a pas bougé.", line["id"])
        elif decision == "REVIEW" and approved:
            line["review"] = "pending"
            self.notify(card.user_id, "review", "Avez-vous fait ce paiement ?",
                        f"{money(line['amount_abs'])} MAD chez {line['title']} : ce paiement semble inhabituel. "
                        "Merci de confirmer que c'était bien vous.", line["id"], needs_answer=True)
        elif event.get("response_code") == RC_PIN_TRIES_EXCEEDED:
            self.notify(card.user_id, "pin", "Code PIN verrouillé",
                        "3 codes PIN incorrects sur votre carte. Si ce n'était pas vous, bloquez votre "
                        "carte. Sinon, déverrouillez le code depuis l'écran Carte.",
                        line["id"])

    def _line(self, card: BankCard, ts: datetime, merchant: Merchant | None, title: str,
              amount: float, approved: bool, rc: str, channel: str | None, *, decision=None,
              seq=None, reasons=None, terminal=None) -> dict:
        place = "En ligne" if (merchant and merchant.online) or channel == "online" else (
            f"{merchant.city}, {merchant.country}" if merchant else "")
        line = {
            "id": self._id("TX"), "seq": seq, "ts": ts.isoformat(timespec="seconds"),
            "kind": "card", "title": title or "Paiement par carte", "place": place,
            "amount": round(-amount, 2) if approved else 0.0, "amount_abs": round(abs(amount), 2),
            "status": "approved" if approved else "declined", "rc": rc,
            "reason": RC_TEXT.get(rc, f"Refusé (code {rc})"), "decision": decision,
            "reasons": reasons or [], "review": None, "card": card.card_id,
            "last4": card.last4, "channel": channel, "mcc": merchant.mcc if merchant else None,
            "terminal": terminal,
        }
        self.statements[card.account_id].append(line)
        return line

    def import_history(self, card: BankCard, ts: datetime, merchant: Merchant, amount: float,
                       channel: str) -> None:
        """Historique d'avant la demonstration (pas de passage par la passerelle)."""
        self._line(card, ts, merchant, merchant.name, amount, True, RC_APPROVED, channel)

    def statement(self, account_id: str, limit: int = 60) -> list[dict]:
        return list(reversed(self.statements[account_id][-limit:]))

    def find_line(self, user_id: str, line_id: str) -> tuple[Account, dict] | None:
        for account in self.accounts.values():
            if account.user_id != user_id:
                continue
            for line in self.statements[account.id]:
                if line["id"] == line_id:
                    return account, line
        return None

    # --- notifications -----------------------------------------------------------------------------
    def notify(self, user_id: str, kind: str, title: str, body: str,
               statement_id: str | None = None, needs_answer: bool = False,
               code: str | None = None) -> Notification:
        note = Notification(self._id("NT"), self.clock().isoformat(timespec="seconds"), kind,
                            title, body, statement_id, needs_answer, code=code)
        self.notifications.setdefault(user_id, []).append(note)
        return note

    def notify_card_owner(self, card_id: str, title: str, body: str) -> None:
        card = self.cards.get(card_id)
        if card is None:
            return
        # La banque vient peut-etre de prevenir le client pour le meme incident (code PIN
        # verrouille) : une seule notification suffit.
        notes = self.notifications.get(card.user_id) or []
        if notes and notes[-1].kind == "pin" and not notes[-1].read:
            return
        self.notify(card.user_id, "card", title, body)

    # --- "c'etait bien vous ?" -----------------------------------------------------------------------
    def answer_review(self, user_id: str, line_id: str, mine: bool) -> dict:
        found = self.find_line(user_id, line_id)
        if not found or found[1].get("review") != "pending":
            raise BankError("Rien à confirmer pour ce paiement", "not_found")
        account, line = found
        for note in self.notifications[user_id]:
            if note.statement_id == line_id:
                note.needs_answer, note.read = False, True
        if mine:
            line["review"] = "confirmed"
        else:
            line["review"] = "disputed"
            account.balance = round(account.balance + line["amount_abs"], 2)
            self.statements[account.id].append({
                "id": self._id("TX"), "seq": None, "ts": self.clock().isoformat(timespec="seconds"),
                "kind": "refund", "title": f"Remboursement : paiement contesté chez {line['title']}",
                "place": "", "amount": line["amount_abs"], "amount_abs": line["amount_abs"],
                "status": "approved", "rc": "00", "reason": "Remboursé", "decision": None,
                "reasons": [], "review": None, "card": line["card"], "last4": line["last4"],
                "channel": None, "mcc": None, "terminal": None})
            self.freeze(line["card"], "Vous avez signalé un paiement que vous n'avez pas fait")
        if self.on_dispute:
            self.on_dispute(line, mine)
        return line

    # --- controles de carte -----------------------------------------------------------------------------
    def owned_card(self, user_id: str, card_id: str) -> BankCard:
        card = self.cards.get(card_id)
        if card is None or card.user_id != user_id:
            raise BankError("Carte introuvable", "not_found")   # meme message : pas d'enumeration
        return card

    def freeze(self, card_id: str, reason: str) -> bool:
        card = self.cards.get(card_id)
        if card is None or card.status == "frozen":
            return False
        card.status, card.freeze_reason = "frozen", reason
        self.notify(card.user_id, "card", "Carte bloquée",
                    f"Votre carte se terminant par {card.last4} est bloquée : {reason}. "
                    "Débloquez-la depuis l'écran Carte quand vous êtes sûr qu'il n'y a plus de risque.")
        return True

    def unfreeze(self, card: BankCard) -> None:
        card.status, card.freeze_reason = "active", None

    def set_controls(self, card: BankCard, online: bool | None, abroad: bool | None,
                     daily_limit: float | None) -> None:
        if online is not None:
            card.online_enabled = online
        if abroad is not None:
            card.abroad_enabled = abroad
        if daily_limit is not None:
            if not 100 <= daily_limit <= 50_000:
                raise BankError("Le plafond journalier doit être compris entre 100 et 50 000 MAD")
            card.daily_limit = float(daily_limit)

    def change_pin(self, card: BankCard, current: str, new: str) -> None:
        if card.pin_locked:
            raise BankError("Le code PIN est verrouillé. Déverrouillez-le d'abord.", "pin_locked")
        if not (new.isdigit() and 4 <= len(new) <= 6):
            raise BankError("Le nouveau code PIN doit contenir de 4 à 6 chiffres")
        if len(set(new)) == 1 or new in ("1234", "0000", "4321", "123456"):
            raise BankError("Ce code PIN est trop facile à deviner")
        if not hmac.compare_digest(self._pvv(card.token, current), card.pvv):
            card.pin_tries += 1
            if card.pin_tries >= MAX_PIN_TRIES:
                card.pin_locked = True
            raise BankError("Le code PIN actuel est incorrect", "wrong_pin")
        card.pvv, card.pin_tries = self._pvv(card.token, new), 0

    def unlock_pin(self, card: BankCard) -> None:
        card.pin_locked, card.pin_tries = False, 0

    # --- virements avec code a usage unique ----------------------------------------------------------------
    def start_transfer(self, user_id: str, source_id: str, target_id: str, amount: float,
                       label: str) -> dict:
        source, target = self.accounts.get(source_id), self.accounts.get(target_id)
        if source is None or source.user_id != user_id or target is None or source is target:
            raise BankError("Compte introuvable", "not_found")
        if not 1 <= amount <= 100_000 or round(amount, 2) != amount:
            raise BankError("Le montant doit être compris entre 1 et 100 000 MAD")
        if amount > source.balance:
            raise BankError("Solde insuffisant", "insufficient_funds")
        if self.transfer_guard:
            self.transfer_guard(user_id, source, target, amount)
        payload = {"source": source.id, "target": target.id, "amount": amount,
                   "label": label.strip()[:60] or "Virement"}
        own = target.user_id == user_id
        if own or amount < OTP_THRESHOLD:
            return {"status": "done", "line": self._execute_transfer(payload)}
        code = f"{secrets.randbelow(1_000_000):06d}"
        challenge = Challenge(self._id("OTP"), user_id, code,
                              f"{amount:.2f}|{source.id}|{target.id}", payload,
                              self.clock() + OTP_TTL)
        self.challenges[challenge.id] = challenge
        self.notify(user_id, "otp", "Code de confirmation",
                    f"Code {code} pour envoyer {money(amount)} MAD à {self.names[target.user_id]}. "
                    "Valable 2 minutes. Ne le communiquez jamais.", code=code)
        return {"status": "otp_required", "challenge": challenge.id,
                "expires_in": int(OTP_TTL.total_seconds())}

    def confirm_transfer(self, user_id: str, challenge_id: str, code: str) -> dict:
        challenge = self.challenges.get(challenge_id)
        if challenge is None or challenge.user_id != user_id:
            raise BankError("Confirmation expirée. Recommencez le virement.", "expired")
        if self.clock() > challenge.expires:
            del self.challenges[challenge_id]
            raise BankError("Confirmation expirée. Recommencez le virement.", "expired")
        if not hmac.compare_digest(code.strip(), challenge.code):
            challenge.tries += 1
            if self.on_security:
                self.on_security(reason="OTP_FAILED", user=user_id,
                                 detail=f"code incorrect {challenge.tries}/{OTP_MAX_TRIES}")
            if challenge.tries >= OTP_MAX_TRIES:
                del self.challenges[challenge_id]
                raise BankError("Trop de codes incorrects. Le virement a été annulé.", "cancelled")
            left = OTP_MAX_TRIES - challenge.tries
            raise BankError(f"Code incorrect ({left} essai{'s' if left > 1 else ''} restant{'s' if left > 1 else ''})",
                            "wrong_code")
        del self.challenges[challenge_id]      # usage unique
        source = self.accounts[challenge.payload["source"]]
        if challenge.payload["amount"] > source.balance:
            raise BankError("Solde insuffisant", "insufficient_funds")
        return {"status": "done", "line": self._execute_transfer(challenge.payload)}

    def _execute_transfer(self, payload: dict) -> dict:
        source, target = self.accounts[payload["source"]], self.accounts[payload["target"]]
        amount, now = payload["amount"], self.clock().isoformat(timespec="seconds")
        source.balance = round(source.balance - amount, 2)
        target.balance = round(target.balance + amount, 2)

        def line(account: Account, signed: float, title: str) -> dict:
            entry = {"id": self._id("TX"), "seq": None, "ts": now, "kind": "transfer",
                     "title": title, "place": payload["label"], "amount": round(signed, 2),
                     "amount_abs": amount, "status": "approved", "rc": "00",
                     "reason": "Virement", "decision": None, "reasons": [], "review": None,
                     "card": None, "last4": None, "channel": None, "mcc": None, "terminal": None}
            self.statements[account.id].append(entry)
            return entry

        same_owner = source.user_id == target.user_id
        out = line(source, -amount, f"Virement vers {target.label if same_owner else self.names[target.user_id]}")
        line(target, amount, f"Virement de {source.label if same_owner else self.names[source.user_id]}")
        return out
