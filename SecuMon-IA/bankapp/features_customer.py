"""Lot A (PLAN.md) : banque client.

 1. connexion a deux facteurs (TOTP RFC 6238, codes de secours) ;
 2. appareils de confiance (notification, liste, revocation des sessions) ;
 3. cartes virtuelles a usage unique (paiement en ligne) ;
 4. 3-D Secure (confirmation dans l'application, exigee par la banque emettrice) ;
 5. controles de carte par categorie de commerce et par pays ;
 6. beneficiaires (IBAN verifie, delai de securite) ;
 7. virements programmes et permanents ;
 8. releve PDF et export CSV ;
 9. avis de voyage ;
10. suivi des contestations.

attach(state) cree un etat neuf (appele a chaque reset) ; register(app, state, deps) ajoute les
routes. Les controles 3, 4, 5 et 9 sont appliques par la banque emettrice pendant l'autorisation
(Bank.authorize -> CustomerFeatures.check) : ils valent donc aussi pour une attaque qui parle
directement a la passerelle, pas seulement pour l'application.
"""

from __future__ import annotations

import base64
import csv
import hashlib
import hmac
import io
import re
import secrets
import struct
from dataclasses import asdict, dataclass, field
from datetime import date, datetime, timedelta
from typing import Literal

from fastapi import Depends, Header, HTTPException, Response
from pydantic import BaseModel, Field

from bankapp import catalog
from bankapp.auth import AuthError, User
from bankapp.bank import HOME_COUNTRY, OTP_MAX_TRIES, OTP_THRESHOLD, OTP_TTL, Account, BankError
from secumon.common.fr import money
from secumon.fraud.synthetic import CITIES, MCCS
from secumon.iso8583.messages import RC_EXCEEDS_LIMIT, luhn_complete

RC_NOT_PERMITTED = "57"
RC_EXPIRED = "54"
RC_SCA_REQUIRED = "1A"            # authentification forte du porteur requise (3-D Secure)

TOTP_STEP, TOTP_DIGITS = 30, 6
LOGIN_CHALLENGE_SECONDS = 180
BACKUP_CODES = 8
DEVICE_RE = re.compile(r"^[A-Za-z0-9-]{8,64}$")

VIRTUAL_TTL = timedelta(hours=24)
THREEDS_THRESHOLD = 500.0
THREEDS_TTL = timedelta(minutes=2)
THREEDS_MERCHANTS = {"SB-WEB-SOUK", "SB-WEB-STREAM", "SB-WEB-TELCO"}   # commercants enroles

BENEFICIARY_DELAY = timedelta(hours=24)
BENEFICIARY_DELAY_LIMIT = 500.0
MAX_TRAVEL_DAYS = 90
FREQUENCIES = {"once": "une fois", "weekly": "chaque semaine", "monthly": "chaque mois"}


# --- TOTP (RFC 6238) --------------------------------------------------------------------------------
def totp(secret: bytes, step: int, digits: int = TOTP_DIGITS) -> str:
    """Code a usage unique base sur le temps : HMAC-SHA1 du numero de periode, troncature dynamique."""
    digest = hmac.new(secret, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 10 ** digits:0{digits}d}"


def iban_valid(iban: str) -> bool:
    """Controle ISO 13616 (modulo 97), tous pays."""
    compact = iban.replace(" ", "").upper()
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}", compact):
        return False
    moved = compact[4:] + compact[:4]
    return int("".join(str(int(c, 36)) for c in moved)) % 97 == 1


def format_iban(iban: str) -> str:
    compact = iban.replace(" ", "").upper()
    return " ".join(compact[i:i + 4] for i in range(0, len(compact), 4))


def add_month(day: date) -> date:
    year, month = (day.year + 1, 1) if day.month == 12 else (day.year, day.month + 1)
    for d in (day.day, 30, 29, 28):
        try:
            return date(year, month, d)
        except ValueError:
            continue
    raise ValueError("date invalide")


@dataclass
class VirtualCard:
    id: str
    user_id: str
    card_id: str
    token: str
    last4: str
    limit: float
    created: str
    expires: datetime
    status: str = "active"          # active | used | cancelled | expired
    used_at: str | None = None
    used_for: str | None = None


@dataclass
class Beneficiary:
    id: str
    name: str
    iban: str
    account_id: str
    added: datetime
    external: bool


@dataclass
class Scheduled:
    id: str
    user_id: str
    source: str
    target: str
    target_name: str
    amount: float
    label: str
    frequency: str
    next_date: date | None
    status: str = "active"          # active | done | cancelled
    history: list = field(default_factory=list)


class CustomerFeatures:
    def __init__(self, state):
        self.state, self.bank, self.auth = state, state.bank, state.auth
        self._n = 0
        # 1-2 : deuxieme facteur et appareils
        self.twofa: dict[str, dict] = {}
        self.login_challenges: dict[str, dict] = {}
        self.devices: dict[str, dict[str, dict]] = {}
        self.revoked: dict[tuple[str, str], int] = {}
        # 3-4 : cartes virtuelles et 3-D Secure
        self.virtual: dict[str, VirtualCard] = {}
        self._virtual_by_token: dict[str, VirtualCard] = {}
        self.threeds: dict[str, dict] = {}
        # 5, 9 : regles de carte et voyages
        self.rules: dict[str, dict] = {}
        self.travel: dict[str, list[dict]] = {}
        # 6-7 : beneficiaires et virements programmes
        self.beneficiaries_of: dict[str, list[Beneficiary]] = {}
        self.scheduled: dict[str, Scheduled] = {}
        self.otp: dict[str, dict] = {}
        # 10 : contestations
        self.disputes: dict[str, dict] = {}
        self._seed_beneficiaries()

    def _id(self, prefix: str) -> str:
        self._n += 1
        return f"{prefix}-{self._n:05d}"

    def now(self) -> datetime:
        return self.bank.clock()

    def _stamp(self) -> str:
        return self.now().isoformat(timespec="seconds")

    # === 1. deuxieme facteur =====================================================================
    def twofa_public(self, username: str) -> dict:
        entry = self.twofa.get(username)
        return {"enabled": bool(entry and entry["enabled"]),
                "backup_left": len(entry["backup"]) if entry and entry["enabled"] else 0}

    def twofa_setup(self, user: User) -> dict:
        if self.twofa.get(user.username, {}).get("enabled"):
            raise BankError("La double authentification est déjà activée")
        secret = secrets.token_bytes(20)
        self.twofa[user.username] = {"secret": secret, "enabled": False, "last_step": 0, "backup": set()}
        key = base64.b32encode(secret).decode()
        return {"secret": key, "digits": TOTP_DIGITS, "period": TOTP_STEP,
                "uri": f"otpauth://totp/SecuBank:{user.username}?secret={key}&issuer=SecuBank"}

    def _code_ok(self, username: str, code: str) -> bool:
        """Accepte la periode courante et ses voisines (horloges decalees), jamais deux fois le
        meme code : une periode deja utilisee est refusee (anti-rejeu)."""
        entry = self.twofa.get(username)
        if not entry:
            return False
        current = int(self.auth.clock()) // TOTP_STEP
        for step in (current - 1, current, current + 1):
            if step > entry["last_step"] and hmac.compare_digest(totp(entry["secret"], step), code):
                entry["last_step"] = step
                return True
        return False

    def twofa_enable(self, user: User, code: str) -> dict:
        entry = self.twofa.get(user.username)
        if not entry or entry["enabled"]:
            raise BankError("Commencez par générer une clé")
        if not self._code_ok(user.username, code):
            raise BankError("Code incorrect", "wrong_code")
        codes = [f"{secrets.randbelow(10 ** 8):08d}" for _ in range(BACKUP_CODES)]
        entry["enabled"] = True
        entry["backup"] = {hashlib.sha256(c.encode()).hexdigest() for c in codes}
        self.bank.notify(user.username, "info", "Double authentification activée",
                         "Un code à 6 chiffres sera demandé à chaque connexion depuis un appareil "
                         "qui n'est pas de confiance.")
        return {"backup_codes": codes}

    def twofa_disable(self, user: User) -> None:
        self.twofa.pop(user.username, None)
        for device in self.devices.get(user.username, {}).values():
            device["trusted"] = False
        self.bank.notify(user.username, "info", "Double authentification désactivée",
                         "Si ce n'était pas vous, changez votre mot de passe et contactez la banque.")

    def finish_login(self, user: User, device_id: str | None, user_agent: str | None) -> dict:
        """Apres un mot de passe correct : session directe, ou defi du deuxieme facteur."""
        device_id = device_id if device_id and DEVICE_RE.match(device_id) else None
        entry = self.twofa.get(user.username)
        known = self.devices.get(user.username, {}).get(device_id or "")
        if entry and entry["enabled"] and not (known and known["trusted"]):
            challenge = secrets.token_urlsafe(18)
            self.login_challenges[challenge] = {
                "user": user.username, "device": device_id, "agent": user_agent, "tries": 0,
                "expires": self.auth.clock() + LOGIN_CHALLENGE_SECONDS}
            return {"status": "2fa_required", "challenge": challenge,
                    "expires_in": LOGIN_CHALLENGE_SECONDS}
        return self._session(user, device_id, user_agent, trust=None)

    def finish_second_factor(self, challenge_id: str, code: str, trust: bool) -> dict:
        challenge = self.login_challenges.get(challenge_id)
        if challenge is None or challenge["expires"] < self.auth.clock():
            self.login_challenges.pop(challenge_id, None)
            raise AuthError("Connexion expirée. Recommencez.")
        username = challenge["user"]
        entry, digest = self.twofa.get(username), hashlib.sha256(code.encode()).hexdigest()
        if entry and len(code) == 8 and digest in entry["backup"]:
            entry["backup"].discard(digest)             # code de secours : une seule fois
        elif not self._code_ok(username, code):
            challenge["tries"] += 1
            self.auth._fail(username, self.auth.clock())    # compte dans le verrouillage du compte
            if challenge["tries"] >= 3:
                del self.login_challenges[challenge_id]
                raise AuthError("Trop de codes incorrects. Recommencez la connexion.")
            raise AuthError("Code incorrect.")
        del self.login_challenges[challenge_id]
        user = self.auth.user(username)
        return self._session(user, challenge["device"], challenge["agent"], trust=trust)

    # === 2. appareils ============================================================================
    def _session(self, user: User, device_id: str | None, user_agent: str | None,
                 trust: bool | None) -> dict:
        if device_id and user.role == "customer":
            devices = self.devices.setdefault(user.username, {})
            device = devices.get(device_id)
            if device is None:
                device = devices[device_id] = {
                    "id": device_id, "label": describe_agent(user_agent), "first_seen": self._stamp(),
                    "last_seen": self._stamp(), "trusted": False}
                if len(devices) > 1:        # le tout premier appareil n'est pas une surprise
                    self.bank.notify(user.username, "info", "Connexion depuis un nouvel appareil",
                                     f"{device['label']}, le {self.now():%d/%m/%Y à %H:%M}. Si ce n'était "
                                     "pas vous, retirez cet appareil dans Sécurité et changez votre "
                                     "mot de passe.")
                    self.state.security_event(reason="NEW_DEVICE", user=user.username,
                                              detail=f"nouvel appareil : {device['label']}")
            device["last_seen"] = self._stamp()
            if trust is not None:
                device["trusted"] = bool(trust)
        token = self.auth.issue(user, device=device_id)
        return {"token": token, "user": {"username": user.username, "name": user.name,
                                         "role": user.role}}

    def session_ok(self, claims: dict) -> bool:
        """Appele par AuthService.verify : une session ouverte avant la revocation de son
        appareil est fermee."""
        revoked_at = self.revoked.get((claims.get("sub"), claims.get("did") or ""))
        return revoked_at is None or claims.get("iat", 0) > revoked_at

    def revoke_device(self, username: str, device_id: str) -> None:
        if self.devices.get(username, {}).pop(device_id, None) is None:
            raise BankError("Appareil introuvable", "not_found")
        self.revoked[(username, device_id)] = int(self.auth.clock())

    # === 3. cartes virtuelles ====================================================================
    def create_virtual(self, user: User, card, limit: float) -> dict:
        if card.status != "active":
            raise BankError("Débloquez d'abord votre carte")
        active = [v for v in self.virtual.values() if v.card_id == card.card_id and v.status == "active"]
        if len(active) >= 3:
            raise BankError("Trois cartes virtuelles actives au maximum")
        pan = luhn_complete(card.bin + f"{secrets.randbelow(10 ** 9):09d}")
        vid = self._id("VC")
        virtual = VirtualCard(vid, user.username, card.card_id, self.bank.tokenizer.tokenize(pan),
                              pan[-4:], round(float(limit), 2), self._stamp(), self.now() + VIRTUAL_TTL)
        self.virtual[vid] = virtual
        self._virtual_by_token[virtual.token] = virtual
        # Le numero complet vit dans le portefeuille du client (son telephone), pas a la banque.
        self.state.wallet[vid] = {"pan": pan, "pin": None}
        return self.virtual_public(virtual)

    def virtual_public(self, virtual: VirtualCard) -> dict:
        self._expire(virtual)
        pan = self.state.wallet.get(virtual.id, {}).get("pan") if virtual.status == "active" else None
        return {"id": virtual.id, "card": virtual.card_id, "last4": virtual.last4, "limit": virtual.limit,
                "status": virtual.status, "created": virtual.created,
                "expires": virtual.expires.isoformat(timespec="seconds"),
                "number": " ".join(pan[i:i + 4] for i in range(0, len(pan), 4)) if pan else None,
                "used_at": virtual.used_at, "used_for": virtual.used_for}

    def _expire(self, virtual: VirtualCard) -> None:
        if virtual.status == "active" and self.now() > virtual.expires:
            virtual.status = "expired"
            self.state.wallet.pop(virtual.id, None)

    def owned_virtual(self, username: str, vid: str) -> VirtualCard:
        virtual = self.virtual.get(vid)
        if virtual is None or virtual.user_id != username:
            raise BankError("Carte virtuelle introuvable", "not_found")
        return virtual

    def cancel_virtual(self, username: str, vid: str) -> dict:
        virtual = self.owned_virtual(username, vid)
        if virtual.status == "active":
            virtual.status = "cancelled"
            self.state.wallet.pop(vid, None)
        return self.virtual_public(virtual)

    def card_for_virtual(self, token: str | None):
        virtual = self._virtual_by_token.get(token or "")
        return self.bank.cards.get(virtual.card_id) if virtual else None

    def pan_for_payment(self, user: User, card, virtual_id: str | None) -> str:
        if not virtual_id:
            return self.state.wallet[card.card_id]["pan"]
        virtual = self.owned_virtual(user.username, virtual_id)
        self._expire(virtual)
        if virtual.card_id != card.card_id or virtual.status != "active":
            raise BankError("Cette carte virtuelle n'est plus utilisable")
        return self.state.wallet[virtual.id]["pan"]

    # === 4. 3-D Secure ===========================================================================
    def threeds_needed(self, merchant, amount: float) -> bool:
        return bool(merchant and merchant.online and merchant.id in THREEDS_MERCHANTS
                    and amount >= THREEDS_THRESHOLD)

    def before_pay(self, user: User, card, merchant, amount: float, threeds_id: str | None):
        """Cote application : ouvre le defi 3-D Secure, ou verifie qu'il a ete approuve."""
        if not self.threeds_needed(merchant, amount):
            return None
        if threeds_id:
            challenge = self.threeds.get(threeds_id)
            self._expire_threeds(challenge)
            if (challenge is None or challenge["user"] != user.username
                    or (challenge["card"], challenge["merchant"], challenge["amount"])
                    != (card.card_id, merchant.id, round(amount, 2))):
                raise BankError("Confirmation 3-D Secure introuvable", "not_found")
            if challenge["status"] != "approved":
                text = {"pending": "Confirmez d'abord le paiement", "refused": "Vous avez refusé ce paiement",
                        "expired": "Confirmation expirée. Recommencez le paiement.",
                        "used": "Cette confirmation a déjà servi"}[challenge["status"]]
                raise BankError(text, f"3ds_{challenge['status']}")
            return None
        cid = self._id("3DS")
        self.threeds[cid] = {
            "id": cid, "user": user.username, "card": card.card_id, "last4": card.last4,
            "merchant": merchant.id, "merchant_name": merchant.name, "amount": round(amount, 2),
            "status": "pending", "created": self._stamp(), "expires": self.now() + THREEDS_TTL}
        self.bank.notify(user.username, "3ds", "Confirmez votre paiement en ligne",
                         f"{money(amount)} MAD chez {merchant.name}. Si vous n'êtes pas à l'origine de "
                         "ce paiement, refusez-le.")
        return {"status": "3ds_required", "challenge": self.threeds_public(self.threeds[cid])}

    def _expire_threeds(self, challenge: dict | None) -> None:
        if challenge and challenge["status"] in ("pending", "approved") and self.now() > challenge["expires"]:
            challenge["status"] = "expired"

    def threeds_public(self, challenge: dict) -> dict:
        self._expire_threeds(challenge)
        left = max(0, int((challenge["expires"] - self.now()).total_seconds()))
        return {**{k: challenge[k] for k in ("id", "card", "last4", "merchant", "merchant_name",
                                             "amount", "status", "created")}, "expires_in": left}

    def answer_threeds(self, username: str, cid: str, approve: bool) -> dict:
        challenge = self.threeds.get(cid)
        if challenge is None or challenge["user"] != username:
            raise BankError("Confirmation introuvable", "not_found")
        self._expire_threeds(challenge)
        if challenge["status"] != "pending":
            raise BankError("Cette demande n'attend plus de réponse", f"3ds_{challenge['status']}")
        challenge["status"] = "approved" if approve else "refused"
        if not approve:
            self.state.security_event(reason="3DS_REFUSED", user=username,
                                      detail=f"paiement en ligne refusé par le porteur : "
                                             f"{challenge['merchant_name']}")
        return self.threeds_public(challenge)

    def _consume_threeds(self, card_id: str, merchant_id: str, amount: float) -> bool:
        for challenge in self.threeds.values():
            self._expire_threeds(challenge)
            if (challenge["status"] == "approved" and challenge["card"] == card_id
                    and challenge["merchant"] == merchant_id and challenge["amount"] == round(amount, 2)):
                challenge["status"] = "used"            # une authentification = un paiement
                return True
        return False

    # === 5 + 9. regles de carte, avis de voyage ==================================================
    def card_rules(self, card_id: str) -> dict:
        return self.rules.setdefault(card_id, {"mccs": set(), "countries": set()})

    def rules_public(self, card) -> dict:
        rules = self.card_rules(card.card_id)
        countries = sorted({c for c, _, _ in CITIES.values() if c != HOME_COUNTRY})
        return {"categories": [{"mcc": mcc, "label": label[0], "blocked": mcc in rules["mccs"]}
                               for mcc, label in sorted(MCCS.items(), key=lambda kv: kv[1][0])],
                "countries": [{"name": c, "blocked": c in rules["countries"]} for c in countries]}

    def set_rules(self, card, mccs: list[int], countries: list[str]) -> dict:
        known = {c for c, _, _ in CITIES.values() if c != HOME_COUNTRY}
        if any(m not in MCCS for m in mccs) or any(c not in known for c in countries):
            raise BankError("Catégorie ou pays inconnu")
        self.rules[card.card_id] = {"mccs": set(mccs), "countries": set(countries)}
        return self.rules_public(card)

    def travelling(self, user_id: str, country: str | None, when: datetime | None = None) -> bool:
        day = (when or self.now()).date()
        return any(n["country"] == country and n["start"] <= day <= n["end"]
                   for n in self.travel.get(user_id, []))

    def add_travel(self, username: str, country: str, start: date, end: date) -> dict:
        today = self.now().date()
        if country not in {c for c, _, _ in CITIES.values() if c != HOME_COUNTRY}:
            raise BankError("Pays inconnu")
        if end < start or end < today:
            raise BankError("Les dates du voyage ne sont pas valides")
        if (end - start).days > MAX_TRAVEL_DAYS:
            raise BankError(f"Un avis de voyage couvre {MAX_TRAVEL_DAYS} jours au maximum")
        notice = {"id": self._id("TRV"), "country": country, "start": start, "end": end}
        self.travel.setdefault(username, []).append(notice)
        return notice

    def travel_public(self, username: str) -> list[dict]:
        today = self.now().date()
        self.travel[username] = [n for n in self.travel.get(username, []) if n["end"] >= today]
        return [{"id": n["id"], "country": n["country"], "start": n["start"].isoformat(),
                 "end": n["end"].isoformat(), "active": n["start"] <= today <= n["end"]}
                for n in self.travel[username]]

    # --- controle applique par la banque emettrice pendant l'autorisation ------------------------
    def check(self, card, request, merchant, online: bool, abroad: bool):
        """Renvoie (code reponse, champs) pour refuser, ou None pour laisser continuer."""
        virtual = self._virtual_by_token.get(request.token or "")
        if virtual is not None:
            self._expire(virtual)
            if virtual.status != "active":
                why = {"used": "déjà utilisée", "cancelled": "annulée", "expired": "expirée"}[virtual.status]
                return RC_EXPIRED, {"issuer": f"carte virtuelle {why}"}
            if not online:
                return RC_NOT_PERMITTED, {"issuer": "carte virtuelle : paiements en ligne uniquement"}
            if request.amount > virtual.limit:
                return RC_EXCEEDS_LIMIT, {"issuer": "plafond de la carte virtuelle dépassé"}
        rules = self.rules.get(card.card_id)
        mcc = int(request.mcc) if (request.mcc or "").isdigit() else None
        if rules and mcc in rules["mccs"]:
            return RC_NOT_PERMITTED, {"issuer": f"catégorie « {MCCS[mcc][0]} » bloquée par le porteur"}
        if (rules and abroad and merchant.country in rules["countries"]
                and not self.travelling(card.user_id, merchant.country)):
            return RC_NOT_PERMITTED, {"issuer": f"pays « {merchant.country} » bloqué par le porteur"}
        if self.threeds_needed(merchant, request.amount) and not self._consume_threeds(
                card.card_id, merchant.id, request.amount):
            return RC_SCA_REQUIRED, {"issuer": "paiement en ligne non confirmé par le porteur (3-D Secure)"}
        return None

    def on_event(self, event: dict) -> None:
        """Journal de la passerelle : un paiement accepte consomme la carte virtuelle."""
        if event.get("type") != "transaction" or event.get("response_code") != "00":
            return
        virtual = self._virtual_by_token.get(event.get("token") or "")
        if virtual is None or virtual.status != "active":
            return
        virtual.status, virtual.used_at = "used", self._stamp()
        virtual.used_for = event.get("merchant_name") or event.get("merchant")
        self.state.wallet.pop(virtual.id, None)
        for line in reversed(self.bank.statements[self.bank.cards[virtual.card_id].account_id]):
            if line.get("seq") == event.get("seq"):
                line["virtual"] = virtual.last4
                break

    # === 6. beneficiaires ========================================================================
    def _seed_beneficiaries(self) -> None:
        """Les clients de la demonstration se connaissent deja : beneficiaires anciens."""
        current = [a for a in self.bank.accounts.values() if a.kind == "current"]
        for mine in current:
            for other in current:
                if other.user_id != mine.user_id:
                    self.beneficiaries_of.setdefault(mine.user_id, []).append(Beneficiary(
                        self._id("BEN"), self.bank.names[other.user_id], other.iban, other.id,
                        self.now() - timedelta(days=30), external=False))

    def beneficiary_public(self, b: Beneficiary) -> dict:
        ready = b.added + BENEFICIARY_DELAY
        limited = self.now() < ready
        compact = b.iban.replace(" ", "")
        return {"id": b.account_id, "beneficiary_id": b.id, "own": False, "label": b.name, "name": b.name,
                "iban": b.iban if b.external else f"{b.iban[:9]} ···· {b.iban[-7:]}",
                "bank": "SecuBank" if not b.external else f"Autre banque ({compact[:2]})",
                "limited": limited, "limit": BENEFICIARY_DELAY_LIMIT if limited else None,
                "available_at": ready.isoformat(timespec="seconds") if limited else None}

    def beneficiaries(self, user: User) -> list[dict]:
        own = [{"id": a.id, "own": True, "label": a.label, "name": self.bank.names[a.user_id],
                "iban": a.iban} for a in self.bank.accounts.values() if a.user_id == user.username]
        return own + [self.beneficiary_public(b) for b in self.beneficiaries_of.get(user.username, [])]

    def add_beneficiary(self, user: User, name: str, iban: str) -> dict:
        name = " ".join(name.split())
        if len(name) < 2:
            raise BankError("Indiquez le nom du bénéficiaire")
        if not iban_valid(iban):
            raise BankError("IBAN invalide : vérifiez les caractères saisis", "bad_iban")
        iban = format_iban(iban)
        mine = self.beneficiaries_of.setdefault(user.username, [])
        if any(b.iban == iban for b in mine):
            raise BankError("Ce bénéficiaire existe déjà")
        internal = next((a for a in self.bank.accounts.values() if a.iban == iban), None)
        if internal is not None and internal.user_id == user.username:
            raise BankError("Cet IBAN est l'un de vos comptes")
        bid = self._id("BEN")
        if internal is None:
            # Compte tenu par une autre banque : compte technique, hors du perimetre SecuBank.
            internal = Account(f"EXT-{bid[4:]}", f"ext:{bid}", name, iban, 0.0, "external")
            self.bank.accounts[internal.id] = internal
            self.bank.statements[internal.id] = []
            self.bank.names[internal.user_id] = name
            external = True
        else:
            external = internal.kind == "external"
        entry = Beneficiary(bid, name, iban, internal.id, self.now(), external)
        mine.append(entry)
        self.bank.notify(user.username, "info", "Nouveau bénéficiaire ajouté",
                         f"{name}. Pendant 24 heures, les virements vers ce bénéficiaire sont limités à "
                         f"{money(BENEFICIARY_DELAY_LIMIT)} MAD. Si ce n'était pas vous, supprimez-le.")
        return self.beneficiary_public(entry)

    def remove_beneficiary(self, username: str, bid: str) -> None:
        mine = self.beneficiaries_of.get(username, [])
        entry = next((b for b in mine if b.id == bid), None)
        if entry is None:
            raise BankError("Bénéficiaire introuvable", "not_found")
        mine.remove(entry)
        for plan in self.scheduled.values():
            if plan.user_id == username and plan.target == entry.account_id and plan.status == "active":
                plan.status = "cancelled"

    def transfer_guard(self, user_id: str, source, target, amount: float) -> None:
        """Appele par Bank.start_transfer : beneficiaire connu, et delai de securite respecte."""
        if target.user_id == user_id:
            return
        entry = next((b for b in self.beneficiaries_of.get(user_id, [])
                      if b.account_id == target.id), None)
        if entry is None:
            raise BankError("Ajoutez d'abord ce bénéficiaire", "unknown_beneficiary")
        ready = entry.added + BENEFICIARY_DELAY
        if self.now() < ready and amount > BENEFICIARY_DELAY_LIMIT:
            raise BankError(f"Nouveau bénéficiaire : virements limités à {money(BENEFICIARY_DELAY_LIMIT)} MAD "
                            f"jusqu'au {ready:%d/%m/%Y à %H:%M}", "cooling_off")

    # === 7. virements programmes =================================================================
    def schedule(self, user: User, source_id: str, target_id: str, amount: float, label: str,
                 when: date, frequency: str) -> dict:
        source, target = self.bank.accounts.get(source_id), self.bank.accounts.get(target_id)
        if source is None or source.user_id != user.username or target is None or source is target:
            raise BankError("Compte introuvable", "not_found")
        if not 1 <= amount <= 100_000 or round(amount, 2) != amount:
            raise BankError("Le montant doit être compris entre 1 et 100 000 MAD")
        today = self.now().date()
        if when <= today or (when - today).days > 366:
            raise BankError("La date d'exécution doit être comprise entre demain et un an")
        self.transfer_guard(user.username, source, target, amount)
        plan = {"source": source.id, "target": target.id, "amount": amount, "when": when,
                "label": label.strip()[:60] or "Virement programmé", "frequency": frequency}
        if target.user_id == user.username or amount < OTP_THRESHOLD:
            return {"status": "scheduled", "transfer": self._create_plan(user.username, plan)}
        code = f"{secrets.randbelow(1_000_000):06d}"
        cid = self._id("OTP")
        self.otp[cid] = {"user": user.username, "code": code, "plan": plan, "tries": 0,
                         "expires": self.now() + OTP_TTL}
        self.bank.notify(user.username, "otp", "Code de confirmation",
                         f"Code {code} pour programmer {money(amount)} MAD vers "
                         f"{self.bank.names[target.user_id]} ({FREQUENCIES[frequency]}). "
                         "Valable 2 minutes. Ne le communiquez jamais.", code=code)
        return {"status": "otp_required", "challenge": cid, "expires_in": int(OTP_TTL.total_seconds())}

    def confirm_schedule(self, username: str, cid: str, code: str) -> dict:
        challenge = self.otp.get(cid)
        if challenge is None or challenge["user"] != username or self.now() > challenge["expires"]:
            self.otp.pop(cid, None)
            raise BankError("Confirmation expirée. Recommencez.", "expired")
        if not hmac.compare_digest(code.strip(), challenge["code"]):
            challenge["tries"] += 1
            self.state.security_event(reason="OTP_FAILED", user=username,
                                      detail=f"code incorrect {challenge['tries']}/{OTP_MAX_TRIES}")
            if challenge["tries"] >= OTP_MAX_TRIES:
                del self.otp[cid]
                raise BankError("Trop de codes incorrects. La programmation a été annulée.", "cancelled")
            raise BankError("Code incorrect", "wrong_code")
        del self.otp[cid]
        return {"status": "scheduled", "transfer": self._create_plan(username, challenge["plan"])}

    def _create_plan(self, username: str, plan: dict) -> dict:
        target = self.bank.accounts[plan["target"]]
        own = target.user_id == username
        entry = Scheduled(self._id("SCH"), username, plan["source"], plan["target"],
                          target.label if own else self.bank.names[target.user_id], plan["amount"],
                          plan["label"], plan["frequency"], plan["when"])
        self.scheduled[entry.id] = entry
        return self.plan_public(entry)

    def plan_public(self, plan: Scheduled) -> dict:
        out = asdict(plan)
        out["next_date"] = plan.next_date.isoformat() if plan.next_date else None
        out["source_label"] = self.bank.accounts[plan.source].label
        return out

    def cancel_plan(self, username: str, pid: str) -> dict:
        plan = self.scheduled.get(pid)
        if plan is None or plan.user_id != username:
            raise BankError("Virement programmé introuvable", "not_found")
        if plan.status == "active":
            plan.status, plan.next_date = "cancelled", None
        return self.plan_public(plan)

    def tick(self) -> None:
        """Moteur d'execution : passe les virements arrives a echeance (appele a chaque requete)."""
        today = self.now().date()
        for plan in self.scheduled.values():
            for _ in range(60):     # rattrapage borne si le serveur est reste eteint
                if plan.status != "active" or plan.next_date is None or plan.next_date > today:
                    break
                self._run_plan(plan)

    def _run_plan(self, plan: Scheduled) -> None:
        source, due = self.bank.accounts[plan.source], plan.next_date
        if plan.amount > source.balance:
            plan.history.append({"date": due.isoformat(), "status": "failed", "detail": "Solde insuffisant"})
            self.bank.notify(plan.user_id, "info", "Virement programmé non exécuté",
                             f"{money(plan.amount)} MAD vers {plan.target_name} : solde insuffisant le "
                             f"{due:%d/%m/%Y}.")
        else:
            self.bank._execute_transfer({"source": plan.source, "target": plan.target,
                                         "amount": plan.amount, "label": plan.label})
            plan.history.append({"date": due.isoformat(), "status": "done", "detail": "Exécuté"})
            self.bank.notify(plan.user_id, "info", "Virement programmé exécuté",
                             f"{money(plan.amount)} MAD vers {plan.target_name}.")
        if plan.frequency == "once":
            plan.status, plan.next_date = "done", None
        else:
            plan.next_date = due + timedelta(days=7) if plan.frequency == "weekly" else add_month(due)

    # === 8. releves ==============================================================================
    def month_lines(self, account, month: str) -> dict:
        if not re.fullmatch(r"\d{4}-(0[1-9]|1[0-2])", month):
            raise BankError("Mois attendu au format AAAA-MM")
        lines = self.bank.statements[account.id]
        inside = [l for l in lines if l["ts"][:7] == month]
        after = sum(l["amount"] for l in lines if l["ts"][:7] > month)
        closing = round(account.balance - after, 2)
        opening = round(closing - sum(l["amount"] for l in inside), 2)
        return {"lines": inside, "opening": opening, "closing": closing}

    def months(self, account) -> list[str]:
        return sorted({l["ts"][:7] for l in self.bank.statements[account.id]}, reverse=True)

    def export_csv(self, account, month: str) -> bytes:
        data = self.month_lines(account, month)
        out = io.StringIO()
        writer = csv.writer(out, delimiter=";", lineterminator="\r\n")
        writer.writerow(["Date", "Heure", "Libellé", "Lieu", "Montant (MAD)", "Statut", "Motif"])
        for line in data["lines"]:
            writer.writerow([f"{line['ts'][8:10]}/{line['ts'][5:7]}/{line['ts'][:4]}", line["ts"][11:16],
                             line["title"], line.get("place") or "",
                             f"{line['amount']:.2f}".replace(".", ","),
                             "Accepté" if line["status"] == "approved" else "Refusé", line["reason"]])
        return ("﻿" + out.getvalue()).encode("utf-8")      # BOM : accents corrects dans Excel

    def export_pdf(self, account, month: str) -> bytes:
        data = self.month_lines(account, month)
        head = [f"{catalog.BANK_NAME}  -  Relevé de compte", "",
                f"Titulaire : {self.bank.names[account.user_id]}", f"Compte : {account.label}",
                f"IBAN : {account.iban}", f"Période : {month[5:]}/{month[:4]}",
                f"Solde au début de la période : {pdf_money(data['opening'])} MAD", "",
                f"{'Date':<12}{'Libellé':<46}{'Montant (MAD)':>16}", "-" * 74]
        rows = []
        for line in data["lines"]:
            title = line["title"] if line["status"] == "approved" else f"{line['title']} (refusé)"
            amount = pdf_money(line["amount"]) if line["status"] == "approved" else "0,00"
            rows.append(f"{line['ts'][8:10]}/{line['ts'][5:7]} {line['ts'][11:16]}  {title[:44]:<44}{amount:>16}")
        tail = ["-" * 74, f"{'Solde à la fin de la période :':<58}{pdf_money(data['closing']):>16}", "",
                f"{len(data['lines'])} opération(s). Document de démonstration, données fictives."]
        return simple_pdf(head + rows + tail)

    # === 10. contestations =======================================================================
    def on_dispute(self, line: dict, mine: bool, by: str | None) -> None:
        if mine:
            return
        user_id = self.bank.cards[line["card"]].user_id
        steps = [{"key": "reported", "ts": self._stamp(),
                  "label": "Paiement signalé comme frauduleux" + (
                      " par vous" if by is None else " par l'équipe fraude de la banque")},
                 {"key": "card_blocked", "ts": self._stamp(),
                  "label": f"Carte se terminant par {line['last4']} bloquée"},
                 {"key": "refunded", "ts": self._stamp(),
                  "label": f"{money(line['amount_abs'])} MAD remboursés sur votre compte"}]
        did = self._id("DSP")
        self.disputes[did] = {"id": did, "user": user_id, "line": line["id"], "merchant": line["title"],
                              "amount": line["amount_abs"], "status": "open", "steps": steps,
                              "opened": self._stamp(), "closed_by": None, "note": None}
        self.bank.notify(user_id, "info", "Contestation ouverte",
                         f"Dossier {did} : {money(line['amount_abs'])} MAD chez {line['title']}. Suivez son "
                         "avancement dans Notifications.")

    def close_dispute(self, did: str, by: str, note: str) -> dict:
        dispute = self.disputes.get(did)
        if dispute is None:
            raise BankError("Contestation introuvable", "not_found")
        if dispute["status"] != "open":
            raise BankError("Cette contestation est déjà close")
        dispute["status"], dispute["closed_by"], dispute["note"] = "closed", by, note.strip()[:200] or None
        dispute["steps"].append({"key": "closed", "ts": self._stamp(),
                                 "label": "Dossier clos par l'analyste : remboursement définitif"})
        self.bank.notify(dispute["user"], "info", "Contestation close",
                         f"Dossier {did} : le remboursement de {money(dispute['amount'])} MAD est définitif.")
        return dispute


def describe_agent(user_agent: str | None) -> str:
    """En-tete User-Agent -> libelle lisible ("Chrome sur macOS")."""
    ua = user_agent or ""
    browser = next((name for key, name in (("Edg/", "Edge"), ("OPR/", "Opera"), ("Firefox/", "Firefox"),
                                           ("Chrome/", "Chrome"), ("Safari/", "Safari")) if key in ua),
                   "Navigateur")
    system = next((name for key, name in (("iPhone", "iPhone"), ("iPad", "iPad"), ("Android", "Android"),
                                          ("Windows", "Windows"), ("Mac OS", "macOS"), ("Linux", "Linux"))
                   if key in ua), "appareil inconnu")
    return f"{browser} sur {system}"


def pdf_money(value: float) -> str:
    return f"{value:,.2f}".replace(",", " ").replace(".", ",")


def simple_pdf(lines: list[str], per_page: int = 54) -> bytes:
    """PDF 1.4 minimal ecrit a la main (aucune dependance) : texte Courier, A4, plusieurs pages."""
    def text(value: str) -> bytes:
        raw = value.encode("cp1252", "replace")
        return raw.replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)")

    pages = [lines[i:i + per_page] for i in range(0, len(lines), per_page)] or [[]]
    objects: list[bytes] = [b"", b"",        # 1 = catalogue, 2 = arbre des pages (remplis plus bas)
                            b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>"]
    kids = []
    for number, chunk in enumerate(pages, 1):
        body = [b"BT /F1 10 Tf 12 TL 50 800 Td"]
        body += [b"(" + text(line) + b") Tj T*" for line in chunk]
        body += [b"T* (" + text(f"Page {number} / {len(pages)}") + b") Tj ET"]
        stream = b"\n".join(body)
        objects.append(b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream")
        content = len(objects)
        objects.append(f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents {content} 0 R "
                       f"/Resources << /Font << /F1 3 0 R >> >> >>".encode())
        kids.append(f"{len(objects)} 0 R")
    objects[0] = b"<< /Type /Catalog /Pages 2 0 R >>"
    objects[1] = f"<< /Type /Pages /Kids [{' '.join(kids)}] /Count {len(kids)} >>".encode()
    out, offsets = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"), []
    for index, obj in enumerate(objects, 1):
        offsets.append(len(out))
        out += f"{index} 0 obj\n".encode() + obj + b"\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode()
    out += b"".join(f"{offset:010d} 00000 n \n".encode() for offset in offsets)
    out += f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    return bytes(out)


# === accroches ==========================================================================================
def attach(state) -> None:
    features = CustomerFeatures(state)
    state.customer = features
    state.bank.customer_rules = features                 # controles pendant l'autorisation
    state.bank.transfer_guard = features.transfer_guard
    state.auth.session_guard = features.session_ok
    state.pipeline.travel = features.travelling          # l'IA sait que le client voyage
    state.events.subscribe(features.on_event)
    previous = state.bank.on_dispute

    def on_dispute(line: dict, mine: bool) -> None:
        by = getattr(state, "_closing_by", None)
        if previous:
            previous(line, mine)
        features.on_dispute(line, mine, by)

    state.bank.on_dispute = on_dispute


class PasswordIn(BaseModel):
    password: str = Field(min_length=1, max_length=128)


class CodeIn(BaseModel):
    code: str = Field(pattern=r"^\d{6}$")


class SecondFactorIn(BaseModel):
    challenge: str = Field(max_length=64)
    code: str = Field(pattern=r"^\d{6}(\d{2})?$")
    trust: bool = False


class VirtualIn(BaseModel):
    limit: float = Field(gt=0, le=20_000)


class ThreeDSIn(BaseModel):
    approve: bool


class RulesIn(BaseModel):
    blocked_mccs: list[int] = Field(default_factory=list, max_length=40)
    blocked_countries: list[str] = Field(default_factory=list, max_length=40)


class TravelIn(BaseModel):
    country: str = Field(max_length=40)
    start: date
    end: date


class BeneficiaryIn(BaseModel):
    name: str = Field(min_length=2, max_length=60)
    iban: str = Field(min_length=15, max_length=42)


class ScheduleIn(BaseModel):
    source: str = Field(max_length=16)
    target: str = Field(max_length=16)
    amount: float = Field(gt=0, le=100_000)
    label: str = Field(default="", max_length=60)
    date: date
    frequency: Literal["once", "weekly", "monthly"] = "once"


class ConfirmIn(BaseModel):
    challenge: str = Field(max_length=32)
    code: str = Field(pattern=r"^\d{6}$")


class CloseDisputeIn(BaseModel):
    note: str = Field(default="", max_length=200)


def register(app, state, deps) -> None:
    customer, analyst = deps.customer, deps.analyst

    def feats() -> CustomerFeatures:
        return state.customer        # relu a chaque requete : un reset le remplace

    @app.middleware("http")
    async def run_due_transfers(request, call_next):
        if request.url.path.startswith("/api/"):
            feats().tick()
        return await call_next(request)

    def owned_account(user: User, account_id: str):
        account = state.bank.accounts.get(account_id)
        if account is None or account.user_id != user.username:
            raise HTTPException(404, "Compte introuvable")
        return account

    # --- 1-2 : securite du compte ------------------------------------------------------------
    @app.post("/api/auth/2fa")
    def second_factor(body: SecondFactorIn):
        return feats().finish_second_factor(body.challenge, body.code, body.trust)

    @app.get("/api/security")
    def security(user: User = Depends(customer), authorization: str | None = Header(default=None)):
        current = state.auth.claims((authorization or "")[7:].strip()).get("did")
        devices = sorted(feats().devices.get(user.username, {}).values(),
                         key=lambda d: d["last_seen"], reverse=True)
        return {"twofa": feats().twofa_public(user.username),
                "devices": [{**d, "current": d["id"] == current} for d in devices]}

    @app.post("/api/security/2fa/setup")
    def twofa_setup(body: PasswordIn, user: User = Depends(customer)):
        if not state.auth.check_password(user, body.password):
            raise HTTPException(403, "Mot de passe incorrect")
        return feats().twofa_setup(user)

    @app.post("/api/security/2fa/enable")
    def twofa_enable(body: CodeIn, user: User = Depends(customer)):
        return feats().twofa_enable(user, body.code)

    @app.post("/api/security/2fa/disable")
    def twofa_disable(body: PasswordIn, user: User = Depends(customer)):
        if not state.auth.check_password(user, body.password):
            raise HTTPException(403, "Mot de passe incorrect")
        feats().twofa_disable(user)
        return feats().twofa_public(user.username)

    @app.delete("/api/security/devices/{device_id}")
    def revoke_device(device_id: str, user: User = Depends(customer)):
        feats().revoke_device(user.username, device_id)
        return {"ok": True}

    # --- 3 : cartes virtuelles -------------------------------------------------------------
    @app.get("/api/cards/{card_id}/virtual")
    def virtual_cards(card_id: str, user: User = Depends(customer)):
        card = state.bank.owned_card(user.username, card_id)
        cards = [v for v in feats().virtual.values() if v.card_id == card.card_id]
        return [feats().virtual_public(v) for v in reversed(cards[-10:])]

    @app.post("/api/cards/{card_id}/virtual")
    def create_virtual(card_id: str, body: VirtualIn, user: User = Depends(customer)):
        return feats().create_virtual(user, state.bank.owned_card(user.username, card_id), body.limit)

    @app.delete("/api/virtual/{virtual_id}")
    def cancel_virtual(virtual_id: str, user: User = Depends(customer)):
        return feats().cancel_virtual(user.username, virtual_id)

    # --- 4 : 3-D Secure ----------------------------------------------------------------------
    @app.get("/api/3ds")
    def threeds_pending(user: User = Depends(customer)):
        items = [feats().threeds_public(c) for c in feats().threeds.values() if c["user"] == user.username]
        return [c for c in items if c["status"] == "pending"]

    @app.post("/api/3ds/{challenge_id}")
    def threeds_answer(challenge_id: str, body: ThreeDSIn, user: User = Depends(customer)):
        return feats().answer_threeds(user.username, challenge_id, body.approve)

    # --- 5 + 9 : regles de carte, voyages ----------------------------------------------------
    @app.get("/api/cards/{card_id}/rules")
    def card_rules(card_id: str, user: User = Depends(customer)):
        return feats().rules_public(state.bank.owned_card(user.username, card_id))

    @app.put("/api/cards/{card_id}/rules")
    def set_card_rules(card_id: str, body: RulesIn, user: User = Depends(customer)):
        return feats().set_rules(state.bank.owned_card(user.username, card_id), body.blocked_mccs,
                                 body.blocked_countries)

    @app.get("/api/travel")
    def travel(user: User = Depends(customer)):
        return feats().travel_public(user.username)

    @app.post("/api/travel")
    def add_travel(body: TravelIn, user: User = Depends(customer)):
        feats().add_travel(user.username, body.country, body.start, body.end)
        return feats().travel_public(user.username)

    @app.delete("/api/travel/{notice_id}")
    def remove_travel(notice_id: str, user: User = Depends(customer)):
        notices = feats().travel.get(user.username, [])
        feats().travel[user.username] = [n for n in notices if n["id"] != notice_id]
        return feats().travel_public(user.username)

    # --- 6 : beneficiaires -------------------------------------------------------------------
    @app.post("/api/beneficiaries")
    def add_beneficiary(body: BeneficiaryIn, user: User = Depends(customer)):
        return feats().add_beneficiary(user, body.name, body.iban)

    @app.delete("/api/beneficiaries/{beneficiary_id}")
    def remove_beneficiary(beneficiary_id: str, user: User = Depends(customer)):
        feats().remove_beneficiary(user.username, beneficiary_id)
        return {"ok": True}

    # --- 7 : virements programmes ------------------------------------------------------------
    @app.get("/api/scheduled")
    def scheduled(user: User = Depends(customer)):
        plans = [p for p in feats().scheduled.values() if p.user_id == user.username]
        return [feats().plan_public(p) for p in reversed(plans)]

    @app.post("/api/scheduled")
    def schedule(body: ScheduleIn, user: User = Depends(customer)):
        return feats().schedule(user, body.source, body.target, body.amount, body.label, body.date,
                                body.frequency)

    @app.post("/api/scheduled/confirm")
    def confirm_schedule(body: ConfirmIn, user: User = Depends(customer)):
        return feats().confirm_schedule(user.username, body.challenge, body.code)

    @app.delete("/api/scheduled/{plan_id}")
    def cancel_schedule(plan_id: str, user: User = Depends(customer)):
        return feats().cancel_plan(user.username, plan_id)

    # --- 8 : releves -------------------------------------------------------------------------
    @app.get("/api/accounts/{account_id}/months")
    def months(account_id: str, user: User = Depends(customer)):
        return feats().months(owned_account(user, account_id))

    @app.get("/api/accounts/{account_id}/export.csv")
    def export_csv(account_id: str, month: str, user: User = Depends(customer)):
        data = feats().export_csv(owned_account(user, account_id), month)
        return Response(data, media_type="text/csv; charset=utf-8", headers={
            "Content-Disposition": f'attachment; filename="releve-{account_id}-{month}.csv"'})

    @app.get("/api/accounts/{account_id}/statement.pdf")
    def export_pdf(account_id: str, month: str, user: User = Depends(customer)):
        data = feats().export_pdf(owned_account(user, account_id), month)
        return Response(data, media_type="application/pdf", headers={
            "Content-Disposition": f'attachment; filename="releve-{account_id}-{month}.pdf"'})

    # --- 10 : contestations ------------------------------------------------------------------
    @app.get("/api/disputes")
    def disputes(user: User = Depends(customer)):
        return [d for d in reversed(list(feats().disputes.values())) if d["user"] == user.username]

    @app.get("/api/soc/disputes")
    def soc_disputes(_: User = Depends(analyst)):
        return list(reversed(list(feats().disputes.values())))

    @app.post("/api/soc/disputes/{dispute_id}/close")
    def soc_close_dispute(dispute_id: str, body: CloseDisputeIn, user: User = Depends(analyst)):
        return feats().close_dispute(dispute_id, user.username, body.note)
