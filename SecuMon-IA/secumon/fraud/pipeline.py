"""Autorisation branchee sur la passerelle (etape "le scoring IA viendra ici") :

    jeton -> carte + commercant -> features temps reel -> moteurs B et A -> decision
        DECLINE : refus immediat (DE39 = 59), la banque emettrice n'est meme pas sollicitee
        REVIEW  : la banque emettrice decide (PIN, solde, plafond) + alerte analyste
        APPROVE : la banque emettrice decide

La tentative est ensuite ajoutee a l'historique (les refus comptent dans la velocite).
"""

from __future__ import annotations

from datetime import datetime
from typing import Callable, Protocol

from secumon.fraud.features import OnlineFeatureStore, Profile, Tx
from secumon.fraud.scorer import FraudScorer, ScoreResult
from secumon.gateway.server import AuthorizationRequest, AuthorizationResult
from secumon.iso8583.messages import RC_APPROVED, RC_INVALID_CARD, RC_SUSPECTED_FRAUD
from secumon.ml import decision

SIGNALS = ("amt_ratio_avg_90d", "n_tx_1h", "n_tx_24h", "n_err_24h", "secs_since_prev",
           "dist_home_km", "dist_prev_km", "speed_kmh", "country_new", "merchant_new", "mcc_new")


class CardRecord(Protocol):
    card_id: str
    user_id: str
    profile: Profile


class Directory(Protocol):
    def card_for_token(self, token: str | None): ...
    def merchant(self, merchant_id: str | None): ...


class Issuer(Protocol):
    def authorize(self, card, request: AuthorizationRequest, score: ScoreResult) -> tuple[str, dict]: ...


def channel_from(entry_mode: str | None, merchant_online: bool) -> str:
    """DE22 (mode de saisie) -> canal du modele : puce, piste ou en ligne."""
    if merchant_online or (entry_mode or "")[:2] in ("01", "10", "81"):
        return "online"
    return "swipe" if (entry_mode or "")[:2] in ("02", "90") else "chip"


def _signal(value):
    if value is None or isinstance(value, bool):
        return value
    return round(float(value), 2)


class AuthorizationPipeline:
    def __init__(self, scorer: FraudScorer, store: OnlineFeatureStore, directory: Directory,
                 issuer: Issuer, clock: Callable[[], datetime] = datetime.now):
        self.scorer, self.store = scorer, store
        self.directory, self.issuer, self.clock = directory, issuer, clock
        # Avis de voyage : (client, pays, date) -> True si le client a annonce ce voyage.
        self.travel: Callable[..., bool] | None = None

    def __call__(self, request: AuthorizationRequest) -> AuthorizationResult:
        card = self.directory.card_for_token(request.token)
        if card is None:
            return AuthorizationResult(RC_INVALID_CARD, {"decision": None,
                                                        "detail": "carte inconnue de la banque"})
        merchant = self.directory.merchant(request.merchant_id)
        online = bool(merchant and merchant.online)
        tx = Tx(
            ts=self.clock(), user_id=card.user_id, card_id=card.card_id, amount=request.amount,
            channel=channel_from(request.entry_mode, online),
            mcc=int(request.mcc) if (request.mcc or "").isdigit() else 0,
            merchant_id=request.merchant_id or "?",
            merchant_country=merchant.country if merchant else None,
            merchant_lat=merchant.lat if merchant else None,
            merchant_lon=merchant.lon if merchant else None,
            geo_precision="online" if online else "city" if merchant else "unknown",
        )
        features = self.store.compute(tx, card.profile)
        if features.get("country_new") and self.travel and self.travel(
                card.user_id, tx.merchant_country, tx.ts):
            features["country_new"] = False      # pays annonce : plus une surprise
        score = self.scorer.score(features)

        fields = {
            **score.as_fields(), "card": card.card_id, "user": card.user_id,
            "channel": tx.channel, "merchant_name": merchant.name if merchant else None,
            "merchant_city": merchant.city if merchant else None,
            "merchant_country": tx.merchant_country,
            "signals": {k: _signal(features.get(k)) for k in SIGNALS},
        }
        if score.action == decision.DECLINE:
            self.store.record(tx, error=False)
            return AuthorizationResult(RC_SUSPECTED_FRAUD, fields)

        response_code, issuer_fields = self.issuer.authorize(card, request, score)
        self.store.record(tx, error=response_code != RC_APPROVED)
        return AuthorizationResult(response_code, {**fields, **issuer_fields})
