"""Features TEMPS REEL : memes definitions que les couches SQL hors ligne
(secumon.ml.features.velocity / context / gold), calculees transaction par transaction.

Le modele a ete entraine sur les features hors ligne ; pour qu'il voie la meme chose en
production, chaque feature est recalculee ici avec la meme regle, uniquement a partir du
PASSE (anti-fuite) : `compute()` ne lit que l'historique, `record()` l'ajoute ensuite.
tests/test_fraud_features.py verifie l'egalite avec le SQL sur un meme jeu de transactions.
"""

from __future__ import annotations

import copy
import math
from collections import deque
from dataclasses import dataclass
from datetime import date, datetime

HOUR, DAY = 3600.0, 86400.0
WINDOW_90D = 90 * DAY
PRECISE = ("zip", "city")
EARTH_RADIUS_KM = 6371.0088


def haversine_km(lat1, lon1, lat2, lon2) -> float | None:
    """Distance orthodromique ; None si une coordonnee manque (comme le NULL SQL)."""
    if None in (lat1, lon1, lat2, lon2):
        return None
    a = (math.sin(math.radians(lat2 - lat1) / 2) ** 2
         + math.cos(math.radians(lat1)) * math.cos(math.radians(lat2))
         * math.sin(math.radians(lon2 - lon1) / 2) ** 2)
    return 2 * EARTH_RADIUS_KM * math.asin(math.sqrt(min(a, 1.0)))


@dataclass(frozen=True)
class Profile:
    """Profil client + carte (approximations du profil, comme dans la table gold)."""
    birth_year: int
    home_lat: float
    home_lon: float
    yearly_income: float
    total_debt: float
    fico_score: int
    credit_limit: float
    card_type: str          # credit | debit | prepaid
    card_brand: str         # visa | mastercard ...
    has_chip: bool
    acct_open: date


@dataclass(frozen=True)
class Tx:
    """Une transaction au moment de l'autorisation. `ts` = heure locale (naive)."""
    ts: datetime
    user_id: str
    card_id: str
    amount: float
    channel: str                       # chip | swipe | online
    mcc: int
    merchant_id: str
    merchant_country: str | None = None
    merchant_lat: float | None = None
    merchant_lon: float | None = None
    geo_precision: str = "city"        # zip | city | region | unknown | online

    @property
    def is_online(self) -> bool:
        return self.channel == "online"


class _CardHistory:
    __slots__ = ("rows",)

    def __init__(self):
        self.rows: deque[tuple[float, float, bool]] = deque()   # (epoch, montant, erreur)


class _UserHistory:
    __slots__ = ("countries", "mccs", "merchants", "last_phys")

    def __init__(self):
        self.countries: set = set()
        self.mccs: set = set()
        self.merchants: set = set()
        self.last_phys: tuple | None = None   # (epoch, lat, lon, precision)


class OnlineFeatureStore:
    """Etat minimal par carte et par client pour calculer les features en temps reel."""

    def __init__(self):
        self._cards: dict[str, _CardHistory] = {}
        self._users: dict[str, _UserHistory] = {}

    # --- photo / restauration (laboratoire d'attaques) ----------------------------------
    def snapshot(self) -> tuple:
        """Copie de l'etat : permet de rejouer un scenario sans polluer la velocite reelle."""
        return copy.deepcopy((self._cards, self._users))

    def restore(self, snap: tuple) -> None:
        self._cards, self._users = copy.deepcopy(snap)

    # --- lecture : uniquement le passe ---------------------------------------------------
    def compute(self, tx: Tx, profile: Profile) -> dict:
        t = tx.ts.timestamp()
        card = self._cards.get(tx.card_id)
        rows = card.rows if card else ()

        n_1h = n_24h = n_7d = n_err_24h = n_pos_90d = 0
        sum_1h = sum_24h = sum_90d = sumsq_90d = 0.0
        prev_ts = None
        for ts, amount, error in rows:
            age = t - ts
            if age < 0:
                continue
            prev_ts = ts
            if age <= WINDOW_90D and amount > 0:
                n_pos_90d += 1
                sum_90d += amount
                sumsq_90d += amount * amount
            if age <= 7 * DAY:
                n_7d += 1
                if age <= DAY:
                    n_24h += 1
                    n_err_24h += error
                    if amount > 0:
                        sum_24h += amount
                    if age <= HOUR:
                        n_1h += 1
                        if amount > 0:
                            sum_1h += amount

        avg = sum_90d / n_pos_90d if n_pos_90d else None
        std = None
        if n_pos_90d >= 2:
            var = (sumsq_90d - n_pos_90d * avg * avg) / (n_pos_90d - 1)
            # Montants tous identiques : l'ecart-type vaut 0 (aux arrondis flottants pres).
            std = math.sqrt(var) if var > 1e-9 * max(1.0, avg * avg) else 0.0

        user = self._users.get(tx.user_id)
        dist_prev = hours_prev = speed = None
        if not tx.is_online and user and user.last_phys:
            p_ts, p_lat, p_lon, p_precision = user.last_phys
            dist_prev = haversine_km(p_lat, p_lon, tx.merchant_lat, tx.merchant_lon)
            hours_prev = (t - p_ts) / HOUR
            if (dist_prev is not None and tx.geo_precision in PRECISE
                    and p_precision in PRECISE):
                speed = dist_prev / max(hours_prev, 1.0 / 60)

        acct_months = (tx.ts.year - profile.acct_open.year) * 12 + tx.ts.month - profile.acct_open.month
        return {
            "amount": tx.amount,
            "is_refund": tx.amount < 0,
            "hour": tx.ts.hour,
            "day_of_week": (tx.ts.weekday() + 1) % 7,          # comme DuckDB : dimanche = 0
            "n_tx_1h": n_1h, "n_tx_24h": n_24h, "n_tx_7d": n_7d,
            "amt_sum_1h": sum_1h, "amt_sum_24h": sum_24h, "n_err_24h": n_err_24h,
            "secs_since_prev": (t - prev_ts) if prev_ts is not None else None,
            "amt_ratio_avg_90d": tx.amount / avg if avg else None,
            "amt_zscore_90d": (tx.amount - avg) / std if std else None,
            "n_purchases_90d": n_pos_90d,
            "dist_home_km": None if tx.is_online else haversine_km(
                profile.home_lat, profile.home_lon, tx.merchant_lat, tx.merchant_lon),
            "dist_prev_km": dist_prev,
            "hours_since_prev_phys": hours_prev,
            "speed_kmh": speed,
            "country_new": None if tx.is_online else (
                user is None or tx.merchant_country not in user.countries),
            "mcc_new": user is None or tx.mcc not in user.mccs,
            "merchant_new": user is None or tx.merchant_id not in user.merchants,
            "age_at_tx": tx.ts.year - profile.birth_year,
            "account_age_months": acct_months if acct_months >= 0 else None,
            "yearly_income": profile.yearly_income,
            "total_debt": profile.total_debt,
            "fico_score": profile.fico_score,
            "credit_limit": profile.credit_limit,
            "has_chip": profile.has_chip,
            "channel": tx.channel,
            "mcc": str(tx.mcc),
            "card_type": profile.card_type,
            "card_brand": profile.card_brand,
        }

    # --- ecriture : apres la decision -----------------------------------------------------
    def record(self, tx: Tx, error: bool = False) -> None:
        """Ajoute la tentative a l'historique (approuvee ou non, comme dans le dataset :
        une tentative refusee compte dans la velocite ; `error` alimente n_err_24h)."""
        t = tx.ts.timestamp()
        card = self._cards.setdefault(tx.card_id, _CardHistory())
        card.rows.append((t, tx.amount, bool(error)))
        while card.rows and t - card.rows[0][0] > WINDOW_90D:
            card.rows.popleft()

        user = self._users.setdefault(tx.user_id, _UserHistory())
        user.mccs.add(tx.mcc)
        user.merchants.add(tx.merchant_id)
        # En SQL le pays d'un achat en ligne est NULL et partage la partition des pays inconnus.
        user.countries.add(None if tx.is_online else tx.merchant_country)
        if not tx.is_online:
            user.last_phys = (t, tx.merchant_lat, tx.merchant_lon, tx.geo_precision)

    def score_and_record(self, tx: Tx, profile: Profile, error: bool = False) -> dict:
        features = self.compute(tx, profile)
        self.record(tx, error)
        return features
