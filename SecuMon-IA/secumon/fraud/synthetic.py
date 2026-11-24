"""Monde SYNTHETIQUE de demonstration : clients, cartes, commercants et comportements.

Le dataset IBM (24 M de transactions) et les modeles entraines dessus ne sont pas versionnes
(data/ est ignore par Git). Pour que la plateforme de demonstration fonctionne sans eux, ce
module genere un petit monde coherent (clients marocains, dirhams) avec des fraudes
etiquetees, sur lequel les memes moteurs (LightGBM + Isolation Forest + moteur de decision)
sont entraines au premier demarrage. Tout est fictif et reproductible (graine fixe).

Scenarios de fraude simules :
- cnp_burst      : rafale d'achats en ligne chers chez des commercants jamais vus ;
- card_testing   : petits montants en ligne a quelques secondes d'intervalle, puis un gros ;
- cloned_abroad  : carte clonee utilisee a l'etranger (piste magnetique) alors que le client
                   vient de payer chez lui -> vitesse impossible ;
- stolen_local   : carte volee, petits achats rapproches dans des commerces inconnus ;
- big_online     : un achat en ligne enorme par rapport aux habitudes.
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass, field, replace
from datetime import date, datetime, timedelta

import pandas as pd

from secumon.fraud.features import OnlineFeatureStore, Profile, Tx
from secumon.ml.features import gold

GENERATOR_VERSION = 6

# ville -> (pays, latitude, longitude)
CITIES: dict[str, tuple[str, float, float]] = {
    "Casablanca": ("Morocco", 33.5731, -7.5898),
    "Rabat": ("Morocco", 34.0209, -6.8416),
    "Marrakech": ("Morocco", 31.6295, -7.9811),
    "Tanger": ("Morocco", 35.7595, -5.8340),
    "Fes": ("Morocco", 34.0181, -5.0078),
    "Agadir": ("Morocco", 30.4278, -9.5981),
    "Paris": ("France", 48.8566, 2.3522),
    "Madrid": ("Spain", 40.4168, -3.7038),
    "London": ("United Kingdom", 51.5074, -0.1278),
    "Istanbul": ("Turkey", 41.0082, 28.9784),
    "Dubai": ("United Arab Emirates", 25.2048, 55.2708),
    "New York": ("United States", 40.7128, -74.0060),
    "Moscow": ("Russia", 55.7558, 37.6173),
    "Lagos": ("Nigeria", 6.5244, 3.3792),
    "Bangkok": ("Thailand", 13.7563, 100.5018),
    "Sao Paulo": ("Brazil", -23.5505, -46.6333),
}
HOME_CITIES = {"Casablanca": 0.38, "Rabat": 0.18, "Marrakech": 0.14, "Tanger": 0.12,
               "Fes": 0.10, "Agadir": 0.08}
FOREIGN_CITIES = [c for c, (country, _, _) in CITIES.items() if country != "Morocco"]

# mcc -> (libelle, montant median en MAD, poids en magasin, poids en ligne)
MCCS: dict[int, tuple[str, float, float, float]] = {
    5411: ("Supermarche", 190.0, 24, 0),
    5812: ("Restaurant", 140.0, 12, 0),
    5814: ("Cafe / restauration rapide", 38.0, 18, 0),
    5541: ("Station-service", 310.0, 10, 0),
    5912: ("Pharmacie", 95.0, 8, 0),
    5651: ("Vetements", 420.0, 6, 5),
    5732: ("Electronique", 1600.0, 2, 5),
    4111: ("Transport", 45.0, 8, 3),
    6011: ("Retrait GAB", 500.0, 7, 0),
    7011: ("Hotel", 950.0, 1, 3),
    5993: ("Tabac / presse", 55.0, 4, 0),
    5944: ("Bijouterie", 3200.0, 0.6, 0.6),
    5999: ("Place de marche en ligne", 340.0, 0, 16),
    4899: ("Streaming / abonnement", 75.0, 0, 9),
    4814: ("Telecom / recharge", 60.0, 0, 9),
    4511: ("Compagnie aerienne", 2400.0, 0, 2),
    5947: ("Cartes cadeaux", 500.0, 0, 1.2),
    6051: ("Quasi-especes / crypto", 2200.0, 0, 0.5),
    4829: ("Transfert d'argent", 1500.0, 0, 0.8),
}
RISKY_ONLINE = [5732, 5947, 6051, 4829, 5944, 5999]
RISKY_PHYSICAL = [6011, 5944, 5732]
STOLEN_LOCAL_MCCS = [5993, 5411, 5541, 5814, 5732]

PHYS_HOURS = [(7, 2), (8, 5), (9, 6), (10, 7), (11, 8), (12, 10), (13, 10), (14, 7), (15, 6),
              (16, 7), (17, 8), (18, 9), (19, 9), (20, 7), (21, 4), (22, 2)]
ONLINE_HOURS = PHYS_HOURS + [(23, 3), (0, 1.5), (1, 0.6), (6, 0.8)]


@dataclass(frozen=True)
class Merchant:
    id: str               # DE42 (15 caracteres max)
    name: str
    mcc: int
    city: str | None      # None = en ligne
    country: str | None
    lat: float | None
    lon: float | None

    @property
    def online(self) -> bool:
        return self.city is None


@dataclass
class Card:
    card_id: str
    user_id: str
    profile: Profile


@dataclass
class Customer:
    user_id: str
    home_city: str
    spend: float                        # multiplicateur de depense
    rate: float                         # transactions par jour
    cards: list[Card] = field(default_factory=list)
    fav_local: list[Merchant] = field(default_factory=list)
    fav_online: list[Merchant] = field(default_factory=list)


@dataclass(frozen=True)
class LabelledTx:
    tx: Tx
    profile: Profile
    is_fraud: bool
    error: bool
    scenario: str | None = None


def _weighted(rng: random.Random, pairs):
    items, weights = zip(*pairs)
    return rng.choices(items, weights=weights, k=1)[0]


def amount_for(rng: random.Random, mcc: int, spend: float = 1.0, boost: float = 1.0) -> float:
    median = MCCS[mcc][1] * spend * boost
    if mcc == 6011:   # retraits : multiples de 100
        return float(min(4000, max(100, round(rng.lognormvariate(math.log(median), 0.6) / 100) * 100)))
    return round(max(5.0, rng.lognormvariate(math.log(median), 0.55)), 2)


def make_profile(rng: random.Random, home_city: str, start: date, *, income: float | None = None,
                 card_type: str | None = None) -> Profile:
    _, lat, lon = CITIES[home_city]
    income = income or round(rng.lognormvariate(math.log(120_000), 0.5), -2)
    card_type = card_type or rng.choices(["debit", "credit", "prepaid"], [0.60, 0.35, 0.05])[0]
    limit = {"debit": income * 0.15, "credit": income * 0.25, "prepaid": 5000.0}[card_type]
    return Profile(
        birth_year=rng.randint(1950, 2004),
        home_lat=lat + rng.uniform(-0.06, 0.06), home_lon=lon + rng.uniform(-0.06, 0.06),
        yearly_income=income, total_debt=round(income * rng.uniform(0, 1.6), -2),
        fico_score=int(min(850, max(480, rng.gauss(700, 60)))),
        credit_limit=round(limit, -2), card_type=card_type,
        card_brand=rng.choice(["visa", "mastercard"]), has_chip=rng.random() < 0.92,
        acct_open=start - timedelta(days=rng.randint(200, 5500)),
    )


class World:
    """Commercants (magasins par ville + boutiques en ligne) partages par tous les clients."""

    def __init__(self, seed: int = 42, per_city: int = 45, online: int = 60):
        rng = random.Random(seed)
        self.merchants: dict[str, Merchant] = {}
        self.by_city: dict[str, list[Merchant]] = {}
        self.online: list[Merchant] = []
        phys = [(m, v[2]) for m, v in MCCS.items() if v[2] > 0]
        web = [(m, v[3]) for m, v in MCCS.items() if v[3] > 0]
        for city, (country, lat, lon) in CITIES.items():
            code = city.replace(" ", "")[:3].upper()
            for i in range(per_city):
                mcc = _weighted(rng, phys)
                self._add(Merchant(f"M-{code}-{i:04d}", f"{MCCS[mcc][0]} {city} #{i + 1}", mcc,
                                   city, country, lat + rng.uniform(-0.04, 0.04),
                                   lon + rng.uniform(-0.04, 0.04)))
        for i in range(online):
            mcc = _weighted(rng, web)
            self._add(Merchant(f"M-WEB-{i:04d}", f"{MCCS[mcc][0]} en ligne #{i + 1}", mcc,
                               None, None, None, None))

    def _add(self, merchant: Merchant) -> None:
        self.merchants[merchant.id] = merchant
        if merchant.online:
            self.online.append(merchant)
        else:
            self.by_city.setdefault(merchant.city, []).append(merchant)

    def add(self, merchant: Merchant) -> None:
        """Ajoute un commercant nomme (vitrine de la demonstration)."""
        self._add(merchant)

    def pick(self, rng: random.Random, city: str | None, mccs: list[int] | None = None) -> Merchant:
        pool = self.online if city is None else self.by_city[city]
        if mccs:
            pool = [m for m in pool if m.mcc in mccs] or pool
        return rng.choice(pool)


def channel_for(profile: Profile, merchant: Merchant, rng: random.Random) -> str:
    if merchant.online:
        return "online"
    return "chip" if profile.has_chip and rng.random() < 0.93 else "swipe"


def make_tx(ts: datetime, card: Card, merchant: Merchant, amount: float, channel: str) -> Tx:
    return Tx(ts=ts, user_id=card.user_id, card_id=card.card_id, amount=amount, channel=channel,
              mcc=merchant.mcc, merchant_id=merchant.id, merchant_country=merchant.country,
              merchant_lat=merchant.lat, merchant_lon=merchant.lon,
              geo_precision="online" if merchant.online else "city")


class BehaviourSimulator:
    """Genere l'activite legitime d'un client et, si demande, des episodes de fraude."""

    def __init__(self, world: World, seed: int = 42):
        self.world = world
        self.rng = random.Random(seed)

    def customer(self, user_id: str, home_city: str | None = None, start: date | None = None,
                 n_cards: int | None = None) -> Customer:
        rng = self.rng
        home_city = home_city or _weighted(rng, HOME_CITIES.items())
        start = start or date(2026, 1, 1)
        c = Customer(user_id, home_city, spend=rng.uniform(0.6, 1.8), rate=rng.uniform(0.6, 2.2))
        person = make_profile(rng, home_city, start)
        for k in range(n_cards or (1 if rng.random() < 0.65 else 2)):
            profile = person
            if k:   # 2e carte : meme personne (domicile, age, revenus), autre carte
                other = make_profile(rng, home_city, start, income=person.yearly_income)
                profile = replace(person, card_type=other.card_type, card_brand=other.card_brand,
                                  credit_limit=other.credit_limit, has_chip=other.has_chip,
                                  acct_open=other.acct_open)
            c.cards.append(Card(f"{user_id}-C{k}", user_id, profile))
        self.assign_favourites(c)
        return c

    def assign_favourites(self, c: Customer) -> None:
        c.fav_local = self.rng.sample(self.world.by_city[c.home_city], 9)
        c.fav_online = self.rng.sample(self.world.online, 4)

    # --- activite legitime ---------------------------------------------------------------
    def legit_days(self, c: Customer, first_day: date, days: int,
                   travel: bool = True) -> list[LabelledTx]:
        rng, out = self.rng, []
        trip_city, trip_left, arriving = None, 0, False
        for d in range(days):
            day = first_day + timedelta(days=d)
            back_home = False
            if trip_left == 0:
                back_home, trip_city = trip_city is not None, None
                roll = rng.random() if travel else 1.0
                if roll < 0.004:                       # voyage a l'etranger
                    trip_city, trip_left, arriving = rng.choice(FOREIGN_CITIES), rng.randint(3, 7), True
                elif roll < 0.034:                     # journee dans une autre ville du Maroc
                    trip_city = rng.choice([x for x in HOME_CITIES if x != c.home_city])
                    trip_left, arriving = 1, True
            n = self._poisson(c.rate)
            late_only = (arriving and CITIES.get(trip_city, ("Morocco",))[0] != "Morocco") or back_home
            for _ in range(n):
                card = rng.choice(c.cards)
                online = rng.random() < 0.24
                if online:
                    merchant = (rng.choice(c.fav_online) if rng.random() < 0.7
                                else self.world.pick(rng, None))
                elif trip_city:
                    merchant = self.world.pick(rng, trip_city)
                else:
                    merchant = (rng.choice(c.fav_local) if rng.random() < 0.8
                                else self.world.pick(rng, c.home_city))
                hour = _weighted(rng, ONLINE_HOURS if online else PHYS_HOURS)
                if late_only and not online:
                    hour = max(hour, rng.randint(15, 21))   # temps de vol : pas d'achat le matin
                ts = datetime(day.year, day.month, day.day, hour, rng.randint(0, 59), rng.randint(0, 59))
                boost = 3.5 if rng.random() < 0.02 else 1.0     # gros achat legitime occasionnel
                amount = amount_for(rng, merchant.mcc, c.spend, boost)
                if rng.random() < 0.01:
                    amount = -amount                             # remboursement
                out.append(LabelledTx(make_tx(ts, card, merchant, amount,
                                              channel_for(card.profile, merchant, rng)),
                                      card.profile, False, rng.random() < 0.012))
            # Sessions d'achats legitimes : plusieurs paiements rapproches (courses dans un
            # centre commercial, panier en ligne en plusieurs fois). Sans elles, le modele
            # apprendrait que "deux paiements en dix minutes = fraude".
            session_city = trip_city or c.home_city
            if rng.random() < 0.10:
                ts = datetime(day.year, day.month, day.day, rng.randint(15, 20) if late_only
                              else rng.randint(10, 19), rng.randint(0, 59), rng.randint(0, 59))
                card = rng.choice(c.cards)
                for _ in range(rng.randint(2, 4)):
                    merchant = (rng.choice(c.fav_local) if not trip_city and rng.random() < 0.7
                                else self.world.pick(rng, session_city))
                    out.append(LabelledTx(make_tx(ts, card, merchant,
                                                  amount_for(rng, merchant.mcc, c.spend),
                                                  channel_for(card.profile, merchant, rng)),
                                          card.profile, False, rng.random() < 0.012))
                    ts += timedelta(seconds=rng.randint(90, 1500))
            if rng.random() < 0.05:
                ts = datetime(day.year, day.month, day.day, rng.randint(9, 22),
                              rng.randint(0, 59), rng.randint(0, 59))
                card = rng.choice(c.cards)
                for _ in range(rng.randint(2, 3)):
                    merchant = (rng.choice(c.fav_online) if rng.random() < 0.6
                                else self.world.pick(rng, None))
                    out.append(LabelledTx(make_tx(ts, card, merchant,
                                                  amount_for(rng, merchant.mcc, c.spend), "online"),
                                          card.profile, False, False))
                    ts += timedelta(seconds=rng.randint(40, 600))
            if trip_left:
                trip_left -= 1
                arriving = False
        return out

    def _poisson(self, lam: float) -> int:
        limit, k, p = math.exp(-lam), 0, 1.0
        while True:
            p *= self.rng.random()
            if p <= limit:
                return k
            k += 1

    # --- fraude ----------------------------------------------------------------------------
    def fraud_episode(self, c: Customer, card: Card, start: datetime,
                      scenario: str | None = None) -> list[LabelledTx]:
        rng = self.rng
        scenario = scenario or _weighted(rng, [("cnp_burst", 0.30), ("card_testing", 0.20),
                                               ("cloned_abroad", 0.20), ("stolen_local", 0.15),
                                               ("big_online", 0.15)])
        out, ts = [], start

        def add(merchant: Merchant, amount: float, channel: str, error: bool = False):
            out.append(LabelledTx(make_tx(ts, card, merchant, amount, channel), card.profile,
                                  True, error, scenario))

        if scenario == "cnp_burst":
            for _ in range(rng.randint(3, 7)):
                m = self.world.pick(rng, None, RISKY_ONLINE)
                add(m, amount_for(rng, m.mcc, 1.0, rng.uniform(0.9, 2.2)), "online")
                ts += timedelta(seconds=rng.randint(50, 700))
        elif scenario == "card_testing":
            for _ in range(rng.randint(5, 10)):
                add(self.world.pick(rng, None), round(rng.uniform(5, 25), 2), "online",
                    rng.random() < 0.2)
                ts += timedelta(seconds=rng.randint(8, 90))
            for _ in range(rng.randint(1, 2)):
                m = self.world.pick(rng, None, RISKY_ONLINE)
                add(m, round(rng.uniform(2000, 6500), 2), "online")
                ts += timedelta(seconds=rng.randint(30, 240))
        elif scenario == "cloned_abroad":
            city = rng.choice(FOREIGN_CITIES)
            for _ in range(rng.randint(2, 5)):
                m = self.world.pick(rng, city, RISKY_PHYSICAL)
                add(m, amount_for(rng, m.mcc, 1.0, rng.uniform(1.0, 2.5)), "swipe",
                    rng.random() < 0.25)
                ts += timedelta(seconds=rng.randint(300, 2400))
        elif scenario == "stolen_local":
            city = c.home_city if rng.random() < 0.5 else rng.choice(list(HOME_CITIES))
            for _ in range(rng.randint(4, 8)):
                m = self.world.pick(rng, city, STOLEN_LOCAL_MCCS)
                add(m, round(min(590.0, amount_for(rng, m.mcc, 1.0, rng.uniform(1.2, 3.0))), 2),
                    "chip" if card.profile.has_chip else "swipe")
                ts += timedelta(seconds=rng.randint(180, 1200))
        else:   # big_online
            m = self.world.pick(rng, None, RISKY_ONLINE)
            add(m, round(MCCS[5411][1] * c.spend * rng.uniform(25, 70), 2), "online")
        return out


def simulate_population(n_customers: int = 600, days: int = 120, seed: int = 42,
                        end: date = date(2026, 6, 30), fraud_rate: float = 0.004,
                        world: World | None = None) -> list[LabelledTx]:
    """Transactions etiquetees de toute une population, triees par date."""
    world = world or World(seed)
    sim = BehaviourSimulator(world, seed + 1)
    first_day = end - timedelta(days=days - 1)
    rows: list[LabelledTx] = []
    for i in range(n_customers):
        c = sim.customer(f"S{i:04d}", start=first_day)
        rows.extend(sim.legit_days(c, first_day, days))
        for card in c.cards:
            for d in range(7, days):          # une semaine d'historique avant toute fraude
                if sim.rng.random() < fraud_rate:
                    day = first_day + timedelta(days=d)
                    night = sim.rng.random() < 0.35
                    hour = sim.rng.randint(0, 5) if night else sim.rng.randint(6, 23)
                    start = datetime(day.year, day.month, day.day, hour,
                                     sim.rng.randint(0, 59), sim.rng.randint(0, 59))
                    rows.extend(sim.fraud_episode(c, card, start))
    rows.sort(key=lambda r: r.tx.ts)
    return rows


def training_frame(rows: list[LabelledTx], train_share: float = 0.70,
                   validation_share: float = 0.15) -> pd.DataFrame:
    """Table "gold" (memes colonnes que secumon.ml.features.gold) construite en rejouant
    le flux dans l'ordre chronologique : decoupage temporel train / validation / test_a."""
    store = OnlineFeatureStore()
    n = len(rows)
    cut_train, cut_val = int(n * train_share), int(n * (train_share + validation_share))
    records = []
    for i, row in enumerate(rows):
        feats = store.score_and_record(row.tx, row.profile, row.error)
        feats.update(tx_id=i, user_id=row.tx.user_id, card_id=row.tx.card_id, ts=row.tx.ts,
                     split="train" if i < cut_train else "validation" if i < cut_val else "test_a",
                     is_fraud=row.is_fraud, merchant_country=row.tx.merchant_country,
                     is_online=row.tx.is_online, scenario=row.scenario)
        records.append(feats)
    df = pd.DataFrame.from_records(records)
    for c in gold.NUMERIC_FEATURES:
        df[c] = pd.to_numeric(df[c], errors="coerce").astype("float64")
    for c in gold.CATEGORICAL_FEATURES:
        df[c] = df[c].astype(str)
    return df
