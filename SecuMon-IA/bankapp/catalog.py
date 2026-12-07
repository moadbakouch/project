"""Catalogue de la demonstration : terminaux, commercants nommes et clients fictifs.
Tout est invente (noms, numeros de carte de TEST, codes PIN de TEST)."""

from __future__ import annotations

from dataclasses import dataclass

from secumon.fraud.synthetic import CITIES, Merchant

BANK_NAME = "SecuBank"
CURRENCY = "MAD"
CURRENCY_NUMERIC = "504"       # ISO 4217 : dirham marocain


@dataclass(frozen=True)
class TerminalSpec:
    id: str                 # = CN du certificat = DE41 (8 caracteres)
    kind: str               # pos | atm | ecom
    label: str
    city: str | None
    provisioned: bool = True


TERMINALS = [
    TerminalSpec("TPE-0001", "pos", "Marché Central - caisse 1", "Casablanca"),
    TerminalSpec("TPE-0002", "pos", "Café des Oudayas - comptoir", "Rabat"),
    TerminalSpec("TPE-0003", "pos", "Station Atlas - pompe 4", "Casablanca"),
    TerminalSpec("TPE-0004", "pos", "ElectroMaroc - accueil", "Casablanca"),
    TerminalSpec("TPE-0005", "pos", "Pharmacie Al Amal", "Rabat"),
    TerminalSpec("GAB-0001", "atm", "GAB SecuBank - Maarif", "Casablanca"),
    TerminalSpec("WEB-0001", "ecom", "Passerelle de paiement e-commerce", None),
    TerminalSpec("TPE-0101", "pos", "Galerie Lumière - Paris", "Paris"),
    TerminalSpec("TPE-0102", "pos", "Zoloto Jewellery - Moscou", "Moscou"),
    TerminalSpec("GAB-0103", "atm", "Distributeur - Lagos", "Lagos"),
    TerminalSpec("TPE-0104", "pos", "Riad Souvenirs - Marrakech", "Marrakech"),
    # Certificat valide mais ceremonie de cles jamais faite (scenario "terminal non provisionne")
    TerminalSpec("GAB-0002", "atm", "Nouveau GAB (pas encore provisionné)", "Casablanca", False),
]
TERMINAL_BY_ID = {t.id: t for t in TERMINALS}


def _shop(mid: str, name: str, mcc: int, city: str | None) -> Merchant:
    if city is None:
        return Merchant(mid, name, mcc, None, None, None, None)
    country, lat, lon = CITIES[city]
    return Merchant(mid, name, mcc, city, country, lat, lon)


# (commercant, terminal qui encaisse pour lui)
MERCHANTS: list[tuple[Merchant, str]] = [
    (_shop("SB-MARCHE-CASA", "Marché Central", 5411, "Casablanca"), "TPE-0001"),
    (_shop("SB-CAFE-RABAT", "Café des Oudayas", 5814, "Rabat"), "TPE-0002"),
    (_shop("SB-FUEL-CASA", "Station Atlas", 5541, "Casablanca"), "TPE-0003"),
    (_shop("SB-ELEC-CASA", "ElectroMaroc", 5732, "Casablanca"), "TPE-0004"),
    (_shop("SB-PHARMA-RBT", "Pharmacie Al Amal", 5912, "Rabat"), "TPE-0005"),
    (_shop("SB-ATM-CASA", "GAB SecuBank Maarif", 6011, "Casablanca"), "GAB-0001"),
    (_shop("SB-WEB-SOUK", "Souk Online", 5999, None), "WEB-0001"),
    (_shop("SB-WEB-STREAM", "StreamBox", 4899, None), "WEB-0001"),
    (_shop("SB-WEB-TELCO", "Recharge Mobile", 4814, None), "WEB-0001"),
    (_shop("SB-WEB-GIFT", "GiftCardHub", 5947, None), "WEB-0001"),
    (_shop("SB-WEB-CRYPTO", "CryptoQuick", 6051, None), "WEB-0001"),
    (_shop("SB-WEB-TECH", "MegaTech Store", 5732, None), "WEB-0001"),
    (_shop("SB-PARIS-MODE", "Galerie Lumière", 5651, "Paris"), "TPE-0101"),
    (_shop("SB-MOSCOW-GOLD", "Zoloto Jewellery", 5944, "Moscou"), "TPE-0102"),
    (_shop("SB-LAGOS-ATM", "Distributeur Lagos", 6011, "Lagos"), "GAB-0103"),
    (_shop("SB-MRK-RIAD", "Riad Souvenirs", 5993, "Marrakech"), "TPE-0104"),
]
MERCHANT_TERMINAL = {m.id: t for m, t in MERCHANTS}


@dataclass(frozen=True)
class Persona:
    username: str
    name: str
    role: str                     # customer | analyst
    password: str                 # mot de passe de DEMONSTRATION, affiche sur l'ecran de connexion
    city: str | None = None
    pan_prefix: str | None = None   # BIN de test + chiffres, complete par la cle de Luhn
    pin: str | None = None          # PIN de TEST
    brand: str = "visa"
    card_type: str = "debit"
    income: float = 0.0
    birth_year: int = 1990
    balance: float = 0.0
    savings: float | None = None
    spend: float = 1.0
    rate: float = 1.4
    soc_role: str | None = None     # analyst | lead | auditor (comptes de la console)


PERSONAS = [
    Persona("amina", "Amina Bennani", "customer", "demo1234", city="Casablanca",
            pan_prefix="411111004821337", pin="4821", brand="visa", card_type="debit",
            income=186_000, birth_year=1994, balance=24_350.75, savings=58_200.00,
            spend=1.1, rate=1.6),
    Persona("youssef", "Youssef Alaoui", "customer", "demo1234", city="Rabat",
            pan_prefix="555555107350912", pin="7350", brand="mastercard", card_type="credit",
            income=264_000, birth_year=1987, balance=41_120.40, spend=1.4, rate=1.3),
    Persona("analyst", "Salma Idrissi", "analyst", "soc-demo", soc_role="analyst"),
    Persona("lead", "Karim Tazi", "analyst", "soc-lead", soc_role="lead"),
    Persona("auditor", "Nadia Berrada", "analyst", "soc-audit", soc_role="auditor"),
]
PERSONA_BY_USERNAME = {p.username: p for p in PERSONAS}
