"""Mise en forme francaise des nombres affiches a l'utilisateur (1 234,56) et accords simples."""

from __future__ import annotations

THIN_SPACE = " "      # espace fine insecable, comme Intl.NumberFormat("fr-FR")


def num(value: float, decimals: int = 0) -> str:
    """12345.6 -> '12 346' ; num(12345.6, 2) -> '12 345,60'."""
    return f"{value:,.{decimals}f}".replace(",", THIN_SPACE).replace(".", ",")


def money(value: float) -> str:
    return num(value, 2)


def plural(count: float, singular: str, plural_form: str | None = None) -> str:
    """plural(1, 'tentative') -> '1 tentative' ; plural(3, 'tentative') -> '3 tentatives'."""
    word = singular if abs(count) < 2 else (plural_form or singular + "s")
    return f"{num(count)} {word}"
