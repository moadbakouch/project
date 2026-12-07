"""Cryptogramme EMV (ARQC) transporte dans DE55.

La puce de la carte signe chaque paiement avec une cle propre a la carte, derivee de la cle
maitre de l'emetteur. Une copie de la piste magnetique ne contient pas cette cle : elle ne
peut pas produire de cryptogramme valide. Le compteur ATC augmente a chaque paiement, donc un
cryptogramme enregistre ne peut pas resservir.

DE55 = suite TLV en hexadecimal, avec les etiquettes EMV habituelles :
    9F26 (8 octets)  cryptogramme d'application (ARQC)
    9F36 (2 octets)  compteur de transactions de la carte (ATC)
    9F37 (4 octets)  nombre imprevisible choisi par le terminal
"""
from __future__ import annotations

from dataclasses import dataclass

TAG_ARQC, TAG_ATC, TAG_UN = "9F26", "9F36", "9F37"
LENGTHS = {TAG_ARQC: 8, TAG_ATC: 2, TAG_UN: 4}
ARQC_BYTES = 8


class EmvError(Exception):
    """DE55 absent, mal forme ou incomplet."""


@dataclass(frozen=True)
class IccData:
    arqc: bytes
    atc: int
    unpredictable: bytes


def build_icc(arqc: bytes, atc: int, unpredictable: bytes) -> str:
    parts = ((TAG_ARQC, arqc), (TAG_ATC, atc.to_bytes(2, "big")), (TAG_UN, unpredictable))
    for tag, value in parts:
        if len(value) != LENGTHS[tag]:
            raise EmvError(f"longueur invalide pour {tag}")
    return "".join(f"{tag}{len(value):02X}{value.hex().upper()}" for tag, value in parts)


def parse_icc(text: str | None) -> IccData:
    if not text:
        raise EmvError("aucune donnee de puce (DE55)")
    found, pos, text = {}, 0, text.upper()
    try:
        while pos < len(text):
            tag = text[pos:pos + 4]
            size = int(text[pos + 4:pos + 6], 16)
            value = bytes.fromhex(text[pos + 6:pos + 6 + 2 * size])
            if len(value) != size:
                raise EmvError("DE55 tronque")
            found[tag] = value
            pos += 6 + 2 * size
    except ValueError as exc:
        raise EmvError("DE55 illisible") from exc
    for tag, size in LENGTHS.items():
        if len(found.get(tag, b"")) != size:
            raise EmvError(f"etiquette {tag} absente ou de mauvaise taille")
    return IccData(found[TAG_ARQC], int.from_bytes(found[TAG_ATC], "big"), found[TAG_UN])


def cryptogram_input(amount_cents: int, currency: str | None, unpredictable: bytes,
                     atc: int) -> bytes:
    """Donnees signees par la puce : montant, devise, alea du terminal, compteur."""
    return (f"{amount_cents:012d}{currency or '000'}".encode("ascii") + unpredictable
            + atc.to_bytes(2, "big"))
