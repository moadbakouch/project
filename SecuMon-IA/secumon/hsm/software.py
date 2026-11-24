"""HSM LOGICIEL de demonstration : meme interface que secumon.hsm.hsm.Hsm, sans SoftHSM2.

ATTENTION - ce n'est PAS une frontiere de securite : les cles vivent dans la memoire du
processus Python. Il sert uniquement a faire tourner la plateforme de demonstration sur une
machine ou SoftHSM2 n'est pas installe. Les regles du vrai HSM sont reproduites :
- une cle = un usage (TAK : MAC uniquement ; TPK/ZPK : chiffrement de bloc uniquement) ;
- aucune methode ne renvoie la valeur d'une cle (on peut l'UTILISER, jamais la LIRE) ;
- la ZPK est generee a l'interieur et n'en sort jamais.
"""
import secrets

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.cmac import CMAC

from secumon.hsm.hsm import ZPK_LABEL, HsmKeyNotFound, key_label

USAGE_MAC, USAGE_PIN = "mac", "pin"


class _MacHandle:
    """Poignee sur une cle MAC : expose cmac(), jamais la valeur."""

    __slots__ = ("_sign",)

    def __init__(self, sign):
        self._sign = sign

    def cmac(self, data: bytes) -> bytes:
        return self._sign(data)


class _AesHandle:
    """Poignee sur une cle PIN : chiffre/dechiffre UN bloc de 16 octets, jamais la valeur."""

    __slots__ = ("_enc", "_dec")

    def __init__(self, enc, dec):
        self._enc, self._dec = enc, dec

    def encrypt_block(self, data: bytes) -> bytes:
        return self._enc(data)

    def decrypt_block(self, data: bytes) -> bytes:
        return self._dec(data)


class SoftwareHsm:
    def __init__(self):
        self.__keys: dict[str, tuple[str, bytes]] = {}   # label -> (usage, valeur)

    # --- interne -------------------------------------------------------------------
    def _store(self, label: str, usage: str, value: bytes) -> None:
        if len(value) not in (16, 24, 32):
            raise ValueError("cle AES : 16, 24 ou 32 octets")
        if label in self.__keys:
            raise ValueError(f"cle deja presente : {label} (la supprimer avant de la remplacer)")
        self.__keys[label] = (usage, bytes(value))

    def _handle(self, label: str, usage: str):
        entry = self.__keys.get(label)
        if entry is None or entry[0] != usage:
            raise HsmKeyNotFound(label)
        value = entry[1]
        if usage == USAGE_MAC:
            def sign(data: bytes) -> bytes:
                mac = CMAC(algorithms.AES(value))
                mac.update(data)
                return mac.finalize()
            return _MacHandle(sign)

        def one_block(data: bytes, encrypt: bool) -> bytes:
            if len(data) != 16:
                raise ValueError("un seul bloc de 16 octets")
            cipher = Cipher(algorithms.AES(value), modes.ECB())  # nosemgrep  # nosec B305
            op = cipher.encryptor() if encrypt else cipher.decryptor()
            return op.update(data) + op.finalize()
        return _AesHandle(lambda d: one_block(d, True), lambda d: one_block(d, False))

    # --- interface identique a Hsm ---------------------------------------------------
    def close(self) -> None:
        self.__keys.clear()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def labels(self) -> list[str]:
        """Inventaire des cles (noms et usages uniquement, jamais les valeurs)."""
        return sorted(self.__keys)

    def terminal_key(self, terminal_id: str):
        return self._handle(key_label(terminal_id), USAGE_MAC)

    def import_terminal_key(self, terminal_id: str, value: bytes):
        self._store(key_label(terminal_id), USAGE_MAC, value)
        return self.terminal_key(terminal_id)

    def delete_terminal_key(self, terminal_id: str) -> None:
        self.__keys.pop(key_label(terminal_id), None)

    def delete_key(self, label: str) -> None:
        self.__keys.pop(label, None)

    def import_terminal_pin_key(self, terminal_id: str, value: bytes):
        self._store(f"TPK-{terminal_id}", USAGE_PIN, value)
        return self.terminal_pin_key(terminal_id)

    def terminal_pin_key(self, terminal_id: str):
        return self._handle(f"TPK-{terminal_id}", USAGE_PIN)

    def generate_zone_pin_key(self):
        self._store(ZPK_LABEL, USAGE_PIN, secrets.token_bytes(16))
        return self.zone_pin_key()

    def zone_pin_key(self):
        return self._handle(ZPK_LABEL, USAGE_PIN)

    # --- cles MAC nommees (ex. PVK de la banque emettrice) --------------------------------
    def generate_mac_key(self, label: str):
        self._store(label, USAGE_MAC, secrets.token_bytes(16))
        return self.mac_key(label)

    def mac_key(self, label: str):
        return self._handle(label, USAGE_MAC)
