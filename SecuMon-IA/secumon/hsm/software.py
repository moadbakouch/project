"""HSM LOGICIEL de demonstration : meme interface que secumon.hsm.hsm.Hsm, sans SoftHSM2.

ATTENTION - ce n'est PAS une frontiere de securite : les cles vivent dans la memoire du
processus Python. Il sert uniquement a faire tourner la plateforme de demonstration sur une
machine ou SoftHSM2 n'est pas installe. Les regles du vrai HSM sont reproduites :
- une cle = un usage (TAK : MAC uniquement ; TPK/ZPK : chiffrement de bloc uniquement) ;
- aucune methode ne renvoie la valeur d'une cle (on peut l'UTILISER, jamais la LIRE) ;
- la ZPK est generee a l'interieur et n'en sort jamais.
"""
import hmac
import secrets

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.cmac import CMAC

from secumon.hsm.hsm import ZPK_LABEL, HsmKeyNotFound, key_label

USAGE_MAC, USAGE_PIN, USAGE_EMV = "mac", "pin", "emv"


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

    # --- rotation des cles d'un terminal ---------------------------------------------------
    def rotate_terminal_keys(self, terminal_id: str) -> dict[str, bytes]:
        """Genere de nouvelles TAK et TPK DANS le HSM et detruit les anciennes. Les nouvelles
        cles ne sortent que chiffrees sous l'ANCIENNE TPK du terminal (cle de transport) :
        seul le terminal legitime peut les ouvrir. Renvoie les deux cryptogrammes."""
        transport = self._handle(f"TPK-{terminal_id}", USAGE_PIN)
        self._handle(key_label(terminal_id), USAGE_MAC)        # le terminal doit etre provisionne
        tak, tpk = secrets.token_bytes(16), secrets.token_bytes(16)
        wrapped = {"tak": transport.encrypt_block(tak), "tpk": transport.encrypt_block(tpk)}
        self.__keys[key_label(terminal_id)] = (USAGE_MAC, tak)
        self.__keys[f"TPK-{terminal_id}"] = (USAGE_PIN, tpk)
        return wrapped

    # --- EMV : cle maitre emetteur, cles de carte derivees --------------------------------
    def has_key(self, label: str) -> bool:
        return label in self.__keys

    def generate_issuer_master_key(self, label: str) -> None:
        """Cle maitre de l'emetteur (IMK) : ne sert qu'a deriver les cles de carte."""
        self._store(label, USAGE_EMV, secrets.token_bytes(16))

    def _card_key(self, label: str, pan: str) -> bytes:
        entry = self.__keys.get(label)
        if entry is None or entry[0] != USAGE_EMV:
            raise HsmKeyNotFound(label)
        mac = CMAC(algorithms.AES(entry[1]))
        mac.update(b"EMV-AC" + pan.encode("ascii"))
        return mac.finalize()

    def card_application(self, label: str, pan: str):
        """Personnalisation : la « puce » de la carte. Elle sait signer un paiement avec la
        cle de la carte (derivee de l'IMK et du numero), mais ne montre jamais cette cle."""
        key = self._card_key(label, pan)

        def sign(data: bytes) -> bytes:
            mac = CMAC(algorithms.AES(key))
            mac.update(data)
            return mac.finalize()
        return _MacHandle(sign)

    def verify_cryptogram(self, label: str, pan: str, data: bytes, cryptogram: bytes) -> bool:
        """Verifie un ARQC : la cle de la carte est re-derivee et comparee DANS le HSM."""
        mac = CMAC(algorithms.AES(self._card_key(label, pan)))
        mac.update(data)
        return hmac.compare_digest(mac.finalize()[:len(cryptogram)], cryptogram) and len(cryptogram) >= 8

    # --- cles MAC nommees (ex. PVK de la banque emettrice) --------------------------------
    def generate_mac_key(self, label: str):
        self._store(label, USAGE_MAC, secrets.token_bytes(16))
        return self.mac_key(label)

    def mac_key(self, label: str):
        return self._handle(label, USAGE_MAC)
