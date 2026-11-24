"""Tests du HSM logiciel de demonstration : meme contrat que le HSM PKCS#11."""
import secrets

import pytest
from cryptography.hazmat.primitives.ciphers import algorithms
from cryptography.hazmat.primitives.cmac import CMAC

from secumon.gateway.replay import ReplayGuard
from secumon.gateway.memstore import MemoryStore
from secumon.gateway.server import process_message
from secumon.hsm import pinblock
from secumon.hsm.hsm import HsmKeyNotFound
from secumon.hsm.software import SoftwareHsm
from secumon.iso8583.mac import kcv, sign_message, verify_and_decode
from secumon.iso8583.messages import build_auth_request

PAN = "4111111111111111"


def test_cmac_identique_a_la_reference():
    hsm, value = SoftwareHsm(), secrets.token_bytes(16)
    key = hsm.import_terminal_key("TPE-0001", value)
    reference = CMAC(algorithms.AES(value))
    reference.update(b"message")
    assert key.cmac(b"message") == reference.finalize()
    assert kcv(key) == kcv(value)


def test_la_valeur_des_cles_n_est_jamais_exposee():
    hsm, value = SoftwareHsm(), secrets.token_bytes(16)
    key = hsm.import_terminal_key("TPE-0001", value)
    for obj in (hsm, key):
        for name in dir(obj):
            if name.startswith("__"):
                continue
            attr = getattr(obj, name)
            assert attr != value and value not in (attr if isinstance(attr, (bytes, tuple, list)) else ())
    assert "TAK-TPE-0001" in hsm.labels()


def test_une_cle_un_usage():
    hsm = SoftwareHsm()
    hsm.import_terminal_key("TPE-0001", secrets.token_bytes(16))
    hsm.import_terminal_pin_key("TPE-0001", secrets.token_bytes(16))
    assert not hasattr(hsm.terminal_key("TPE-0001"), "encrypt_block")   # cle MAC : pas de chiffrement
    assert not hasattr(hsm.terminal_pin_key("TPE-0001"), "cmac")        # cle PIN : pas de MAC
    with pytest.raises(HsmKeyNotFound):
        hsm.terminal_key("TPE-9999")
    with pytest.raises(ValueError):
        hsm.import_terminal_key("TPE-0001", secrets.token_bytes(16))    # pas d'ecrasement silencieux


def test_traduction_du_pin_block_tpk_vers_zpk():
    hsm, tpk = SoftwareHsm(), secrets.token_bytes(16)
    hsm_tpk = hsm.import_terminal_pin_key("TPE-0001", tpk)
    zpk = hsm.generate_zone_pin_key()
    block = pinblock.encode("4821", PAN, pinblock.SoftwareAes(tpk))      # cote terminal
    translated = pinblock.translate(block, PAN, hsm_tpk, zpk)            # cote passerelle
    assert pinblock.decode(translated, PAN, hsm.zone_pin_key()) == "4821"
    with pytest.raises(ValueError):
        zpk.encrypt_block(b"trop court")


def test_passerelle_avec_le_hsm_logiciel():
    hsm, value = SoftwareHsm(), secrets.token_bytes(16)
    hsm_key = hsm.import_terminal_key("TPE-0001", value)
    raw = sign_message(build_auth_request(PAN, 15000, "TPE-0001", "MERCHANT0000001"), value)
    response = process_message(raw, "TPE-0001", hsm_key, ReplayGuard(MemoryStore()))
    assert verify_and_decode(response, value)["39"] == "00"
