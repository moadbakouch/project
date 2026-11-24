"""Tests du journal inviolable (chaine d'empreintes)."""
import json

from secumon.gateway.events import EventLog, verify_chain

KEY = b"k" * 32


def _log(tmp_path, n=5, key=KEY):
    log = EventLog(str(tmp_path / "events.jsonl"), chain_key=key)
    for i in range(n):
        log.write(type="transaction", amount=10.0 * (i + 1), response_code="00")
    return log


def _rewrite(log, index, **changes):
    lines = log.path.read_text().splitlines()
    event = json.loads(lines[index])
    event.update(changes)
    lines[index] = json.dumps(event)
    log.path.write_text("\n".join(lines) + "\n")


def test_chaine_intacte(tmp_path):
    log = _log(tmp_path)
    assert verify_chain(log.path, KEY) == {"ok": True, "count": 5, "broken_at": None,
                                           "reason": None, "code": None}


def test_modification_detectee_a_la_bonne_ligne(tmp_path):
    log = _log(tmp_path)
    _rewrite(log, 2, amount=1.0)
    result = verify_chain(log.path, KEY)
    assert result["ok"] is False and result["broken_at"] == 3 and result["code"] == "content"


def test_suppression_detectee(tmp_path):
    log = _log(tmp_path)
    lines = log.path.read_text().splitlines()
    del lines[1]
    log.path.write_text("\n".join(lines) + "\n")
    result = verify_chain(log.path, KEY)
    assert result["ok"] is False and result["broken_at"] == 2 and result["code"] == "sequence"


def test_sans_la_cle_impossible_de_recalculer_la_chaine(tmp_path):
    log = _log(tmp_path)
    # L'attaquant modifie une ligne ET recalcule toutes les empreintes, mais sans la cle.
    forged = EventLog(str(tmp_path / "forged.jsonl"), chain_key=None)
    for line in log.path.read_text().splitlines():
        event = {k: v for k, v in json.loads(line).items() if k not in ("seq", "prev", "hash", "ts")}
        event["amount"] = 1.0
        forged.write(**event)
    assert verify_chain(forged.path, None)["ok"] is True       # coherent pour qui n'a pas la cle
    assert verify_chain(forged.path, KEY)["ok"] is False       # mais refuse avec la vraie cle


def test_reprise_apres_redemarrage(tmp_path):
    _log(tmp_path, 3)
    again = EventLog(str(tmp_path / "events.jsonl"), chain_key=KEY)
    again.write(type="security", reason="REPLAY")
    assert verify_chain(again.path, KEY)["count"] == 4 and verify_chain(again.path, KEY)["ok"]


def test_abonnes_recoivent_les_evenements_meme_si_l_un_plante(tmp_path):
    log, seen = EventLog(str(tmp_path / "e.jsonl")), []
    log.subscribe(lambda e: 1 / 0)
    log.subscribe(seen.append)
    log.write(type="security", reason="REPLAY")
    assert seen[0]["reason"] == "REPLAY" and seen[0]["seq"] == 1
    assert log.last_seq == 1
