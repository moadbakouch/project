"""Le VRAI serveur (python -m bankapp, uvicorn) doit faire passer un paiement en mTLS.
Ce test existe parce que la boucle uvloop, choisie par defaut par uvicorn, cassait le
start_tls de la passerelle : les tests en memoire ne le voyaient pas."""
import json
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _call(port, path, body=None, token=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(f"http://127.0.0.1:{port}/api{path}", headers=headers,
                                     data=json.dumps(body).encode() if body is not None else None)
    with urllib.request.urlopen(request, timeout=20) as response:   # nosec B310 - boucle locale
        return json.loads(response.read())


def test_paiement_sur_le_serveur_reel(tmp_path):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = subprocess.Popen([sys.executable, "-m", "bankapp", "--port", str(port),
                               "--data-dir", str(tmp_path)], cwd=ROOT,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(120):
            try:
                _call(port, "/health")
                break
            except (urllib.error.URLError, ConnectionError):
                assert server.poll() is None, "le serveur s'est arrete au demarrage"
                time.sleep(0.5)
        else:
            raise AssertionError("le serveur ne repond pas")
        token = _call(port, "/auth/login", {"username": "amina", "password": "demo1234"})["token"]
        card = _call(port, "/overview", token=token)["cards"][0]["id"]
        trace = _call(port, "/pay", {"card_id": card, "merchant_id": "SB-MARCHE-CASA",
                                     "amount": 99.0, "method": "chip", "pin": "4821"}, token)["trace"]
        assert trace["tls"] == {"connected": True, "version": "TLSv1.3",
                                "cipher": trace["tls"]["cipher"], "error": None}
        assert trace["result"]["approved"] and trace["elapsed_ms"] < 2000
    finally:
        server.terminate()
        server.wait(timeout=10)
