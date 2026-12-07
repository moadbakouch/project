"""Export des alertes vers l'exterieur (M5) : SIEM en syslog RFC 5424 (UDP) et webhook JSON
signe (HMAC-SHA256), par exemple pour un outil de messagerie d'equipe.

- l'envoi ne bloque jamais le traitement des alertes : file d'attente + fil d'envoi dedie ;
- chaque message a une ligne dans la boite d'envoi (en attente, envoye, echec, tentatives) ;
- un recepteur en panne donne un echec visible, rejouable a la main ;
- le secret du webhook n'est jamais relu par l'API (seulement "present / absent").
"""

from __future__ import annotations

import hashlib
import hmac
import json
import queue
import secrets
import socket
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Callable
from urllib.parse import urlparse

FACILITY_LOG_AUDIT = 13
SYSLOG_SEVERITY = {"critical": 2, "high": 3, "medium": 4, "low": 5}
SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}
SD_ID = "secumon@32473"          # 32473 : numero d'entreprise reserve aux exemples (RFC 5612)
APP_NAME = "secumon-ia"
MAX_ATTEMPTS = 3
OUTBOX_SIZE = 200
SIGNATURE_HEADER = "X-SecuMon-Signature"
TIMESTAMP_HEADER = "X-SecuMon-Timestamp"


class SiemError(Exception):
    pass


def _sd_escape(value) -> str:
    return str(value).replace("\\", "\\\\").replace('"', '\\"').replace("]", "\\]")


def syslog_line(alert: dict, hostname: str = "secubank", now: datetime | None = None) -> str:
    """Alerte -> message RFC 5424 : <PRI>1 DATE HOTE APPLI PROCID MSGID [DONNEES] BOM MESSAGE."""
    now = now or datetime.now(timezone.utc)
    pri = FACILITY_LOG_AUDIT * 8 + SYSLOG_SEVERITY.get(alert.get("severity"), 5)
    stamp = now.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    fields = {"alert": alert.get("id"), "rule": alert.get("rule"), "severity": alert.get("severity"),
              "category": alert.get("category"), "source": alert.get("source"),
              "sourceKind": alert.get("source_kind"), "count": alert.get("count", 1)}
    data = " ".join(f'{k}="{_sd_escape(v)}"' for k, v in fields.items() if v is not None)
    return (f"<{pri}>1 {stamp} {hostname} {APP_NAME} - {alert.get('rule') or '-'} "
            f"[{SD_ID} {data}] ﻿{alert.get('title') or ''}")


def sign(secret: str, timestamp: str, body: bytes) -> str:
    """Signature du webhook : HMAC-SHA256 de "horodatage.corps" (empeche le rejeu d'un corps)."""
    mac = hmac.new(secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256)
    return "sha256=" + mac.hexdigest()


def verify_signature(secret: str, timestamp: str, body: bytes, signature: str) -> bool:
    return hmac.compare_digest(sign(secret, timestamp, body), signature or "")


class SiemExporter:
    def __init__(self, clock: Callable[[], float] = time.time, timeout: float = 3.0,
                 retry_delay: float = 0.2):
        self.clock, self.timeout, self.retry_delay = clock, timeout, retry_delay
        self.syslog = {"enabled": False, "host": "127.0.0.1", "port": 514}
        self.webhook = {"enabled": False, "url": ""}
        self.min_severity = "medium"
        self._secret: str | None = None
        self.outbox: list[dict] = []
        self._n = 0
        self._lock = threading.Lock()
        self._queue: queue.Queue = queue.Queue()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="siem-export", daemon=True)
        self._thread.start()

    # --- configuration --------------------------------------------------------------------------
    def config(self) -> dict:
        return {"syslog": dict(self.syslog),
                "webhook": {**self.webhook, "has_secret": self._secret is not None},
                "min_severity": self.min_severity}

    def configure(self, *, syslog: dict | None = None, webhook: dict | None = None,
                  min_severity: str | None = None) -> str | None:
        """Renvoie le secret du webhook s'il vient d'etre genere (affiche une seule fois)."""
        generated = None
        if min_severity is not None:
            if min_severity not in SEVERITY_RANK:
                raise SiemError("Gravité minimale inconnue")
            self.min_severity = min_severity
        if syslog is not None:
            host, port = str(syslog.get("host") or "").strip(), int(syslog.get("port") or 0)
            if syslog.get("enabled") and (not host or not 1 <= port <= 65535):
                raise SiemError("Syslog : adresse et port (1 à 65535) obligatoires")
            self.syslog = {"enabled": bool(syslog.get("enabled")), "host": host or "127.0.0.1",
                           "port": port or 514}
        if webhook is not None:
            url = str(webhook.get("url") or "").strip()
            if webhook.get("enabled"):
                parsed = urlparse(url)
                if parsed.scheme not in ("http", "https") or not parsed.netloc:
                    raise SiemError("Webhook : l'adresse doit commencer par http:// ou https://")
            if webhook.get("secret"):
                if len(str(webhook["secret"])) < 16:
                    raise SiemError("Webhook : le secret doit contenir au moins 16 caractères")
                self._secret = str(webhook["secret"])
            elif webhook.get("enabled") and self._secret is None:
                self._secret = generated = secrets.token_hex(24)
            self.webhook = {"enabled": bool(webhook.get("enabled")), "url": url}
        return generated

    # --- emission -------------------------------------------------------------------------------
    def on_alert(self, alert, fresh: bool) -> None:
        """Abonne du SOC : seules les NOUVELLES alertes partent (pas les regroupements)."""
        if fresh and SEVERITY_RANK.get(alert.severity, 0) >= SEVERITY_RANK[self.min_severity]:
            self.publish(alert.to_dict())

    def publish(self, alert: dict, kind: str = "alert") -> list[dict]:
        entries = []
        if self.syslog["enabled"]:
            entries.append(self._enqueue("syslog", alert, kind,
                                         f"{self.syslog['host']}:{self.syslog['port']}"))
        if self.webhook["enabled"]:
            entries.append(self._enqueue("webhook", alert, kind, self.webhook["url"]))
        return entries

    def _enqueue(self, channel: str, alert: dict, kind: str, target: str) -> dict:
        with self._lock:
            self._n += 1
            entry = {"id": f"OUT-{self._n:05d}", "ts": _iso(self.clock()), "channel": channel,
                     "kind": kind, "alert": alert.get("id"), "title": alert.get("title"),
                     "severity": alert.get("severity"), "target": target, "status": "queued",
                     "attempts": 0, "error": None, "sent_at": None, "preview": None}
            self.outbox.append(entry)
            del self.outbox[:-OUTBOX_SIZE]
        self._queue.put((entry, alert))
        return entry

    def retry(self, entry_id: str) -> dict:
        entry = next((e for e in self.outbox if e["id"] == entry_id), None)
        if entry is None:
            raise SiemError("Message introuvable")
        if entry["status"] != "failed":
            raise SiemError("Seul un envoi en échec peut être relancé")
        entry.update(status="queued", attempts=0, error=None)
        self._queue.put((entry, entry["_alert"]))
        return entry

    def public_outbox(self) -> list[dict]:
        return [{k: v for k, v in e.items() if not k.startswith("_")} for e in reversed(self.outbox)]

    # --- fil d'envoi ----------------------------------------------------------------------------
    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                entry, alert = self._queue.get(timeout=0.2)
            except queue.Empty:
                continue
            try:
                self._deliver(entry, alert)
            finally:
                self._queue.task_done()

    def _deliver(self, entry: dict, alert: dict) -> None:
        entry["_alert"] = alert
        for attempt in range(1, MAX_ATTEMPTS + 1):
            entry["attempts"] = attempt
            try:
                if entry["channel"] == "syslog":
                    entry["preview"] = self._send_syslog(alert, entry["target"])
                else:
                    entry["preview"] = self._send_webhook(alert, entry)
                entry.update(status="sent", error=None, sent_at=_iso(self.clock()))
                return
            except Exception as exc:        # un recepteur defaillant ne doit rien casser
                entry["error"] = _explain(exc)
                if self._stop.wait(self.retry_delay * attempt):
                    break
        entry["status"] = "failed"

    def _send_syslog(self, alert: dict, target: str) -> str:
        host, _, port = target.rpartition(":")
        line = syslog_line(alert)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(self.timeout)
            sock.sendto(line.encode("utf-8"), (host, int(port)))
        return line

    def _send_webhook(self, alert: dict, entry: dict) -> str:
        if self._secret is None:
            raise SiemError("secret du webhook absent")
        body = json.dumps({"type": entry["kind"], "id": entry["id"], "sent_at": _iso(self.clock()),
                           "alert": alert}, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        timestamp = str(int(self.clock()))
        request = urllib.request.Request(entry["target"], data=body, method="POST", headers={
            "Content-Type": "application/json; charset=utf-8", "User-Agent": APP_NAME,
            TIMESTAMP_HEADER: timestamp, SIGNATURE_HEADER: sign(self._secret, timestamp, body)})
        with urllib.request.urlopen(request, timeout=self.timeout) as response:  # nosec B310 - http(s) verifie
            if not 200 <= response.status < 300:
                raise SiemError(f"réponse HTTP {response.status}")
        return body.decode("utf-8")[:400]

    def flush(self, timeout: float = 10.0) -> bool:
        """Attend que la file soit videe (tests, bouton "envoyer un test")."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self._queue.unfinished_tasks == 0:
                return True
            time.sleep(0.01)
        return False

    def close(self) -> None:
        self._stop.set()


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="seconds")


def _explain(exc: Exception) -> str:
    if isinstance(exc, urllib.error.HTTPError):
        return f"réponse HTTP {exc.code}"
    if isinstance(exc, urllib.error.URLError):
        return f"récepteur injoignable ({exc.reason})"
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return "délai dépassé"
    return str(exc) or type(exc).__name__
