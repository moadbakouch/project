"""Lot D (PLAN.md) : incidents, roles et piste d'audit, export SIEM, tableaux de bord."""
import json
import re
import socket
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from fastapi.testclient import TestClient

from bankapp.api import create_app
from bankapp.state import DemoState
from secumon.gateway.blocklist import TerminalBlocklist
from secumon.ids.detector import Alert
from secumon.soc.center import SocCenter
from secumon.soc.incidents import IncidentBook, IncidentError
from secumon.soc.metrics import SocMetrics
from secumon.soc.siem import (SIGNATURE_HEADER, TIMESTAMP_HEADER, SiemExporter, sign, syslog_line,
                              verify_signature)

RFC5424 = re.compile(r'^<(\d{1,3})>1 (\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z) (\S+) (\S+) (\S+) (\S+) '
                     r'\[secumon@32473 ((?:\w+="(?:[^"\\\]]|\\.)*" ?)+)\] \ufeff(.*)$')


@pytest.fixture(scope="module")
def app_state(tmp_path_factory):
    return DemoState(tmp_path_factory.mktemp("bankapp-soc"))


@pytest.fixture(scope="module")
def client(app_state):
    with TestClient(create_app(app_state)) as c:
        yield c


def _login(client, username, password):
    response = client.post("/api/auth/login", json={"username": username, "password": password})
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['token']}"}


@pytest.fixture
def analyst(client):
    headers = _login(client, "analyst", "soc-demo")
    assert client.post("/api/lab/reset", headers=headers).status_code == 200
    return headers


@pytest.fixture
def lead(client, analyst):
    return _login(client, "lead", "soc-lead")


@pytest.fixture
def auditor(client, analyst):
    return _login(client, "auditor", "soc-audit")


def _run(client, headers, scenario, victim="amina"):
    response = client.post("/api/lab/run", headers=headers, json={"scenario": scenario, "victim": victim})
    assert response.status_code == 200, response.text
    return response.json()


def _alert(n=1, severity="high", source="TPE-0001", rule="MESSAGE_TAMPERING", title="Message altéré"):
    return Alert(id=f"AL-{n:05d}", rule=rule, severity=severity, title=title, description="d",
                 recommendation="r", category="message", source=source, source_kind="terminal",
                 ts="2026-01-01T00:00:00+00:00", last_ts="2026-01-01T00:00:00+00:00")


class _Clock:
    def __init__(self, now=1_800_000_000.0):
        self.now = now

    def __call__(self):
        return self.now


# --- 21. incidents ---------------------------------------------------------------------------------
def test_correlation_des_alertes_en_incidents():
    book = IncidentBook(_Clock())
    assert book.on_alert(_alert(1, "low"), True) is None            # faible : pas d'incident
    first = book.on_alert(_alert(2, "high"), True)
    assert first.alerts == ["AL-00002"] and first.severity == "high" and first.status == "open"
    assert book.on_alert(_alert(2, "high"), False) is None          # regroupement : rien de neuf
    same = book.on_alert(_alert(3, "critical"), True)               # meme source : meme incident
    assert same is first and first.severity == "critical" and first.alerts == ["AL-00002", "AL-00003"]
    low = book.on_alert(_alert(4, "low"), True)                     # incident ouvert : rattachee
    assert low is first
    other = book.on_alert(_alert(5, "high", source="TPE-0002"), True)
    assert other is not first and book.open_count() == 2
    kinds = [t["kind"] for t in first.timeline]
    assert kinds == ["created", "alert", "alert", "severity", "alert"]


def test_cycle_de_vie_d_un_incident_et_droits():
    book, known = IncidentBook(_Clock()), lambda u: u in ("salma", "karim")
    incident = book.on_alert(_alert(1), True)
    with pytest.raises(IncidentError) as refused:
        book.assign(incident.id, "karim", "salma", "analyst", known)
    assert refused.value.status == 403
    with pytest.raises(IncidentError):
        book.assign(incident.id, "inconnu", "karim", "lead", known)
    book.assign(incident.id, "salma", "salma", "analyst", known)
    assert incident.assignee == "salma" and incident.status == "investigating"
    book.comment(incident.id, "  Vu avec le commerçant  ", "salma")
    assert incident.timeline[-1]["text"] == "Vu avec le commerçant"
    book.escalate(incident.id, "Terminal compromis", "salma")
    assert incident.status == "escalated"
    with pytest.raises(IncidentError) as refused:
        book.resolve(incident.id, "true_positive", "", "salma", "analyst")
    assert refused.value.status == 403
    book.resolve(incident.id, "true_positive", "clés changées", "karim", "lead")
    assert incident.status == "resolved" and incident.resolved_by == "karim"
    with pytest.raises(IncidentError):
        book.comment(incident.id, "", "salma")
    with pytest.raises(IncidentError):
        book.escalate(incident.id, "trop tard", "salma")
    # Une nouvelle alerte de la meme source ouvre un NOUVEL incident ; l'ancien ne peut plus rouvrir.
    second = book.on_alert(_alert(2), True)
    assert second is not incident
    with pytest.raises(IncidentError):
        book.reopen(incident.id, "karim")
    book.resolve(second.id, "duplicate", "", "salma", "analyst")
    assert book.reopen(incident.id, "karim").status == "investigating"


def test_incident_ouvert_par_une_attaque_reelle(client, analyst, lead):
    result = _run(client, analyst, "mac_bruteforce")
    critical = next(a for a in result["alerts"] if a["rule"] == "MAC_BRUTE_FORCE")
    data = client.get("/api/soc/incidents", headers=analyst).json()
    incident = next(i for i in data["incidents"] if critical["id"] in i["alerts"])
    assert incident["severity"] == "critical" and incident["source"] == "TPE-0003"
    assert incident["created_by"] == "système" and data["open"] >= 1
    # L'action de l'agent de reponse est dans la chronologie, bien qu'elle precede le rattachement.
    assert any(t["kind"] == "response" and "QUARANTINE_TERMINAL" in t["text"] and t["by"] == "agent de réponse"
               for t in incident["timeline"])
    url = f"/api/soc/incidents/{incident['id']}"
    assert client.post(f"{url}/assign", headers=analyst, json={"assignee": "lead"}).status_code == 403
    assert client.post(f"{url}/assign", headers=analyst, json={"assignee": "amina"}).status_code == 400
    taken = client.post(f"{url}/assign", headers=analyst, json={"assignee": "analyst"}).json()
    assert taken["assignee"] == "analyst" and taken["status"] == "investigating"
    assert client.post(f"{url}/assign", headers=lead, json={"assignee": "analyst"}).status_code == 200
    assert client.post(f"{url}/comment", headers=analyst, json={"text": "Terminal inspecté"}).status_code == 200
    assert client.post(f"{url}/escalate", headers=analyst, json={"reason": "Clés à changer"}).json()["status"] == "escalated"
    body = {"resolution": "true_positive", "note": "clés renouvelées"}
    assert client.post(f"{url}/resolve", headers=analyst, json=body).status_code == 403
    done = client.post(f"{url}/resolve", headers=lead, json=body).json()
    assert done["status"] == "resolved" and done["resolved_by"] == "lead"
    assert all(a["status"] == "acknowledged" for a in done["alert_items"])
    kinds = [t["kind"] for t in done["timeline"]]
    assert kinds.index("assigned") < kinds.index("comment") < kinds.index("escalated") < kinds.index("resolved")
    assert client.post(f"{url}/reopen", headers=lead).json()["status"] == "investigating"
    assert client.get("/api/soc/me", headers=lead).json()["open_incidents"] >= 1
    assert client.post("/api/soc/incidents/INC-99999/comment", headers=analyst,
                       json={"text": "x"}).status_code == 404


def test_incident_manuel_et_dossier_de_revue(client, analyst):
    _run(client, analyst, "fuzzing")                       # alertes faible et moyenne : pas d'incident
    data = client.get("/api/soc/incidents", headers=analyst).json()
    loose = [a for a in data["unlinked_alerts"] if a["source"] == "TPE-0003"]
    assert loose and not any(i["source"] == "TPE-0003" for i in data["incidents"])
    created = client.post("/api/soc/incidents", headers=analyst, json={
        "title": "Fuzzing sur la station", "severity": "medium", "alert_ids": [loose[0]["id"]]}).json()
    assert created["alerts"] == [loose[0]["id"]] and created["created_by"] == "analyst"
    again = client.post("/api/soc/incidents", headers=analyst, json={
        "title": "Doublon", "alert_ids": [loose[0]["id"]]})
    assert again.status_code == 400 and "déjà" in again.json()["detail"]
    if len(loose) > 1:
        attached = client.post(f"/api/soc/incidents/{created['id']}/attach", headers=analyst,
                               json={"alert_id": loose[1]["id"]}).json()
        assert loose[1]["id"] in attached["alerts"]

    _run(client, analyst, "cnp_burst")                     # un paiement accepte part en revue
    cases = [c for c in client.get("/api/soc/reviews", headers=analyst).json() if c["status"] == "pending"]
    assert cases, "le scenario doit produire au moins un dossier de revue"
    incidents = client.get("/api/soc/incidents", headers=analyst).json()["incidents"]
    linked = next(i for i in incidents if cases[0]["id"] in i["reviews"])
    assert linked["source"] == cases[0]["card"] and linked["review_items"][0]["amount"] == cases[0]["amount"]
    client.post(f"/api/soc/reviews/{cases[0]['id']}", headers=analyst, json={"verdict": "confirmed_fraud"})
    after = next(i for i in client.get("/api/soc/incidents", headers=analyst).json()["incidents"]
                 if i["id"] == linked["id"])
    assert any(cases[0]["id"] in t["text"] and "confirmed_fraud" in t["text"] for t in after["timeline"])
    # 24 : le paiement accepte puis confirme comme fraude est une perte, au centime pres.
    assert client.get("/api/soc/dashboard", headers=analyst).json()["lost"] == pytest.approx(cases[0]["amount"])


# --- 22. roles et piste d'audit ------------------------------------------------------------------------
def test_auditeur_en_lecture_seule_sur_toute_la_console(client, analyst, auditor):
    _run(client, analyst, "strip_mac")
    alert = client.get("/api/soc/alerts", headers=auditor).json()[0]      # la lecture est permise
    me = client.get("/api/soc/me", headers=auditor).json()
    assert me["soc_role"] == "auditor" and not me["can_write"] and not me["is_lead"]
    for method, path, body in [
            ("post", f"/api/soc/alerts/{alert['id']}/ack", None), ("post", "/api/soc/alerts/ack-all", None),
            ("post", "/api/soc/terminals/TPE-0001/quarantine", {"reason": "x"}),
            ("post", "/api/soc/agent", {"enabled": False}), ("post", "/api/lab/reset", None),
            ("post", "/api/lab/run", {"scenario": "flood"}),
            ("post", "/api/soc/incidents", {"title": "x"}), ("put", "/api/soc/integrations", {}),
            ("delete", "/api/soc/une-route-future", None), ("patch", "/api/soc/une-autre", {})]:
        response = getattr(client, method)(path, headers=auditor, **({"json": body} if body is not None else {}))
        assert response.status_code == 403 and "Lecture seule" in response.json()["detail"], path
    assert client.get("/api/soc/alerts", headers=analyst).json()[0]["status"] == "open"   # rien n'a change
    denied = client.get("/api/soc/trail?user=auditor&outcome=denied", headers=auditor).json()["entries"]
    assert len(denied) == 10 and {e["role"] for e in denied} == {"auditor"}
    assert {"ACK_ALERT", "LAB_RESET", "RUN_SCENARIO", "CONSOLE_WRITE"} <= {e["action"] for e in denied}
    team = {m["username"]: m["soc_role"] for m in client.get("/api/soc/team", headers=auditor).json()}
    assert team == {"analyst": "analyst", "lead": "lead", "auditor": "auditor"}
    users = {u["username"]: u for u in client.get("/api/demo/users").json()}
    assert users["lead"]["soc_role"] == "lead" and users["amina"]["soc_role"] is None


def test_piste_d_audit_qui_a_fait_quoi_et_inviolable(client, app_state, analyst, lead):
    client.post("/api/auth/login", json={"username": "lead", "password": "faux"})
    client.post("/api/auth/login", json={"username": "amina", "password": "demo1234"})   # client : non trace
    _run(client, analyst, "strip_mac")
    alert = client.get("/api/soc/alerts", headers=analyst).json()[0]
    client.post(f"/api/soc/alerts/{alert['id']}/ack", headers=analyst)
    client.post("/api/soc/terminals/TPE-0002/quarantine", headers=lead, json={"reason": "Inspection"})
    client.put("/api/soc/integrations", headers=lead, json={
        "webhook": {"enabled": False, "url": "", "secret": "un-secret-de-plus-de-16"}})
    client.post("/api/soc/alerts/AL-99999/ack", headers=analyst)                          # 404
    amina = _login(client, "amina", "demo1234")
    client.post("/api/lab/reset", headers={})                                             # anonyme
    assert client.post("/api/soc/agent", headers=amina, json={"enabled": False}).status_code == 403

    trail = client.get("/api/soc/trail", headers=analyst).json()
    rows = list(reversed(trail["entries"]))                                               # ordre chronologique
    seen = [(e["user"], e["action"], e["outcome"]) for e in rows]
    assert seen[0] == ("analyst", "LAB_RESET", "ok")          # la remise a zero ouvre la nouvelle piste
    assert ("lead", "LOGIN", "ok") in seen and ("lead", "LOGIN", "denied") in seen
    assert not any(user == "amina" and action == "LOGIN" for user, action, _ in seen)
    assert ("analyst", "RUN_SCENARIO", "ok") in seen and ("analyst", "ACK_ALERT", "ok") in seen
    assert ("analyst", "ACK_ALERT", "error") in seen and ("anonyme", "LAB_RESET", "denied") in seen
    assert ("amina", "AGENT_SWITCH", "denied") in seen
    by_action = {e["action"]: e for e in rows if e["outcome"] == "ok"}
    assert by_action["RUN_SCENARIO"]["target"] == "strip_mac" and by_action["ACK_ALERT"]["target"] == alert["id"]
    quarantine = by_action["QUARANTINE_TERMINAL"]
    assert (quarantine["user"], quarantine["role"], quarantine["target"]) == ("lead", "lead", "TPE-0002")
    assert quarantine["detail"] == {"reason": "Inspection"}
    assert "un-secret" not in json.dumps(rows) and by_action["INTEGRATIONS_UPDATE"]["detail"]["webhook"]["secret"] == "***"
    assert "faux" not in json.dumps(rows) and "demo1234" not in json.dumps(rows)
    assert trail["count"] == len(rows)

    assert client.get("/api/soc/trail/verify", headers=analyst).json()["ok"]
    export = client.get("/api/soc/trail/export", headers=analyst)
    assert export.headers["content-type"].startswith("application/x-ndjson")
    lines = export.text.splitlines()
    assert len(lines) == trail["count"] and json.loads(lines[0])["action"] == "LAB_RESET"
    # Un intrus efface sa trace : la chaine d'empreintes le revele.
    path = app_state.trail.path
    kept = [line for line in path.read_text(encoding="utf-8").splitlines()
            if json.loads(line)["action"] != "QUARANTINE_TERMINAL"]
    path.write_text("\n".join(kept) + "\n", encoding="utf-8")
    broken = client.get("/api/soc/trail/verify", headers=analyst).json()
    assert not broken["ok"] and broken["code"] == "sequence"


# --- 23. export SIEM et webhook ---------------------------------------------------------------------------
class _Receiver:
    """Recepteur HTTP local : garde les requetes recues (corps brut + en-tetes)."""

    def __init__(self, port=0):
        received = self.received = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                received.append(({k.lower(): v for k, v in self.headers.items()}, body))  # en-tetes HTTP : casse libre
                self.send_response(204)
                self.end_headers()

            def log_message(self, *args):
                pass

        HTTPServer.allow_reuse_address = True
        self.server = HTTPServer(("127.0.0.1", port), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def test_format_syslog_rfc_5424_et_signature():
    alert = _alert(7, "critical", title='Sceaux "invalides" ] répétés').to_dict()
    line = syslog_line(alert, now=datetime(2026, 3, 4, 5, 6, 7, 891000, tzinfo=timezone.utc))
    match = RFC5424.match(line)
    assert match, line
    pri, stamp, host, appli, procid, msgid, data, message = match.groups()
    assert int(pri) == 13 * 8 + 2 and stamp == "2026-03-04T05:06:07.891Z"        # log audit, critique
    assert (host, appli, procid, msgid) == ("secubank", "secumon-ia", "-", "MESSAGE_TAMPERING")
    assert 'alert="AL-00007"' in data and 'severity="critical"' in data and 'source="TPE-0001"' in data
    assert message == 'Sceaux "invalides" ] répétés'
    assert 'x="a\\"b\\]"' not in line and syslog_line({"title": "t", "source": 'a"b]'}).count('source="a\\"b\\]"') == 1
    signature = sign("secret-partage-123456", "1700000000", b'{"a":1}')
    assert verify_signature("secret-partage-123456", "1700000000", b'{"a":1}', signature)
    assert not verify_signature("secret-partage-123456", "1700000001", b'{"a":1}', signature)   # rejeu
    assert not verify_signature("secret-partage-123456", "1700000000", b'{"a":2}', signature)   # corps change
    assert not verify_signature("un-autre-secret-123456", "1700000000", b'{"a":1}', signature)


def test_alerte_recue_par_le_siem_et_le_webhook(client, app_state, analyst, lead):
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("127.0.0.1", 0))
    udp.settimeout(5)
    receiver = _Receiver()
    try:
        settings = {"syslog": {"enabled": True, "host": "127.0.0.1", "port": udp.getsockname()[1]},
                    "webhook": {"enabled": True, "url": f"http://127.0.0.1:{receiver.port}/alertes"},
                    "min_severity": "high"}
        assert client.put("/api/soc/integrations", headers=analyst, json=settings).status_code == 403
        saved = client.put("/api/soc/integrations", headers=lead, json=settings).json()
        secret = saved["generated_secret"]
        assert secret and saved["webhook"]["has_secret"] and "secret" not in saved["webhook"]
        shown = client.get("/api/soc/integrations", headers=analyst).json()
        assert secret not in json.dumps(shown) and shown["min_severity"] == "high"

        result = _run(client, analyst, "strip_mac")                   # alerte de gravite elevee
        alert = result["alerts"][0]
        assert app_state.siem.flush()
        line = udp.recvfrom(4096)[0].decode("utf-8")
        match = RFC5424.match(line)
        assert match and f'alert="{alert["id"]}"' in match.group(7) and match.group(8) == alert["title"]
        assert int(match.group(1)) == 13 * 8 + 3

        headers, body = receiver.received[0]
        assert verify_signature(secret, headers[TIMESTAMP_HEADER.lower()], body, headers[SIGNATURE_HEADER.lower()])
        payload = json.loads(body)
        assert payload["type"] == "alert" and payload["alert"]["id"] == alert["id"]
        assert payload["alert"]["rule"] == "MESSAGE_TAMPERING"
        outbox = client.get("/api/soc/integrations", headers=analyst).json()["outbox"]
        assert {(e["channel"], e["status"], e["alert"]) for e in outbox} == {
            ("syslog", "sent", alert["id"]), ("webhook", "sent", alert["id"])}

        _run(client, analyst, "fuzzing")                              # alertes faible et moyenne : filtrees
        assert app_state.siem.flush() and len(receiver.received) == 1
        test = client.post("/api/soc/integrations/test", headers=lead).json()["outbox"]
        assert {e["status"] for e in test} == {"sent"} and len(receiver.received) == 2
        assert client.post("/api/soc/integrations/test", headers=analyst).status_code == 403
    finally:
        udp.close()
        receiver.close()


def test_recepteur_en_panne_ne_casse_rien_puis_relance(client, app_state, analyst, lead):
    receiver = _Receiver()
    port = receiver.port
    receiver.close()                                                  # plus personne n'ecoute
    app_state.siem.retry_delay = 0.01
    client.put("/api/soc/integrations", headers=lead, json={
        "webhook": {"enabled": True, "url": f"http://127.0.0.1:{port}/", "secret": "secret-partage-123456"},
        "min_severity": "low"})
    result = _run(client, analyst, "strip_mac")                       # le scenario se deroule normalement
    assert result["outcome"] == "blocked" and result["alerts"]
    assert app_state.siem.flush()
    failed = client.get("/api/soc/integrations", headers=analyst).json()["outbox"][0]
    assert failed["status"] == "failed" and failed["attempts"] == 3 and "injoignable" in failed["error"]
    assert client.post("/api/soc/integrations/outbox/OUT-99999/retry", headers=analyst).status_code == 400

    receiver = _Receiver(port)                                        # le recepteur revient
    try:
        outbox = client.post(f"/api/soc/integrations/outbox/{failed['id']}/retry", headers=analyst).json()["outbox"]
        entry = next(e for e in outbox if e["id"] == failed["id"])
        assert entry["status"] == "sent" and entry["error"] is None
        headers, body = receiver.received[0]
        assert verify_signature("secret-partage-123456", headers[TIMESTAMP_HEADER.lower()], body, headers[SIGNATURE_HEADER.lower()])
        assert client.post(f"/api/soc/integrations/outbox/{failed['id']}/retry", headers=analyst).status_code == 400
    finally:
        receiver.close()

    bad = client.put("/api/soc/integrations", headers=lead, json={"webhook": {"enabled": True, "url": "file:///etc/passwd"}})
    assert bad.status_code == 400 and "http" in bad.json()["detail"]
    # La remise a zero efface les reglages, la boite d'envoi et les incidents.
    client.post("/api/lab/reset", headers=analyst)
    cleared = client.get("/api/soc/integrations", headers=analyst).json()
    assert not cleared["webhook"]["enabled"] and not cleared["webhook"]["has_secret"] and cleared["outbox"] == []
    assert client.get("/api/soc/incidents", headers=analyst).json()["incidents"] == []


def test_exporteur_sans_canal_n_envoie_rien():
    exporter = SiemExporter()
    try:
        exporter.on_alert(_alert(1, "critical"), True)
        assert exporter.outbox == [] and exporter.flush(1)
    finally:
        exporter.close()


# --- 24. tableaux de bord -------------------------------------------------------------------------------------
def _event(minute, second=0, **fields):
    return {"ts": f"2026-05-01T10:{minute:02d}:{second:02d}.000+00:00", **fields}


def test_series_temporelles_exactes():
    metrics = SocMetrics()
    for event in [
            _event(0, type="security", reason="MAC_INVALID"),
            _event(0, 30, type="security", reason="REPLAY"),
            _event(1, type="security", reason="MAC_INVALID"),
            _event(1, type="transaction", response_code="00", decision="APPROVE", amount=120.0),
            _event(1, type="transaction", response_code="59", decision="DECLINE", amount=2500.5),
            _event(2, type="transaction", response_code="59", decision="DECLINE", amount=99.5),
            _event(2, type="transaction", response_code="51", decision="APPROVE", amount=80.0),
            _event(2, type="system", action="DEMO_READY"),
            {"ts": "illisible", "type": "security"}]:
        metrics.ingest(event)
    now = datetime(2026, 5, 1, 10, 2, 59, tzinfo=timezone.utc).timestamp()
    metrics.record_loss(400.0, now)
    minutes = metrics.series("minute", now)
    assert len(minutes) == 60 and minutes[-1]["start"] == "2026-05-01T10:02:00+00:00"
    assert [(m["security"], m["fraud_declined"], m["attacks"]) for m in minutes[-3:]] == [(2, 0, 2), (1, 1, 2), (0, 1, 1)]
    assert minutes[-3]["reasons"] == {"MAC_INVALID": 1, "REPLAY": 1}
    assert [(m["approved"], m["declined"]) for m in minutes[-3:]] == [(0, 0), (1, 1), (0, 2)]
    assert [(m["protected"], m["lost"]) for m in minutes[-3:]] == [(0, 0), (2500.5, 0), (99.5, 400.0)]
    assert sum(m["attacks"] for m in minutes[:-3]) == 0
    hours = metrics.series("hour", now)
    assert len(hours) == 24 and hours[-1]["start"] == "2026-05-01T10:00:00+00:00"
    assert (hours[-1]["attacks"], hours[-1]["protected"], hours[-1]["lost"]) == (5, 2600.0, 400.0)
    assert hours[-1]["reasons"] == {"MAC_INVALID": 2, "REPLAY": 1} and hours[-2]["attacks"] == 0
    summary = metrics.summary()
    assert (summary["protected"], summary["lost"]) == (2600.0, 400.0)
    assert summary["protected_share"] == pytest.approx(2600 / 3000, abs=1e-4)
    assert summary["totals"] == {"security": 3, "approved": 1, "declined": 3, "fraud_declined": 2,
                                 "fraud_confirmed": 1}


def test_delai_d_acquittement_exact():
    clock = _Clock()
    soc = SocCenter(TerminalBlocklist(), clock=clock)
    for n, severity in enumerate(["critical", "high", "high", "low"], start=1):
        soc.on_alert(_alert(n, severity), True)
        clock.now += 10                                     # creees a t = 0, 10, 20, 30
    soc.acknowledge("AL-00001", "salma")                    # t = 40 : 40 s
    clock.now += 20
    soc.on_alert(_alert(2, "high"), False)                  # regroupement : l'instant de creation reste
    soc.acknowledge("AL-00002", "salma")                    # t = 60 : 50 s
    clock.now += 60
    assert soc.acknowledge_all("karim") == 2                # t = 120 : 100 s et 90 s
    soc.on_alert(_alert(5, "critical"), True)
    clock.now += 7
    result = SocMetrics.acknowledgement(soc.alerts.values(), soc.alert_times, soc.ack_times, clock())
    assert result["acknowledged"] == {"count": 4, "mean": 70.0, "median": 70.0, "max": 100.0}
    assert result["by_severity"]["high"] == {"count": 2, "mean": 75.0, "median": 75.0, "max": 100.0, "open": 0}
    assert result["by_severity"]["critical"]["mean"] == 40.0 and result["by_severity"]["critical"]["open"] == 1
    assert result["by_severity"]["medium"]["count"] == 0 and result["by_severity"]["medium"]["mean"] is None
    assert (result["open"], result["oldest_open"]) == (1, 7.0)
    assert soc.ack_times["AL-00003"][1] == "karim" and [a["action"] for a in soc.actions].count("ACK_ALERT") == 3


def test_tableau_de_bord_coherent_avec_le_journal(client, app_state, analyst):
    _run(client, analyst, "strip_mac")
    _run(client, analyst, "cloned_abroad")
    feed = list(app_state.soc.feed)
    declined = [e for e in feed if e.get("type") == "transaction" and e.get("decision") == "DECLINE"]
    security = [e for e in feed if e.get("type") == "security"]
    assert declined and security
    board = client.get("/api/soc/dashboard?granularity=hour", headers=analyst).json()
    assert board["protected"] == pytest.approx(sum(float(e["amount"]) for e in declined))
    assert board["totals"]["security"] == len(security) == app_state.soc.counters["security_events"]
    assert sum(b["attacks"] for b in board["series"]) == len(security) + len(declined)
    assert sum(b["protected"] for b in board["series"]) == pytest.approx(board["protected"])
    minute = client.get("/api/soc/dashboard", headers=analyst).json()
    assert len(minute["series"]) == 60 and sum(b["attacks"] for b in minute["series"]) == len(security) + len(declined)
    assert minute["acknowledgement"]["open"] == client.get("/api/soc/overview", headers=analyst).json()["open_alerts"]
    client.post("/api/soc/alerts/ack-all", headers=analyst)
    after = client.get("/api/soc/dashboard", headers=analyst).json()["acknowledgement"]
    assert after["open"] == 0 and after["acknowledged"]["count"] == minute["acknowledgement"]["open"]
    assert client.get("/api/soc/dashboard?granularity=jour", headers=analyst).status_code == 422
