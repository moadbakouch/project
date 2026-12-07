"""Lot D (PLAN.md) : operations de securite.

21. incidents (assignation, commentaires, escalade, chronologie) ;
22. roles de la console (analyste, responsable SOC, auditeur en lecture seule) et piste d'audit ;
23. export SIEM (syslog RFC 5424) et webhook signe, avec boite d'envoi ;
24. tableaux de bord (attaques dans le temps, delai d'acquittement, argent protege / perdu).

attach(state) : etat reinitialisable. register(app, state, deps) : routes et garde de la console.
"""

from __future__ import annotations

import re
import time
from typing import Literal

from fastapi import Depends, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field

from bankapp import catalog
from bankapp.auth import AuthError, User
from secumon.soc.audit import AuditTrail, parse_json, redact
from secumon.soc.incidents import ANALYST, AUDITOR, LEAD, IncidentBook, IncidentError
from secumon.soc.metrics import GRANULARITIES, SocMetrics
from secumon.soc.siem import SiemError, SiemExporter

CONSOLE_PREFIXES = ("/api/soc/", "/api/lab/")
READ_METHODS = ("GET", "HEAD", "OPTIONS")
ROLE_NAMES = {ANALYST: "Analyste sécurité", LEAD: "Responsable SOC", AUDITOR: "Auditeur (lecture seule)"}

# (methode, motif du chemin) -> action tracee ; le premier groupe est la cible.
ACTIONS = [
    ("POST", r"^/api/soc/alerts/ack-all$", "ACK_ALL"),
    ("POST", r"^/api/soc/alerts/([^/]+)/ack$", "ACK_ALERT"),
    ("POST", r"^/api/soc/reviews/([^/]+)$", "CLOSE_REVIEW"),
    ("POST", r"^/api/soc/terminals/([^/]+)/quarantine$", "QUARANTINE_TERMINAL"),
    ("POST", r"^/api/soc/terminals/([^/]+)/release$", "RELEASE_TERMINAL"),
    ("POST", r"^/api/soc/agent$", "AGENT_SWITCH"),
    ("POST", r"^/api/lab/run$", "RUN_SCENARIO"),
    ("POST", r"^/api/lab/reset$", "LAB_RESET"),
    ("POST", r"^/api/soc/incidents$", "INCIDENT_CREATE"),
    ("POST", r"^/api/soc/incidents/([^/]+)/assign$", "INCIDENT_ASSIGN"),
    ("POST", r"^/api/soc/incidents/([^/]+)/comment$", "INCIDENT_COMMENT"),
    ("POST", r"^/api/soc/incidents/([^/]+)/escalate$", "INCIDENT_ESCALATE"),
    ("POST", r"^/api/soc/incidents/([^/]+)/resolve$", "INCIDENT_RESOLVE"),
    ("POST", r"^/api/soc/incidents/([^/]+)/reopen$", "INCIDENT_REOPEN"),
    ("POST", r"^/api/soc/incidents/([^/]+)/attach$", "INCIDENT_ATTACH"),
    ("PUT", r"^/api/soc/integrations$", "INTEGRATIONS_UPDATE"),
    ("POST", r"^/api/soc/integrations/test$", "INTEGRATIONS_TEST"),
    ("POST", r"^/api/soc/integrations/outbox/([^/]+)/retry$", "OUTBOX_RETRY"),
]
ACTIONS = [(method, re.compile(pattern), action) for method, pattern, action in ACTIONS]


def soc_role(username: str) -> str | None:
    """Role fin d'un compte de la console (None pour un client)."""
    persona = catalog.PERSONA_BY_USERNAME.get(username)
    if persona is None or persona.role != "analyst":
        return None
    return getattr(persona, "soc_role", None) or ANALYST


def console_team() -> list[dict]:
    return [{"username": p.username, "name": p.name, "soc_role": soc_role(p.username),
             "role_name": ROLE_NAMES[soc_role(p.username)]}
            for p in catalog.PERSONAS if p.role == "analyst"]


def describe_action(method: str, path: str, body) -> tuple[str, str | None]:
    for expected, pattern, action in ACTIONS:
        match = pattern.match(path) if method == expected else None
        if match:
            target = match.group(1) if match.groups() else None
            if action == "RUN_SCENARIO" and isinstance(body, dict):
                target = str(body.get("scenario"))[:40]
            return action, target
    return "CONSOLE_WRITE", None        # routes des autres lots : chemin et corps font foi


# --- etat ---------------------------------------------------------------------------------------
def attach(state) -> None:
    previous = getattr(state, "siem", None)
    if previous is not None:
        previous.close()

    state.incidents = IncidentBook()
    state.siem = SiemExporter()
    state.metrics = SocMetrics()
    state.trail = AuditTrail(state.data_dir / "audit-trail.jsonl", state._log_key)

    def on_action(action: dict) -> None:
        state.incidents.on_action(action)
        if action.get("action") == "CLOSE_REVIEW":
            case = state.soc.reviews.get(action.get("target"))
            state.incidents.note_review_closed(action.get("target"), action.get("reason"),
                                               action.get("by") or "système")
            if case is not None and action.get("reason") == "confirmed_fraud":
                state.metrics.record_loss(case.amount, time.time())

    state.soc.subscribe_alerts(state.incidents.on_alert)
    state.soc.subscribe_alerts(state.siem.on_alert)
    state.soc.subscribe_reviews(state.incidents.on_review)
    state.soc.subscribe_actions(on_action)
    state.events.subscribe(state.metrics.ingest)


# --- requetes -------------------------------------------------------------------------------------
class IncidentIn(BaseModel):
    title: str = Field(min_length=1, max_length=140)
    severity: Literal["low", "medium", "high", "critical"] = "medium"
    alert_ids: list[str] = Field(default_factory=list, max_length=20)
    review_ids: list[str] = Field(default_factory=list, max_length=20)


class AssignIn(BaseModel):
    assignee: str = Field(min_length=1, max_length=64)


class CommentIn(BaseModel):
    text: str = Field(min_length=1, max_length=1000)


class EscalateIn(BaseModel):
    reason: str = Field(min_length=1, max_length=300)


class ResolveIn(BaseModel):
    resolution: Literal["true_positive", "false_positive", "duplicate"]
    note: str = Field(default="", max_length=300)
    ack_alerts: bool = True


class AttachIn(BaseModel):
    alert_id: str | None = Field(default=None, max_length=32)
    review_id: str | None = Field(default=None, max_length=32)


class SyslogIn(BaseModel):
    enabled: bool = False
    host: str = Field(default="127.0.0.1", max_length=255)
    port: int = Field(default=514, ge=1, le=65535)


class WebhookIn(BaseModel):
    enabled: bool = False
    url: str = Field(default="", max_length=500)
    secret: str | None = Field(default=None, max_length=128)


class IntegrationsIn(BaseModel):
    syslog: SyslogIn | None = None
    webhook: WebhookIn | None = None
    min_severity: Literal["low", "medium", "high", "critical"] | None = None


def register(app, state, deps) -> None:
    analyst = deps.analyst

    def lead(user: User = Depends(analyst)) -> User:
        if soc_role(user.username) != LEAD:
            raise HTTPException(403, "Réservé au responsable SOC")
        return user

    @app.exception_handler(IncidentError)
    async def incident_error(_: Request, exc: IncidentError):
        return JSONResponse({"detail": str(exc)}, status_code=exc.status)

    @app.exception_handler(SiemError)
    async def siem_error(_: Request, exc: SiemError):
        return JSONResponse({"detail": str(exc)}, status_code=400)

    # --- garde de la console : lecture seule pour l'auditeur + piste d'audit -----------------------
    @app.middleware("http")
    async def console_guard(request: Request, call_next):
        path, method = request.url.path, request.method
        write = method not in READ_METHODS and path.startswith(CONSOLE_PREFIXES)
        login = method == "POST" and path == "/api/auth/login"
        if not (write or login):
            return await call_next(request)
        body = parse_json(await request.body())

        if login:
            response = await call_next(request)
            username = str(body.get("username", "")).strip().lower()[:64] if isinstance(body, dict) else ""
            role = soc_role(username)
            if role:                                   # seuls les comptes de la console sont traces
                state.trail.record(user=username, role=role, action="LOGIN", method=method,
                                   path=path, status=response.status_code)
            return response

        user, role = None, None
        header = request.headers.get("authorization") or ""
        if header.lower().startswith("bearer "):
            try:
                user = state.auth.verify(header[7:].strip())
                role = soc_role(user.username) or user.role
            except AuthError:
                user = None
        action, target = describe_action(method, path, body)
        who = user.username if user else "anonyme"
        if role == AUDITOR:
            state.trail.record(user=who, role=role, action=action, method=method, path=path,
                               status=403, target=target, detail=redact(body))
            return JSONResponse({"detail": "Lecture seule : le rôle auditeur ne peut rien modifier."},
                                status_code=403)
        response = await call_next(request)
        # Apres un reset, state.trail est la NOUVELLE piste : la remise a zero y est sa premiere ligne.
        state.trail.record(user=who, role=role or "-", action=action, method=method, path=path,
                           status=response.status_code, target=target, detail=redact(body))
        return response

    # --- 22. roles ------------------------------------------------------------------------------------
    @app.get("/api/soc/me")
    def soc_me(user: User = Depends(analyst)):
        role = soc_role(user.username) or ANALYST
        return {"username": user.username, "name": user.name, "soc_role": role,
                "role_name": ROLE_NAMES[role], "can_write": role != AUDITOR, "is_lead": role == LEAD,
                "open_incidents": state.incidents.open_count()}

    @app.get("/api/soc/team")
    def soc_team(_: User = Depends(analyst)):
        return console_team()

    @app.get("/api/soc/trail")
    def trail(limit: int = 200, user: str | None = None, outcome: str | None = None,
              _: User = Depends(analyst)):
        return {"count": state.trail.count(),
                "entries": state.trail.entries(max(1, min(limit, 500)), user or None, outcome or None)}

    @app.get("/api/soc/trail/verify")
    def trail_verify(_: User = Depends(analyst)):
        return state.trail.verify()

    @app.get("/api/soc/trail/export")
    def trail_export(_: User = Depends(analyst)):
        return PlainTextResponse(state.trail.export(), media_type="application/x-ndjson", headers={
            "Content-Disposition": 'attachment; filename="piste-audit-secubank.jsonl"'})

    # --- 21. incidents ----------------------------------------------------------------------------------
    def _public(incident) -> dict:
        data = incident.to_dict()
        data["alert_items"] = [
            {"id": a.id, "title": a.title, "severity": a.severity, "status": a.status,
             "source": a.source, "count": a.count}
            for a in (state.soc.alerts.get(i) for i in incident.alerts) if a is not None]
        data["review_items"] = [
            {"id": c.id, "merchant": c.merchant, "amount": c.amount, "status": c.status, "user": c.user}
            for c in (state.soc.reviews.get(i) for i in incident.reviews) if c is not None]
        end = incident.closed if incident.closed is not None else time.time()
        data["age_seconds"] = round(max(0.0, end - incident.opened))
        return data

    def _known(username: str) -> bool:
        return soc_role(username) in (ANALYST, LEAD)

    @app.get("/api/soc/incidents")
    def incidents(_: User = Depends(analyst)):
        return {"incidents": [_public(i) for i in state.incidents.list()],
                "open": state.incidents.open_count(),
                "unlinked_alerts": [
                    {"id": a.id, "title": a.title, "severity": a.severity, "source": a.source}
                    for a in state.soc.alerts.values()
                    if a.status == "open" and state.incidents.for_alert(a.id) is None]}

    def _attach(incident, alert_ids, review_ids, by: str) -> None:
        for alert_id in alert_ids:
            alert = state.soc.alerts.get(alert_id)
            if alert is None:
                raise IncidentError("Alerte introuvable", 404)
            state.incidents.attach_alert(incident, alert, by)
        for review_id in review_ids:
            case = state.soc.reviews.get(review_id)
            if case is None:
                raise IncidentError("Dossier de revue introuvable", 404)
            state.incidents.attach_review(incident, case, by)

    @app.post("/api/soc/incidents")
    def incident_create(body: IncidentIn, user: User = Depends(analyst)):
        for alert_id in body.alert_ids:              # tout verifier avant de creer quoi que ce soit
            if alert_id not in state.soc.alerts:
                raise IncidentError("Alerte introuvable", 404)
            other = state.incidents.for_alert(alert_id)
            if other is not None:
                raise IncidentError(f"Cette alerte appartient déjà à l'incident {other.id}")
        for review_id in body.review_ids:
            if review_id not in state.soc.reviews:
                raise IncidentError("Dossier de revue introuvable", 404)
        first = state.soc.alerts.get(body.alert_ids[0]) if body.alert_ids else None
        incident = state.incidents.create(body.title, body.severity, user.username,
                                          first.source if first else None,
                                          first.source_kind if first else None)
        _attach(incident, body.alert_ids, body.review_ids, user.username)
        return _public(incident)

    @app.post("/api/soc/incidents/{incident_id}/assign")
    def incident_assign(incident_id: str, body: AssignIn, user: User = Depends(analyst)):
        return _public(state.incidents.assign(incident_id, body.assignee.strip().lower(), user.username,
                                              soc_role(user.username), _known))

    @app.post("/api/soc/incidents/{incident_id}/comment")
    def incident_comment(incident_id: str, body: CommentIn, user: User = Depends(analyst)):
        return _public(state.incidents.comment(incident_id, body.text, user.username))

    @app.post("/api/soc/incidents/{incident_id}/escalate")
    def incident_escalate(incident_id: str, body: EscalateIn, user: User = Depends(analyst)):
        incident = state.incidents.escalate(incident_id, body.reason, user.username)
        state.siem.publish({"id": incident.id, "rule": "INCIDENT_ESCALATED", "severity": incident.severity,
                            "category": "incident", "source": incident.source,
                            "source_kind": incident.source_kind, "count": len(incident.alerts),
                            "title": f"Incident escaladé : {incident.title}"}, kind="incident")
        return _public(incident)

    @app.post("/api/soc/incidents/{incident_id}/resolve")
    def incident_resolve(incident_id: str, body: ResolveIn, user: User = Depends(analyst)):
        incident = state.incidents.resolve(incident_id, body.resolution, body.note, user.username,
                                           soc_role(user.username))
        if body.ack_alerts:
            for alert_id in incident.alerts:
                state.soc.acknowledge(alert_id, user.username)
        return _public(incident)

    @app.post("/api/soc/incidents/{incident_id}/reopen")
    def incident_reopen(incident_id: str, user: User = Depends(analyst)):
        return _public(state.incidents.reopen(incident_id, user.username))

    @app.post("/api/soc/incidents/{incident_id}/attach")
    def incident_attach(incident_id: str, body: AttachIn, user: User = Depends(analyst)):
        incident = state.incidents.get(incident_id)
        if not (body.alert_id or body.review_id):
            raise IncidentError("Indiquez une alerte ou un dossier de revue")
        _attach(incident, [body.alert_id] if body.alert_id else [],
                [body.review_id] if body.review_id else [], user.username)
        return _public(incident)

    # --- 23. integrations ---------------------------------------------------------------------------------
    @app.get("/api/soc/integrations")
    def integrations(_: User = Depends(analyst)):
        return {**state.siem.config(), "outbox": state.siem.public_outbox()}

    @app.put("/api/soc/integrations")
    def integrations_update(body: IntegrationsIn, _: User = Depends(lead)):
        generated = state.siem.configure(
            syslog=body.syslog.model_dump() if body.syslog else None,
            webhook=body.webhook.model_dump() if body.webhook else None,
            min_severity=body.min_severity)
        # Le secret genere n'est montre qu'une fois, ici ; il n'est jamais relu ensuite.
        return {**state.siem.config(), "generated_secret": generated}

    @app.post("/api/soc/integrations/test")
    def integrations_test(user: User = Depends(lead)):
        entries = state.siem.publish({
            "id": "TEST", "rule": "INTEGRATION_TEST", "severity": "low", "category": "system",
            "source": user.username, "source_kind": "user", "count": 1,
            "title": "Message de test SecuMon-IA"}, kind="test")
        if not entries:
            raise SiemError("Aucun canal n'est activé")
        state.siem.flush(8.0)
        return {"outbox": state.siem.public_outbox()[:len(entries)]}

    @app.post("/api/soc/integrations/outbox/{entry_id}/retry")
    def outbox_retry(entry_id: str, _: User = Depends(analyst)):
        state.siem.retry(entry_id)
        state.siem.flush(8.0)
        return {"outbox": state.siem.public_outbox()}

    # --- 24. tableau de bord ----------------------------------------------------------------------------------
    @app.get("/api/soc/dashboard")
    def dashboard(granularity: str = "minute", _: User = Depends(analyst)):
        if granularity not in GRANULARITIES:
            raise HTTPException(422, "Granularité inconnue")
        now = time.time()
        soc = state.soc
        resolved = [i for i in state.incidents.incidents.values() if i.closed is not None]
        return {
            "granularity": granularity,
            "series": state.metrics.series(granularity, now),
            **state.metrics.summary(),
            "acknowledgement": SocMetrics.acknowledgement(soc.alerts.values(), soc.alert_times,
                                                          soc.ack_times, now),
            "incidents": {"open": state.incidents.open_count(), "resolved": len(resolved),
                          "mean_resolution": round(sum(i.closed - i.opened for i in resolved)
                                                   / len(resolved), 1) if resolved else None},
        }
