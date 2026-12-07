"""API web de SecuBank (FastAPI) : banque en ligne pour les clients, laboratoire d'attaques
et console SOC pour l'analyste. Sert aussi l'interface (frontend/dist) si elle est construite.

Securite de l'API : session JWT courte dans l'en-tete Authorization (pas de cookie, donc pas
de CSRF), controle du role sur chaque route, validation stricte des entrees (pydantic),
verification que la ressource appartient bien a l'appelant, en-tetes de securite et CSP.
"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from bankapp import catalog
from bankapp.auth import AuthError, User
from bankapp.bank import OTP_THRESHOLD, RC_TEXT, SELF_FREEZE, BankError
from bankapp.payments import PaymentSpec, run_payment
from bankapp.scenarios import SCENARIO_BY_ID, SCENARIOS
from bankapp.state import DemoState
from bankapp.terminals import ENTRY_CHIP, ENTRY_CONTACTLESS, ENTRY_ECOM
from secumon.agent.responder import PLAYBOOKS
from secumon.common.fr import num
from secumon.fraud.synthetic import MCCS

ROOT = Path(__file__).resolve().parent.parent
DIST = ROOT / "frontend" / "dist"
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Content-Security-Policy": "default-src 'self'; img-src 'self' data:; "
                               "style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; "
                               "base-uri 'self'; form-action 'self'",
    "Cache-Control": "no-store",
}


# --- schemas d'entree ---------------------------------------------------------------------------
class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


class PayIn(BaseModel):
    card_id: str = Field(max_length=32)
    merchant_id: str = Field(max_length=15)
    amount: float = Field(gt=0, le=50_000)
    method: Literal["chip", "contactless", "online"]
    pin: str | None = Field(default=None, pattern=r"^\d{4,6}$")
    virtual_id: str | None = Field(default=None, max_length=16)     # carte virtuelle (lot A)
    threeds: str | None = Field(default=None, max_length=16)        # defi 3-D Secure approuve


class ControlsIn(BaseModel):
    online_enabled: bool | None = None
    abroad_enabled: bool | None = None
    daily_limit: float | None = Field(default=None, ge=100, le=50_000)


class PinIn(BaseModel):
    current: str = Field(pattern=r"^\d{4,6}$")
    new: str = Field(pattern=r"^\d{4,6}$")


class PasswordIn(BaseModel):
    password: str = Field(min_length=1, max_length=128)


class ReviewAnswerIn(BaseModel):
    mine: bool


class TransferIn(BaseModel):
    source: str = Field(max_length=16)
    target: str = Field(max_length=16)
    amount: float = Field(gt=0, le=100_000)
    label: str = Field(default="", max_length=60)


class ConfirmIn(BaseModel):
    challenge: str = Field(max_length=32)
    code: str = Field(pattern=r"^\d{6}$")


class VerdictIn(BaseModel):
    verdict: Literal["cleared", "confirmed_fraud"]


class AgentIn(BaseModel):
    enabled: bool


class RunIn(BaseModel):
    scenario: str = Field(max_length=40)
    victim: Literal["amina", "youssef"] = "amina"


class QuarantineIn(BaseModel):
    reason: str = Field(default="Quarantaine manuelle par l'analyste", max_length=120)


FIELD_LABELS = {
    "amount": "Montant", "daily_limit": "Plafond journalier", "pin": "Code PIN", "current": "Code PIN actuel",
    "new": "Nouveau code PIN", "code": "Code", "password": "Mot de passe", "username": "Identifiant",
    "label": "Motif", "reason": "Motif", "method": "Mode de paiement", "source": "Compte à débiter",
    "target": "Bénéficiaire",
}


def _explain(error: dict) -> str:
    """Erreur de validation Pydantic -> phrase en francais pour l'utilisateur."""
    field = next((str(p) for p in reversed(error.get("loc", ())) if p != "body"), "")
    label, ctx, kind = FIELD_LABELS.get(field, field or "Requête"), error.get("ctx") or {}, error.get("type", "")
    bound = lambda key: num(ctx[key], 0 if float(ctx[key]).is_integer() else 2)   # noqa: E731
    if kind == "missing":
        return f"{label} : champ obligatoire."
    if kind in ("less_than_equal", "less_than"):
        return f"{label} : la valeur maximale est {bound('le' if 'le' in ctx else 'lt')}."
    if kind == "greater_than_equal":
        return f"{label} : la valeur minimale est {bound('ge')}."
    if kind == "greater_than":
        return f"{label} : la valeur doit être supérieure à {bound('gt')}."
    if kind == "string_too_long":
        return f"{label} : {ctx.get('max_length')} caractères au maximum."
    if kind == "string_too_short":
        return f"{label} : champ obligatoire."
    if kind == "string_pattern_mismatch":
        digits = "6 chiffres" if field == "code" else "4 à 6 chiffres"
        return f"{label} : {digits} attendus."
    return f"{label} : valeur invalide."


def create_app(state: DemoState | None = None) -> FastAPI:
    state = state or DemoState()
    lab_lock = asyncio.Lock()

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        await state.start()
        yield
        await state.stop()

    app = FastAPI(title="Démo SecuBank (SecuMon-IA)", lifespan=lifespan, docs_url="/api/docs",
                  redoc_url=None, openapi_url="/api/openapi.json")
    app.state.demo = state

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        for name, value in SECURITY_HEADERS.items():
            if name == "Cache-Control" and not request.url.path.startswith("/api/"):
                continue
            if request.url.path.startswith("/api/docs") and name == "Content-Security-Policy":
                continue
            response.headers.setdefault(name, value)
        return response

    @app.exception_handler(BankError)
    async def bank_error(_: Request, exc: BankError):
        status = 404 if exc.code == "not_found" else 400
        return JSONResponse({"detail": str(exc), "code": exc.code}, status_code=status)

    @app.exception_handler(RequestValidationError)
    async def validation_error(_: Request, exc: RequestValidationError):
        return JSONResponse({"detail": " ".join(_explain(e) for e in exc.errors()),
                             "code": "invalid"}, status_code=422)

    @app.exception_handler(AuthError)
    async def auth_error(_: Request, exc: AuthError):
        headers = {"Retry-After": str(exc.retry_after)} if exc.retry_after else None
        return JSONResponse({"detail": str(exc), "retry_after": exc.retry_after},
                            status_code=exc.status, headers=headers)

    # --- authentification / roles -------------------------------------------------------------
    def current_user(authorization: str | None = Header(default=None)) -> User:
        if not authorization or not authorization.lower().startswith("bearer "):
            raise AuthError("Veuillez vous connecter.")
        return state.auth.verify(authorization[7:].strip())

    def customer(user: User = Depends(current_user)) -> User:
        if user.role != "customer":
            raise HTTPException(403, "Réservé aux clients")
        return user

    def analyst(user: User = Depends(current_user)) -> User:
        if user.role != "analyst":
            raise HTTPException(403, "Réservé aux analystes")
        return user

    @app.get("/api/health")
    def health():
        return {"status": "ok", "gateway_port": state.gateway_port}

    @app.get("/api/demo/users")
    def demo_users():
        """Identifiants de DEMONSTRATION affiches sur l'ecran de connexion (donnees fictives)."""
        return [{"username": p.username, "name": p.name, "role": p.role, "password": p.password,
                 "pin": p.pin, "city": p.city, "soc_role": p.soc_role} for p in catalog.PERSONAS]

    @app.post("/api/auth/login")
    def login(body: LoginIn, x_device_id: str | None = Header(default=None),
              user_agent: str | None = Header(default=None)):
        _, user = state.auth.login(body.username, body.password)
        # Deuxieme facteur et appareils de confiance : bankapp/features_customer.py.
        return state.customer.finish_login(user, x_device_id, user_agent)

    @app.get("/api/me")
    def me(user: User = Depends(current_user)):
        return {"username": user.username, "name": user.name, "role": user.role}

    # --- client : comptes, cartes, paiements ---------------------------------------------------
    def _overview(user: User) -> dict:
        bank = state.bank
        accounts = [a for a in bank.accounts.values() if a.user_id == user.username]
        notes = bank.notifications.get(user.username, [])
        return {
            "user": {"username": user.username, "name": user.name},
            "accounts": [{"id": a.id, "label": a.label, "iban": a.iban, "balance": a.balance,
                          "kind": a.kind} for a in accounts],
            "cards": [bank.cards[c].public() for c in state.user_cards.get(user.username, [])],
            "unread": sum(not n.read for n in notes),
            "to_confirm": sum(n.needs_answer for n in notes),
            "otp_threshold": OTP_THRESHOLD,
        }

    @app.get("/api/overview")
    def overview(user: User = Depends(customer)):
        return _overview(user)

    @app.get("/api/accounts/{account_id}/statement")
    def statement(account_id: str, limit: int = 60, user: User = Depends(customer)):
        account = state.bank.accounts.get(account_id)
        if account is None or account.user_id != user.username:
            raise HTTPException(404, "Compte introuvable")
        return state.bank.statement(account_id, max(1, min(limit, 200)))

    @app.get("/api/merchants")
    def merchants(_: User = Depends(current_user)):
        out = []
        for merchant, terminal_id in catalog.MERCHANTS:
            terminal = catalog.TERMINAL_BY_ID[terminal_id]
            out.append({"id": merchant.id, "name": merchant.name, "mcc": merchant.mcc,
                        "category": MCCS[merchant.mcc][0], "city": merchant.city,
                        "country": merchant.country, "online": merchant.online,
                        "terminal": terminal_id, "terminal_kind": terminal.kind})
        return out

    @app.post("/api/pay")
    async def pay(body: PayIn, user: User = Depends(customer)):
        card = state.bank.owned_card(user.username, body.card_id)
        found = next(((m, t) for m, t in catalog.MERCHANTS if m.id == body.merchant_id), None)
        if found is None:
            raise HTTPException(404, "Commerçant introuvable")
        merchant, terminal_id = found
        if round(body.amount, 2) != body.amount:
            raise HTTPException(422, "Montant : deux décimales au maximum")
        if merchant.online != (body.method == "online"):
            raise HTTPException(422, "Ce moyen de paiement ne convient pas à ce commerçant")
        entry = {"chip": ENTRY_CHIP, "contactless": ENTRY_CONTACTLESS, "online": ENTRY_ECOM}[body.method]
        pin = body.pin if body.method == "chip" else None
        if body.method == "chip" and not pin:
            raise HTTPException(422, "Saisissez votre code PIN")
        if body.virtual_id and body.method != "online":
            raise HTTPException(422, "Une carte virtuelle ne sert qu'aux paiements en ligne")
        pending = state.customer.before_pay(user, card, merchant, body.amount, body.threeds)
        if pending:                                  # 3-D Secure : a confirmer dans l'application
            return {**pending, "overview": _overview(user)}
        spec = PaymentSpec(cert=terminal_id, terminal_id=terminal_id,
                           pan=state.customer.pan_for_payment(user, card, body.virtual_id), amount=body.amount,
                           merchant_id=merchant.id, mcc=merchant.mcc, entry_mode=entry, pin=pin)
        async with lab_lock:
            trace = await run_payment(state, spec)
        return {"trace": trace, "overview": _overview(user)}

    @app.post("/api/cards/{card_id}/freeze")
    def freeze(card_id: str, user: User = Depends(customer)):
        card = state.bank.owned_card(user.username, card_id)
        state.bank.freeze(card.card_id, SELF_FREEZE)
        return card.public()

    @app.post("/api/cards/{card_id}/unfreeze")
    def unfreeze(card_id: str, user: User = Depends(customer)):
        card = state.bank.owned_card(user.username, card_id)
        state.bank.unfreeze(card)
        return card.public()

    @app.patch("/api/cards/{card_id}/controls")
    def controls(card_id: str, body: ControlsIn, user: User = Depends(customer)):
        card = state.bank.owned_card(user.username, card_id)
        state.bank.set_controls(card, body.online_enabled, body.abroad_enabled, body.daily_limit)
        return card.public()

    @app.post("/api/cards/{card_id}/pin")
    def change_pin(card_id: str, body: PinIn, user: User = Depends(customer)):
        card = state.bank.owned_card(user.username, card_id)
        state.bank.change_pin(card, body.current, body.new)
        state.wallet[card.card_id]["pin"] = body.new     # le client connait son nouveau code
        return card.public()

    @app.post("/api/cards/{card_id}/unlock-pin")
    def unlock_pin(card_id: str, body: PasswordIn, user: User = Depends(customer)):
        card = state.bank.owned_card(user.username, card_id)
        if not state.auth.check_password(user, body.password):   # re-authentification
            state.security_event(reason="LOGIN_FAILED", user=user.username,
                                 detail="mot de passe incorrect lors du déverrouillage du code PIN")
            raise HTTPException(403, "Mot de passe incorrect")
        state.bank.unlock_pin(card)
        return card.public()

    @app.get("/api/notifications")
    def notifications(user: User = Depends(customer)):
        notes = state.bank.notifications.get(user.username, [])
        return [n.to_dict() for n in reversed(notes[-50:])]

    @app.post("/api/notifications/read")
    def mark_read(user: User = Depends(customer)):
        for note in state.bank.notifications.get(user.username, []):
            note.read = True
        return {"ok": True}

    @app.post("/api/reviews/{line_id}")
    def answer_review(line_id: str, body: ReviewAnswerIn, user: User = Depends(customer)):
        line = state.bank.answer_review(user.username, line_id, body.mine)
        return {"line": line, "overview": _overview(user)}

    @app.get("/api/beneficiaries")
    def beneficiaries(user: User = Depends(customer)):
        return state.customer.beneficiaries(user)     # ses comptes + ses beneficiaires enregistres

    @app.post("/api/transfers")
    def transfer(body: TransferIn, user: User = Depends(customer)):
        result = state.bank.start_transfer(user.username, body.source, body.target, body.amount,
                                           body.label)
        return {**result, "overview": _overview(user)}

    @app.post("/api/transfers/confirm")
    def confirm_transfer(body: ConfirmIn, user: User = Depends(customer)):
        result = state.bank.confirm_transfer(user.username, body.challenge, body.code)
        return {**result, "overview": _overview(user)}

    # --- analyste : SOC ------------------------------------------------------------------------
    @app.get("/api/soc/overview")
    def soc_overview(_: User = Depends(analyst)):
        return {
            **state.soc.overview(),
            "agent": {"enabled": state.agent.enabled, "playbooks": PLAYBOOKS},
            "gateway": {"port": state.gateway_port, "tls": "TLS 1.3, authentification mutuelle",
                        "rate_limit": state.limiter.max_per_second,
                        "replay_window": state.guard.window, "max_skew": state.guard.max_skew},
            "hsm": {"kind": "HSM logiciel (démonstration)", "keys": state.hsm.labels()},
            "last_seq": state.events.last_seq,
            "actions": list(reversed(state.soc.actions[-30:])),
        }

    @app.get("/api/soc/events")
    def soc_events(since: int = 0, _: User = Depends(analyst)):
        return state.soc.events_since(max(0, since))

    @app.get("/api/soc/alerts")
    def soc_alerts(_: User = Depends(analyst)):
        return [a.to_dict() for a in reversed(list(state.soc.alerts.values()))]

    @app.post("/api/soc/alerts/{alert_id}/ack")
    def soc_ack(alert_id: str, user: User = Depends(analyst)):
        alert = state.soc.acknowledge(alert_id, user.username)
        if alert is None:
            raise HTTPException(404, "Alerte introuvable")
        return alert.to_dict()

    @app.post("/api/soc/alerts/ack-all")
    def soc_ack_all(user: User = Depends(analyst)):
        return {"ok": True, "acknowledged": state.soc.acknowledge_all(user.username)}

    @app.get("/api/soc/reviews")
    def soc_reviews(_: User = Depends(analyst)):
        return [c.to_dict() for c in reversed(list(state.soc.reviews.values()))]

    @app.post("/api/soc/reviews/{case_id}")
    def soc_review(case_id: str, body: VerdictIn, user: User = Depends(analyst)):
        case = state.close_review(case_id, body.verdict, user.username)
        if case is None:
            raise HTTPException(404, "Dossier introuvable")
        return case.to_dict()

    @app.get("/api/soc/terminals")
    def soc_terminals(_: User = Depends(analyst)):
        ceremony = {c["terminal"]: c for c in state.ceremony}
        out = []
        for spec in catalog.TERMINALS:
            entry = state.blocklist.entry(spec.id)
            keys = ceremony.get(spec.id, {})
            out.append({"id": spec.id, "kind": spec.kind, "label": spec.label, "city": spec.city,
                        "provisioned": spec.provisioned, "tak_kcv": keys.get("tak_kcv"),
                        "tpk_kcv": keys.get("tpk_kcv"),
                        "kcv_ok": bool(keys.get("tak_ok") and keys.get("tpk_ok")),
                        "quarantined": entry is not None, "quarantine": entry})
        return out

    @app.post("/api/soc/terminals/{terminal_id}/quarantine")
    def soc_quarantine(terminal_id: str, body: QuarantineIn, user: User = Depends(analyst)):
        if terminal_id not in catalog.TERMINAL_BY_ID:
            raise HTTPException(404, "Terminal introuvable")
        return state.soc.quarantine(terminal_id, body.reason, user.username)

    @app.post("/api/soc/terminals/{terminal_id}/release")
    def soc_release(terminal_id: str, user: User = Depends(analyst)):
        if terminal_id not in catalog.TERMINAL_BY_ID:
            raise HTTPException(404, "Terminal introuvable")
        return {"released": state.soc.release(terminal_id, user.username)}

    @app.post("/api/soc/agent")
    def soc_agent(body: AgentIn, user: User = Depends(analyst)):
        state.agent_enabled = state.agent.enabled = body.enabled
        state.soc.record_action("AGENT_ON" if body.enabled else "AGENT_OFF", "response-agent",
                                "réponse automatique " + ("activée" if body.enabled else "désactivée"),
                                user.username, False)
        return {"enabled": body.enabled}

    @app.get("/api/soc/audit")
    def soc_audit(_: User = Depends(analyst)):
        return state.verify_audit_log()

    @app.get("/api/soc/model")
    def soc_model(_: User = Depends(analyst)):
        meta = {k: v for k, v in state.scorer.meta.items() if k != "categories"}
        return {"meta": meta,
                "policy": {"decline_b": state.scorer.policy.decline_b,
                           "review_b": state.scorer.policy.review_b,
                           "review_a": state.scorer.policy.review_a},
                "behaviour": {"threshold": state.behaviour.threshold,
                              "critical": state.behaviour.critical, "window_seconds": 30}}

    @app.get("/api/soc/customers")
    def soc_customers(_: User = Depends(analyst)):
        out = []
        for persona in catalog.PERSONAS:
            if persona.role != "customer":
                continue
            cards = [state.bank.cards[c].public() for c in state.user_cards[persona.username]]
            balance = sum(a.balance for a in state.bank.accounts.values()
                          if a.user_id == persona.username and a.kind == "current")
            out.append({"username": persona.username, "name": persona.name, "city": persona.city,
                        "balance": balance, "cards": cards})
        return out

    # --- laboratoire ---------------------------------------------------------------------------
    @app.get("/api/lab/scenarios")
    def lab_scenarios(_: User = Depends(analyst)):
        return [{"id": s.id, "category": s.category, "title": s.title, "attacker": s.attacker,
                 "defence": s.defence, "uses_card": s.uses_card} for s in SCENARIOS]

    @app.post("/api/lab/run")
    async def lab_run(body: RunIn, _: User = Depends(analyst)):
        scenario = SCENARIO_BY_ID.get(body.scenario)
        if scenario is None:
            raise HTTPException(404, "Scénario inconnu")
        async with lab_lock:
            restore = state.prepare_scenario(body.victim)
            try:
                result = await scenario.run(state, body.victim)
            finally:
                restore()
        return {"scenario": scenario.id, "title": scenario.title, "category": scenario.category,
                "attacker": scenario.attacker, "defence": scenario.defence,
                "victim": body.victim, **result}

    @app.post("/api/lab/reset")
    async def lab_reset(_: User = Depends(analyst)):
        async with lab_lock:
            state.reset()
        return {"ok": True}

    @app.get("/api/meta")
    def meta():
        return {"bank": catalog.BANK_NAME, "currency": catalog.CURRENCY, "codes": RC_TEXT}

    # --- extensions (PLAN.md) ------------------------------------------------------------------
    from types import SimpleNamespace

    from bankapp import features_customer, features_fraud, features_payments, features_soc
    deps = SimpleNamespace(current_user=current_user, customer=customer, analyst=analyst,
                           overview=_overview, lab_lock=lab_lock)
    for extension in (features_customer, features_payments, features_fraud, features_soc):
        extension.register(app, state, deps)

    # --- interface (construite par `npm run build` dans frontend/) -----------------------------
    if DIST.exists():
        app.mount("/assets", StaticFiles(directory=DIST / "assets"), name="assets")

        @app.get("/{path:path}", include_in_schema=False)
        def spa(path: str):
            if path.startswith("api/"):
                raise HTTPException(404, "Introuvable")
            target = (DIST / path).resolve()
            if path and target.is_file() and DIST.resolve() in target.parents:
                return FileResponse(target)
            return FileResponse(DIST / "index.html")
    else:
        @app.get("/", include_in_schema=False)
        def not_built():
            return JSONResponse({"detail": "Interface pas encore construite. Lancez : cd frontend && "
                                           "npm install && npm run build", "api": "/api/docs"})

    return app
