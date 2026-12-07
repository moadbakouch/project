"""Etat de la demonstration : assemble la vraie passerelle SecuMon-IA, le HSM logiciel, les
moteurs IA, l'IDS, le SOC, l'agent de reponse, la banque et le parc de terminaux, le tout
dans un seul processus. `reset()` remet la demonstration a zero sans regenerer la PKI ni
reentrainer les modeles.
"""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import json
import logging
import os
import random
import secrets
from datetime import timedelta
from pathlib import Path

from bankapp import catalog, pki
from bankapp.auth import AuthService
from bankapp.bank import SELF_FREEZE, Bank, local_now
from bankapp.terminals import TerminalFleet
from secumon.agent.responder import ResponseAgent
from secumon.fraud import synthetic
from secumon.fraud.features import OnlineFeatureStore
from secumon.fraud.pipeline import AuthorizationPipeline
from secumon.fraud.scorer import FraudScorer
from secumon.gateway.blocklist import TerminalBlocklist
from secumon.gateway.events import EventLog, verify_chain
from secumon.gateway.memstore import MemoryStore
from secumon.gateway.ratelimit import RateLimiter
from secumon.gateway.replay import ReplayGuard
from secumon.gateway.server import handle_connection
from secumon.gateway.tls import build_server_context
from secumon.gateway.tokenization import PanTokenizer
from secumon.hsm.software import SoftwareHsm
from secumon.ids import detector
from secumon.ids.behaviour import TerminalBehaviourModel
from secumon.iso8583.messages import luhn_complete
from secumon.soc.center import SocCenter

log = logging.getLogger("secubank")
HISTORY_DAYS = 90
RATE_LIMIT = 10


class DemoState:
    def __init__(self, data_dir: str | Path = "data/processed/bankapp", gateway_port: int = 0,
                 seed: int = 42):
        self.data_dir = Path(data_dir)
        self.gateway_port = gateway_port
        self.seed = seed
        self.agent_enabled = True
        self._server = None
        self._watcher = None

    # --- demarrage -------------------------------------------------------------------------------
    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        if type(loop).__module__.startswith("uvloop"):
            raise RuntimeError("SecuBank doit tourner sur la boucle asyncio standard "
                               "(uvicorn --loop asyncio, ou python -m bankapp) : uvloop ne gere "
                               "pas le start_tls cote serveur utilise par la passerelle.")
        self.data_dir.mkdir(parents=True, exist_ok=True)
        terminal_ids = [t.id for t in catalog.TERMINALS]
        self.pki_dir = pki.ensure(self.data_dir / "pki", terminal_ids)
        self.tls_ctx = build_server_context(str(self.pki_dir / "gateway" / "gateway.crt"),
                                            str(self.pki_dir / "gateway" / "gateway.key"),
                                            str(self.pki_dir / "ca" / "ca.crt"))
        # Secrets tires au demarrage : rien a configurer, rien d'ecrit sur le disque.
        self.tokenizer = PanTokenizer(secrets.token_hex(32))
        self._log_key = secrets.token_bytes(32)

        self.hsm = SoftwareHsm()
        self.zpk = self.hsm.generate_zone_pin_key()
        self.fleet = TerminalFleet(self.pki_dir, catalog.TERMINALS)
        self.ceremony = self.fleet.provision(self.hsm)

        root = Path(__file__).resolve().parent.parent
        if os.environ.get("SECUMON_MODELS", "demo").lower() == "ibm":
            self.scorer = FraudScorer.load_ibm(root)
        else:
            self.scorer = await asyncio.to_thread(FraudScorer.load_or_train_demo,
                                                  self.data_dir / "models", self.seed)
        self.behaviour = await asyncio.to_thread(TerminalBehaviourModel, self.seed)
        self.auth = AuthService(on_security=self.security_event)
        for persona in catalog.PERSONAS:
            self.auth.add_user(persona.username, persona.name, persona.role, persona.password)

        self._build_runtime()
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", self.gateway_port)
        self.gateway_port = self._server.sockets[0].getsockname()[1]
        self.fleet.port = self.gateway_port
        self._watcher = asyncio.create_task(self._watch())
        log.info("Passerelle SecuMon-IA de demonstration en ecoute sur 127.0.0.1:%d",
                 self.gateway_port)

    async def stop(self) -> None:
        if self._watcher:
            self._watcher.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._watcher
        if self._server:
            self._server.close()
            await self._server.wait_closed()

    async def _handle(self, reader, writer) -> None:
        # Les composants sont lus a chaque connexion : un reset() les remplace sans redemarrer.
        await handle_connection(reader, writer, self.tls_ctx, self.hsm, self.guard, self.limiter,
                                self.tokenizer, self.events, self.zpk, blocklist=self.blocklist,
                                authorizer=self.pipeline,
                                reverser=getattr(self, "reverser", None),
                                inquirer=getattr(self, "inquirer", None))

    # --- partie reinitialisable ------------------------------------------------------------------
    def _build_runtime(self) -> None:
        store = MemoryStore()
        self.guard, self.limiter = ReplayGuard(store), RateLimiter(store, RATE_LIMIT)
        self.log_path = self.data_dir / "events.jsonl"
        self.log_path.unlink(missing_ok=True)
        self.events = EventLog(str(self.log_path), chain_key=self._log_key)
        self.blocklist = TerminalBlocklist()
        self.soc = SocCenter(self.blocklist, self.events)
        self.ids = detector.IntrusionDetector(on_alert=self.soc.on_alert)
        self.behaviour.reset()
        self.auth.reset_lockouts()

        self.world = synthetic.World(self.seed)
        for merchant, _ in catalog.MERCHANTS:
            self.world.add(merchant)
        self.bank = Bank(self.hsm, self.tokenizer, self.world)
        self.features = OnlineFeatureStore()
        self.wallet: dict[str, dict] = {}       # la carte physique du client : PAN + PIN
        self.user_cards: dict[str, list[str]] = {}
        self._seed_personas()

        self.pipeline = AuthorizationPipeline(self.scorer, self.features, self.bank, self.bank,
                                              local_now)
        self.agent = ResponseAgent(self.soc, freeze_card=self.bank.freeze,
                                   notify_card_owner=self.bank.notify_card_owner,
                                   enabled=self.agent_enabled)
        self.bank.on_dispute = self._on_dispute
        self.bank.on_security = self.security_event
        self._closing_by = None
        # Ordre des abonnes : la banque ecrit la ligne du releve avant que le SOC cree le dossier.
        for subscriber in (self.bank.on_event, self.soc.ingest, self.ids.ingest,
                           self.behaviour.observe):
            self.events.subscribe(subscriber)
        self.events.write(type="system", action="DEMO_READY",
                          detail="démonstration initialisée, chaîne d'empreintes démarrée")
        # Extensions (PLAN.md) : import tardif, elles importent elles-memes bankapp.
        from bankapp import features_customer, features_fraud, features_payments, features_soc
        for extension in (features_customer, features_payments, features_fraud, features_soc):
            extension.attach(self)

    def reset(self) -> None:
        self._build_runtime()

    # --- laboratoire : chaque scenario part d'une surface d'attaque propre -----------------------
    def prepare_scenario(self, victim: str):
        """Efface les EFFETS des attaques precedentes (quarantaines, compteurs de debit, verrous,
        carte bloquee par la securite) pour que le resultat d'un scenario ne depende pas du
        precedent. L'historique du SOC (alertes, actions, journal) est conserve. Renvoie une
        fonction a appeler apres le scenario : elle retire l'attaque de l'historique de velocite,
        sinon les paiements suivants du vrai client seraient juges sur ceux du fraudeur."""
        for entry in self.blocklist.entries():
            self.soc.release(entry["terminal"], "laboratoire")
        store = MemoryStore()
        self.guard, self.limiter = ReplayGuard(store), RateLimiter(store, RATE_LIMIT)
        self.behaviour.reset()
        self.auth.reset_lockouts()
        for card_id in self.user_cards.get(victim, []):
            card = self.bank.cards[card_id]
            restored = card.pin_locked
            self.bank.unlock_pin(card)
            # Un blocage voulu par le client reste en place : c'est une defense a part entiere.
            if card.status == "frozen" and card.freeze_reason != SELF_FREEZE:
                self.bank.unfreeze(card)
                restored = True
            if restored:
                self.bank.notify(card.user_id, "info", "Carte remise en service",
                                 "Le laboratoire d'attaques a déverrouillé votre carte pour un "
                                 "nouveau scénario.")
        snapshot = self.features.snapshot()
        return lambda: self.features.restore(snapshot)

    def _seed_personas(self) -> None:
        today = local_now().date()
        first_day = today - timedelta(days=HISTORY_DAYS)
        for index, persona in enumerate(p for p in catalog.PERSONAS if p.role == "customer"):
            rng = random.Random(self.seed + 100 + index)
            account = self.bank.open_account(persona.username, persona.name, "Compte courant",
                                             persona.balance)
            if persona.savings is not None:
                self.bank.open_account(persona.username, persona.name, "Compte épargne",
                                       persona.savings, kind="savings")
            profile = dataclasses.replace(
                synthetic.make_profile(rng, persona.city, first_day, income=persona.income,
                                       card_type=persona.card_type),
                birth_year=persona.birth_year, card_brand=persona.brand, has_chip=True,
                fico_score=742)
            pan = luhn_complete(persona.pan_prefix)
            card = self.bank.issue_card(account, pan, persona.pin, profile,
                                        f"{today.month:02d}/{(today.year + 3) % 100:02d}")
            self.wallet[card.card_id] = {"pan": pan, "pin": persona.pin}
            self.user_cards[persona.username] = [card.card_id]

            sim = synthetic.BehaviourSimulator(self.world, self.seed + 200 + index)
            customer = synthetic.Customer(persona.username, persona.city, persona.spend,
                                          persona.rate,
                                          [synthetic.Card(card.card_id, persona.username, profile)])
            named_local = [m for m, _ in catalog.MERCHANTS if m.city == persona.city]
            named_web = [m for m, _ in catalog.MERCHANTS
                         if m.online and m.id in ("SB-WEB-SOUK", "SB-WEB-STREAM", "SB-WEB-TELCO")]
            customer.fav_local = named_local + rng.sample(self.world.by_city[persona.city], 6)
            customer.fav_online = named_web + rng.sample(self.world.online, 1)
            history = sim.legit_days(customer, first_day, HISTORY_DAYS, travel=False)
            history.sort(key=lambda row: row.tx.ts)
            for row in history:
                self.features.record(row.tx, row.error)
                if not row.error:
                    self.bank.import_history(card, row.tx.ts, self.world.merchants[row.tx.merchant_id],
                                             row.tx.amount, row.tx.channel)

    # --- evenements applicatifs --------------------------------------------------------------------
    def security_event(self, **fields) -> None:
        self.events.write(type="security", terminal=None, **fields)

    def _on_dispute(self, line: dict, mine: bool) -> None:
        for case in self.soc.reviews.values():
            if case.seq is not None and case.seq == line.get("seq") and case.status == "pending":
                by = self._closing_by or "customer"
                if self._closing_by is None:
                    case.customer_answer = "mine" if mine else "not_mine"
                self.soc.close_review(case.id, "cleared" if mine else "confirmed_fraud", by)

    def close_review(self, case_id: str, verdict: str, by: str):
        """Verdict de l'analyste : s'applique aussi cote banque (remboursement + gel si fraude)."""
        case = self.soc.reviews.get(case_id)
        if case is None or case.status != "pending":
            return case
        line = next((l for a in self.bank.accounts.values() if a.user_id == case.user
                     for l in self.bank.statements[a.id] if l.get("seq") == case.seq), None)
        if line and line.get("review") == "pending":
            self._closing_by = by
            try:
                self.bank.answer_review(case.user, line["id"], mine=verdict == "cleared")
            finally:
                self._closing_by = None
            return case
        return self.soc.close_review(case_id, verdict, by)

    # --- surveillance de fond ------------------------------------------------------------------------
    def check_behaviour(self) -> list:
        raised = []
        for terminal, score, window in self.behaviour.check():
            extreme = score >= self.behaviour.critical
            rule = dataclasses.replace(detector.BEHAVIOUR,
                                       severity="critical" if extreme else "high")
            raised.append(self.ids.raise_alert(rule, terminal, "terminal", {
                "score": round(score, 3), "threshold": round(self.behaviour.threshold, 3),
                "window": window}))
        return raised

    async def _watch(self) -> None:
        while True:
            await asyncio.sleep(2.0)
            try:
                self.check_behaviour()
            except Exception:
                log.exception("surveillance comportementale")

    def verify_audit_log(self) -> dict:
        result = verify_chain(self.log_path, self._log_key)
        if not result["ok"]:
            self.security_event(reason="LOG_TAMPERED",
                                detail=f"chaîne d'empreintes rompue à la ligne {result['broken_at']} "
                                       f"({result['code']})")
        return result

    def tamper_audit_log(self) -> dict | None:
        """Attaque du laboratoire : un intrus modifie une ligne du journal pour cacher une
        transaction refusee (ou a defaut la derniere transaction)."""
        lines = self.log_path.read_text(encoding="utf-8").splitlines()
        target = None
        for i, line in enumerate(lines):
            event = json.loads(line)
            if event.get("type") == "transaction":
                target = i
                if event.get("response_code") != "00":
                    break
        if target is None:
            return None
        event = json.loads(lines[target])
        before = {k: event.get(k) for k in ("seq", "amount", "response_code", "decision")}
        event["amount"] = 1.0
        event["response_code"] = "00"
        if "decision" in event:
            event["decision"] = "APPROVE"
        lines[target] = json.dumps(event, ensure_ascii=False)
        self.log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return {"line": target + 1, "before": before,
                "after": {k: event.get(k) for k in ("seq", "amount", "response_code", "decision")}}
