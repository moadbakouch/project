"""Agent de reponse automatique (M5) : applique des consignes simples ("playbooks") des
qu'une alerte grave arrive, sans attendre qu'un humain soit devant l'ecran.

    alerte CRITIQUE sur un terminal        -> terminal mis en quarantaine
    alerte comportementale tres anormale   -> terminal mis en quarantaine
    carte attaquee (refus IA repetes)      -> carte gelee + client prevenu
    PIN devine (3 erreurs)                 -> client prevenu (le PIN est deja bloque)

L'agent n'invente rien : chaque action est une consigne ecrite ci-dessous, tracee dans le
journal, visible dans le SOC et annulable par l'analyste. Il peut etre desactive : les
alertes gardent alors leur recommandation et c'est l'analyste qui agit.
"""

from __future__ import annotations

from typing import Callable

from secumon.ids.detector import Alert
from secumon.soc.center import SocCenter

AGENT = "response-agent"
QUARANTINE_RULES = {"MAC_BRUTE_FORCE", "TERMINAL_IMPERSONATION", "FLOOD_REPEAT", "TLS_SCAN"}
PLAYBOOKS = [
    {"when": "Alerte critique sur un terminal (recherche de clé, usurpation d'identité, floods répétés)",
     "then": "Mettre le terminal en quarantaine : son certificat est refusé jusqu'à ce qu'un analyste le libère"},
    {"when": "Le modèle comportemental signale un terminal très éloigné de la normale",
     "then": "Mettre le terminal en quarantaine"},
    {"when": "L'IA antifraude refuse plusieurs paiements sur la même carte en quelques minutes",
     "then": "Bloquer la carte et prévenir le client"},
    {"when": "Trois codes PIN erronés sur une carte",
     "then": "Prévenir le client (la banque émettrice a déjà verrouillé le code PIN)"},
]


class ResponseAgent:
    def __init__(self, soc: SocCenter,
                 freeze_card: Callable[[str, str], bool] | None = None,
                 notify_card_owner: Callable[[str, str, str], None] | None = None,
                 enabled: bool = True):
        self.soc = soc
        self.freeze_card = freeze_card
        self.notify_card_owner = notify_card_owner
        self.enabled = enabled
        soc.subscribe_alerts(self.handle)

    def handle(self, alert: Alert, fresh: bool) -> None:
        if not self.enabled or not fresh:
            return
        if alert.source_kind == "terminal" and (
                alert.rule in QUARANTINE_RULES
                or (alert.rule == "BEHAVIOUR_ANOMALY" and alert.severity == "critical")):
            if not self.soc.blocklist.is_blocked(alert.source):
                self.soc.blocklist.block(alert.source, alert.title, AGENT)
                self.soc.record_action("QUARANTINE_TERMINAL", alert.source, alert.title, AGENT,
                                       True, alert.id)
        elif alert.rule == "CARD_UNDER_ATTACK" and self.freeze_card:
            if self.freeze_card(alert.source, "Plusieurs paiements refusés par l'IA antifraude"):
                self.soc.record_action("FREEZE_CARD", alert.source, alert.title, AGENT, True,
                                       alert.id)
        elif alert.rule == "PIN_GUESSING" and self.notify_card_owner:
            self.notify_card_owner(
                alert.source, "Code PIN erroné saisi 3 fois",
                "Le code PIN de votre carte est verrouillé. Si ce n'était pas vous, bloquez votre carte.")
            self.soc.record_action("NOTIFY_CUSTOMER", alert.source, alert.title, AGENT, True,
                                   alert.id)
