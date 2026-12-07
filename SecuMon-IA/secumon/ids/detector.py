"""Detection d'intrusions (M4) a partir du journal d'evenements de la passerelle.

Deux etages complementaires :
1. SIGNATURES : chaque evenement de securite est rattache a une regle (seuil + fenetre
   glissante). Une attaque isolee donne une alerte ; sa repetition fait monter la gravite
   (ex. 1 MAC invalide = message altere, 3 en une minute = force brute sur la cle).
2. COMPORTEMENT (secumon.ids.behaviour) : un modele non supervise repere un terminal dont
   l'activite sort de l'ordinaire meme si aucune regle n'est violee.

Les alertes identiques (meme regle, meme source) sont regroupees : un compteur augmente au
lieu de noyer l'analyste sous des doublons.
"""

from __future__ import annotations

import time
from collections import deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Callable

SEVERITIES = ("low", "medium", "high", "critical")


@dataclass(frozen=True)
class Rule:
    id: str
    severity: str
    title: str
    description: str
    recommendation: str
    threshold: int = 1          # nombre d'evenements...
    window: int = 60            # ...dans cette fenetre (secondes)
    category: str = "network"


# raison de l'evenement -> regles, de la moins grave a la plus grave
RULES: dict[str, list[Rule]] = {
    "TLS_REFUSED": [
        Rule("ROGUE_TERMINAL", "high", "Appareil non fiable refusé à l'entrée (mTLS)",
             "Un appareil a tenté de se connecter sans certificat signé par l'autorité "
             "SecuMon-IA. La poignée de main TLS 1.3 a été refusée avant toute lecture de "
             "données de paiement.",
             "Vérifier l'adresse source. Rien à bloquer : l'appareil n'est jamais entré."),
        Rule("TLS_SCAN", "critical", "Tentatives répétées de connexion non fiable",
             "La même source insiste avec des certificats non fiables : scan ou force brute.",
             "Bloquer l'adresse source sur le pare-feu.", threshold=5),
    ],
    "NO_KEY": [
        Rule("UNPROVISIONED_TERMINAL", "medium", "Certificat valide mais aucune clé dans le HSM",
             "Le terminal possède un certificat authentique mais n'a jamais reçu sa clé MAC "
             "(cérémonie de clés non faite) : il ne peut pas signer de paiements.",
             "Faire la cérémonie de clés pour ce terminal ou révoquer son certificat."),
    ],
    "TERMINAL_BLOCKED": [
        Rule("QUARANTINE_HIT", "low", "Un terminal en quarantaine a tenté de se reconnecter",
             "Un terminal mis en quarantaine par le SOC a tenté d'ouvrir une session.",
             "Le garder en quarantaine jusqu'à l'inspection de l'appareil."),
    ],
    "MAC_INVALID": [
        Rule("MESSAGE_TAMPERING", "high", "Message de paiement altéré en transit",
             "Le sceau (AES-CMAC, champ 64) ne correspond pas au message : un champ a été "
             "modifié après la signature, ou le message n'a pas été signé avec la clé du terminal.",
             "Inspecter la liaison entre le terminal et la passerelle."),
        Rule("MAC_BRUTE_FORCE", "critical", "Sceaux invalides répétés : recherche de clé",
             "Plusieurs messages au sceau erroné en peu de temps : quelqu'un essaie de "
             "forger des messages pour ce terminal.",
             "Mettre le terminal en quarantaine et renouveler ses clés.", threshold=3),
    ],
    "REPLAY": [
        Rule("REPLAY_ATTACK", "high", "Message de paiement rejoué",
             "Un message déjà traité (même terminal, même numéro de trace, même heure) "
             "a été renvoyé, par exemple pour débiter un client deux fois.",
             "Aucun argent n'a bougé. Chercher un dispositif d'enregistrement sur le terminal."),
    ],
    "STALE": [
        Rule("STALE_MESSAGE", "medium", "Message trop ancien ou horloge désynchronisée",
             "L'horodatage du message s'écarte de plus de deux minutes de l'horloge de la "
             "passerelle : rejeu différé ou horloge mal réglée.",
             "Vérifier l'horloge du terminal."),
    ],
    "IMPERSONATION": [
        Rule("TERMINAL_IMPERSONATION", "critical", "Un terminal se fait passer pour un autre",
             "Le certificat désigne un terminal, le message en désigne un autre (champ 41). "
             "Un terminal compromis essaie d'agir sous une autre identité.",
             "Mettre en quarantaine le terminal qui a présenté le certificat."),
    ],
    "RATE_LIMIT": [
        Rule("FLOOD", "high", "Flood de messages coupé par la limitation de débit",
             "Le terminal a envoyé plus de messages par seconde que la limite autorisée. "
             "La connexion a été coupée pour protéger la passerelle.",
             "Surveiller le terminal : un second flood signifie qu'il est compromis ou en panne."),
        Rule("FLOOD_REPEAT", "critical", "Floods répétés depuis le même terminal",
             "Le terminal a inondé la passerelle plusieurs fois en quelques minutes.",
             "Mettre le terminal en quarantaine.", threshold=2, window=300),
    ],
    "MALFORMED": [
        Rule("MALFORMED_MESSAGE", "low", "Message de paiement illisible",
             "Un message ne respectait pas le format ISO 8583.",
             "En général un bogue. Des répétitions indiquent du fuzzing."),
        Rule("PROTOCOL_FUZZING", "medium", "Fuzzing du protocole suspecté",
             "Beaucoup de messages malformés en peu de temps : quelqu'un sonde l'analyseur.",
             "Examiner le logiciel du terminal et envisager la quarantaine.", threshold=3),
    ],
    "MTI_UNSUPPORTED": [
        Rule("UNSUPPORTED_MESSAGE", "low", "Type de message non pris en charge",
             "Le terminal a envoyé un type de message que la passerelle n'accepte pas.",
             "Vérifier la configuration du terminal."),
    ],
    "PIN_CRYPTO_ERROR": [
        Rule("FORGED_PIN_BLOCK", "high", "PIN block chiffré avec une clé inconnue",
             "Le HSM n'a pas pu ouvrir le code PIN chiffré avec la clé PIN de ce terminal : "
             "bloc forgé ou mauvaise carte.",
             "Vérifier le clavier PIN de ce terminal (skimmer ou clés incohérentes)."),
    ],
    "PAN_INVALID": [
        Rule("CARD_NUMBER_GUESSING", "medium", "Numéros de carte invalides : énumération suspectée",
             "Plusieurs numéros de carte refusés par le contrôle de Luhn viennent du même terminal.",
             "Surveiller ce terminal : recherche de numéros de carte possible.", threshold=3),
    ],
    "CERT_REVOKED": [
        Rule("REVOKED_CERTIFICATE", "high", "Certificat révoqué présenté à la passerelle",
             "Un appareil a présenté un certificat authentique que l'autorité a révoqué "
             "(terminal volé, clé compromise ou certificat remplacé). La poignée de main TLS a été refusée.",
             "Retrouver le terminal concerné dans la liste de révocation et vérifier où il se trouve."),
    ],
    "EMV_INVALID": [
        Rule("CLONED_CARD", "high", "Carte clonée : cryptogramme de la puce absent ou invalide",
             "Un paiement en magasin est arrivé sans cryptogramme valide de la puce (piste magnétique "
             "copiée, cryptogramme inventé ou rejoué). La banque émettrice l'a refusé.",
             "Contacter le porteur : sa carte a probablement été copiée. Inspecter le terminal.",
             category="fraud"),
    ],
    "AUTHORIZER_ERROR": [
        Rule("AUTHORIZATION_FAILURE", "high", "Panne du moteur d'autorisation (paiement refusé)",
             "L'étape IA / banque émettrice a planté. La passerelle a refusé le paiement (refus par défaut).",
             "Vérifier le service du moteur antifraude.", category="system"),
    ],
    "LOGIN_FAILED": [
        Rule("LOGIN_BRUTE_FORCE", "high", "Échecs de connexion répétés sur un compte",
             "Beaucoup de mots de passe erronés pour le même utilisateur de la banque en ligne.",
             "Le compte est verrouillé temporairement. Contacter le client si cela continue.",
             threshold=5, window=300, category="application"),
    ],
    "OTP_FAILED": [
        Rule("OTP_GUESSING", "high", "Codes de confirmation erronés pour un virement",
             "Plusieurs codes à usage unique erronés ont été saisis pour le même virement.",
             "Le virement a été annulé. La session est peut-être détournée.",
             threshold=3, window=300, category="application"),
    ],
    "LOG_TAMPERED": [
        Rule("LOG_TAMPERED", "critical", "Le journal d'audit a été modifié",
             "La chaîne d'empreintes du journal d'événements est rompue : une ligne a été modifiée ou supprimée.",
             "Considérer le serveur comme compromis et restaurer le journal depuis une copie de confiance.",
             category="system"),
    ],
}

# regles declenchees par les transactions (pas par une raison de securite)
PIN_GUESSING = Rule(
    "PIN_GUESSING", "high", "Code PIN erroné saisi plusieurs fois",
    "Trois codes PIN erronés pour la même carte : quelqu'un cherche le code.",
    "Le code PIN de la carte est verrouillé par la banque émettrice. Le client doit le déverrouiller.",
    threshold=3, window=900, category="fraud")
FRAUD_BLOCKED = Rule(
    "FRAUD_BLOCKED", "high", "Paiement refusé par l'IA antifraude",
    "Le moteur supervisé a donné à ce paiement un score de fraude supérieur au seuil de refus.",
    "Contacter le porteur de la carte pour confirmer.", category="fraud")
CARD_UNDER_ATTACK = Rule(
    "CARD_UNDER_ATTACK", "critical", "Carte attaquée : plusieurs paiements refusés par l'IA",
    "L'IA antifraude a refusé plusieurs paiements sur la même carte en quelques minutes.",
    "Bloquer la carte et contacter le porteur.", threshold=2, window=600, category="fraud")
FRAUD_REVIEW = Rule(
    "FRAUD_REVIEW", "medium", "Paiement inhabituel envoyé en revue à l'analyste",
    "Le paiement paraît inhabituel, mais pas assez pour le refuser. Il est passé et "
    "attend un analyste et la confirmation du client.",
    "Ouvrir le dossier dans Revue des dossiers.", category="fraud")
BEHAVIOUR = Rule(
    "BEHAVIOUR_ANOMALY", "high", "Terminal au comportement inhabituel",
    "Aucune règle n'est violée, mais le volume et la composition des messages de ce terminal "
    "sont loin de l'activité normale d'un terminal (modèle comportemental non supervisé).",
    "Inspecter le terminal : flood lent, test de cartes ou dysfonctionnement.", category="network")


@dataclass
class Alert:
    id: str
    rule: str
    severity: str
    title: str
    description: str
    recommendation: str
    category: str
    source: str                 # terminal, carte, adresse ou utilisateur
    source_kind: str            # terminal | card | peer | user | system
    ts: str
    last_ts: str
    count: int = 1
    status: str = "open"        # open | acknowledged
    evidence: list = field(default_factory=list)   # numeros de sequence du journal
    details: dict = field(default_factory=dict)
    touched: float = 0.0        # horloge interne du dernier regroupement

    def to_dict(self) -> dict:
        data = asdict(self)
        data.pop("touched")
        return data


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class IntrusionDetector:
    def __init__(self, on_alert: Callable[[Alert, bool], None] | None = None,
                 clock: Callable[[], float] = time.time, group_window: int = 120):
        self.on_alert = on_alert
        self.clock = clock
        self.group_window = group_window
        self._hits: dict[tuple[str, str], deque] = {}     # (raison, source) -> instants
        self._open: dict[tuple[str, str], Alert] = {}     # (regle, source) -> alerte en cours
        self._n = 0

    # --- entree : chaque evenement du journal ------------------------------------------------
    def ingest(self, event: dict) -> list[Alert]:
        kind = event.get("type")
        if kind == "security":
            return self._security(event)
        if kind == "transaction":
            return self._transaction(event)
        return []

    def _source(self, event: dict) -> tuple[str, str]:
        if event.get("terminal"):
            return str(event["terminal"]), "terminal"
        if event.get("user"):
            return str(event["user"]), "user"
        if event.get("peer"):
            # ('127.0.0.1', 51234) -> l'adresse seule : le port change a chaque connexion
            peer = str(event["peer"]).strip("()").split(",")[0].strip("' \"")
            return peer or "unknown", "peer"
        return "system", "system"

    def _security(self, event: dict) -> list[Alert]:
        reason = event.get("reason")
        rules = RULES.get(reason)
        if not rules:
            return []
        source, source_kind = self._source(event)
        return self._evaluate(reason, rules, source, source_kind, event)

    def _transaction(self, event: dict) -> list[Alert]:
        out = []
        card = event.get("card") or event.get("token") or "unknown"
        details = {k: event.get(k) for k in ("amount", "merchant_name", "merchant_country",
                                              "score_b", "score_a", "reasons", "terminal")}
        # PIN errone, PIN bloque, carte retenue par le distributeur
        if event.get("response_code") in ("55", "75", "38"):
            out += self._evaluate("TX_BAD_PIN", [PIN_GUESSING], card, "card", event, details)
        if event.get("decision") == "DECLINE":
            out += self._evaluate("TX_DECLINE", [FRAUD_BLOCKED, CARD_UNDER_ATTACK], card, "card",
                                  event, details)
        elif event.get("decision") == "REVIEW" and event.get("response_code") == "00":
            out += self._evaluate("TX_REVIEW", [FRAUD_REVIEW], card, "card", event, details)
        return out

    def _evaluate(self, reason: str, rules: list[Rule], source: str, source_kind: str,
                  event: dict, details: dict | None = None) -> list[Alert]:
        now = self.clock()
        hits = self._hits.setdefault((reason, source), deque())
        hits.append(now)
        longest = max(r.window for r in rules)
        while hits and now - hits[0] > longest:
            hits.popleft()

        # La regle la plus grave dont le seuil est atteint l'emporte.
        chosen = None
        for rule in rules:
            if sum(1 for t in hits if now - t <= rule.window) >= rule.threshold:
                chosen = rule
        if chosen is None:
            return []
        return [self._raise(chosen, source, source_kind, event,
                            details or {"detail": event.get("detail")})]

    def raise_alert(self, rule: Rule, source: str, source_kind: str, details: dict | None = None,
                    event: dict | None = None) -> Alert:
        """Alerte levee directement (modele comportemental, verification du journal...).
        on_alert(alerte, nouvelle) : nouvelle = False quand un doublon a ete regroupe."""
        return self._raise(rule, source, source_kind, event or {}, details or {})

    def _raise(self, rule: Rule, source: str, source_kind: str, event: dict,
               details: dict) -> Alert:
        now, key = self.clock(), (rule.id, source)
        current = self._open.get(key)
        if current and now - current.touched <= self.group_window:
            current.count += 1
            current.last_ts = _now_iso()
            current.touched = now
            current.details.update(details)
            if event.get("seq") is not None:
                current.evidence = (current.evidence + [event["seq"]])[-20:]
            alert, fresh = current, False
        else:
            self._n += 1
            alert = Alert(
                id=f"AL-{self._n:05d}", rule=rule.id, severity=rule.severity, title=rule.title,
                description=rule.description, recommendation=rule.recommendation,
                category=rule.category, source=source, source_kind=source_kind,
                ts=_now_iso(), last_ts=_now_iso(),
                evidence=[event["seq"]] if event.get("seq") is not None else [],
                details=dict(details), touched=now)
            self._open[key] = alert
            fresh = True
        if self.on_alert:
            self.on_alert(alert, fresh)
        return alert

    def reset(self) -> None:
        self._hits.clear()
        self._open.clear()
