// Libelles du lot D (incidents, roles, piste d'audit, integrations, tableau de bord).
export const SOC_ROLES = { analyst: "Analyste sécurité", lead: "Responsable SOC", auditor: "Auditeur (lecture seule)" };
export const INCIDENT_STATUS = {
  open: ["amber", "Ouvert"], investigating: ["blue", "En cours"], escalated: ["red", "Escaladé"],
  resolved: ["green", "Résolu"],
};
export const RESOLUTIONS = {
  true_positive: "Attaque ou fraude réelle", false_positive: "Fausse alerte", duplicate: "Doublon",
};
export const TIMELINE_KINDS = {
  created: "Ouverture", alert: "Alerte", review: "Dossier de revue", severity: "Gravité", assigned: "Assignation",
  comment: "Commentaire", escalated: "Escalade", resolved: "Résolution", reopened: "Réouverture", response: "Réponse",
};
export const AUDIT_ACTIONS = {
  LOGIN: "Connexion à la console", ACK_ALERT: "Acquitter une alerte", ACK_ALL: "Acquitter toutes les alertes",
  CLOSE_REVIEW: "Clore un dossier de revue", QUARANTINE_TERMINAL: "Mettre un terminal en quarantaine",
  RELEASE_TERMINAL: "Libérer un terminal", AGENT_SWITCH: "Activer ou désactiver l'agent de réponse",
  RUN_SCENARIO: "Lancer un scénario d'attaque", LAB_RESET: "Réinitialiser l'environnement",
  INCIDENT_CREATE: "Ouvrir un incident", INCIDENT_ASSIGN: "Assigner un incident",
  INCIDENT_COMMENT: "Commenter un incident", INCIDENT_ESCALATE: "Escalader un incident",
  INCIDENT_RESOLVE: "Résoudre un incident", INCIDENT_REOPEN: "Rouvrir un incident",
  INCIDENT_ATTACH: "Rattacher à un incident", INTEGRATIONS_UPDATE: "Modifier les intégrations",
  INTEGRATIONS_TEST: "Envoyer un message de test", OUTBOX_RETRY: "Relancer un envoi",
  CONSOLE_WRITE: "Autre modification",
};
export const OUTCOMES = { ok: ["green", "Effectuée"], denied: ["red", "Refusée"], error: ["amber", "En erreur"] };
export const OUTBOX_STATUS = { queued: ["amber", "En attente"], sent: ["green", "Envoyé"], failed: ["red", "Échec"] };
export const CHANNELS = { syslog: "Syslog", webhook: "Webhook" };

// 75 -> "1 min 15 s" ; 4000 -> "1 h 06 min"
export function duration(seconds) {
  if (seconds === null || seconds === undefined) return "n/d";
  const s = Math.round(seconds);
  if (s < 60) return `${s} s`;
  if (s < 3600) return `${Math.floor(s / 60)} min ${String(s % 60).padStart(2, "0")} s`;
  return `${Math.floor(s / 3600)} h ${String(Math.floor((s % 3600) / 60)).padStart(2, "0")} min`;
}
