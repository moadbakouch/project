// Libelles lisibles pour les raisons techniques du journal de la passerelle.
export const REASONS = {
  TLS_REFUSED: "Certificat non reconnu (mTLS)",
  NO_KEY: "Terminal sans clés",
  TERMINAL_BLOCKED: "Terminal en quarantaine",
  RATE_LIMIT: "Flood (limitation de débit)",
  MALFORMED: "Message mal formé",
  MTI_UNSUPPORTED: "Type de message non pris en charge",
  MAC_INVALID: "Message altéré ou sans sceau",
  IMPERSONATION: "Usurpation d'identité d'un terminal",
  REPLAY: "Message rejoué",
  STALE: "Message périmé",
  PAN_INVALID: "Numéro de carte invalide",
  PIN_CRYPTO_ERROR: "PIN block falsifié",
  AUTHORIZER_ERROR: "Échec de l'autorisation",
  LOGIN_FAILED: "Échec de connexion",
  LOGIN_LOCKED: "Compte verrouillé",
  OTP_FAILED: "Code de virement erroné",
  LOG_TAMPERED: "Journal d'audit altéré",
};
export const ACTIONS = {
  QUARANTINE_TERMINAL: "Terminal mis en quarantaine",
  RELEASE_TERMINAL: "Terminal libéré",
  FREEZE_CARD: "Carte bloquée",
  NOTIFY_CUSTOMER: "Client prévenu",
  ACK_ALERT: "Alerte acquittée",
  CLOSE_REVIEW: "Dossier clôturé",
  AGENT_ON: "Agent de réponse activé",
  AGENT_OFF: "Agent de réponse désactivé",
  SET_THRESHOLDS: "Seuils de décision modifiés",
  LABEL_PAYMENT: "Paiement étiqueté",
  RETRAIN_MODEL: "Modèle candidat entraîné",
  DISCARD_MODEL: "Modèle candidat abandonné",
  PROMOTE_MODEL: "Modèle candidat mis en service",
  ROLLBACK_MODEL: "Retour au modèle d'origine",
  SHADOW_ON: "Mode ombre lancé",
  SHADOW_OFF: "Mode ombre arrêté",
};
export const OUTCOME = {
  blocked: { tone: "green", label: "Bloquée", icon: "check" },
  detected: { tone: "blue", label: "Détectée", icon: "check" },
  partial: { tone: "amber", label: "Partiellement bloquée", icon: "alert" },
  missed: { tone: "red", label: "Non bloquée", icon: "x" },
};
export const CATEGORIES = [
  ["all", "Toutes"],
  ["network", "Réseau"],
  ["message", "Message"],
  ["fraud", "Fraude"],
  ["system", "Système"],
];
export const STEP_NAMES = {
  tls: "mTLS", quarantine: "Quarantaine", keys: "Clés HSM", rate: "Limitation de débit", syntax: "Format",
  mac: "Sceau (MAC)", identity: "Identité", replay: "Anti-rejeu", card: "Contrôle de la carte", pin: "PIN block",
  ai: "IA antifraude", issuer: "Banque émettrice", login: "Verrouillage de la connexion",
};
// Valeurs techniques renvoyees par le serveur -> texte affiche.
export const CATEGORY_NAMES = { ...Object.fromEntries(CATEGORIES), application: "Application" };
export const SEVERITY = { critical: "critique", high: "élevée", medium: "moyenne", low: "faible" };
export const EVENT_TYPES = { transaction: "paiement", security: "sécurité", response: "réponse", system: "système" };
export const SOURCE_KINDS = { terminal: "terminal", card: "carte", peer: "adresse", user: "utilisateur", system: "système" };
export const DECISIONS = { APPROVE: "ACCEPTÉ", REVIEW: "REVUE", DECLINE: "REFUSÉ" };
export const CARD_TYPES = { debit: "débit", credit: "crédit", prepaid: "prépayée" };
