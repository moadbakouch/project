// Libelles lisibles pour les raisons techniques du journal de la passerelle.
export const REASONS = {
  TLS_REFUSED: "Untrusted certificate (mTLS)",
  NO_KEY: "Terminal without keys",
  TERMINAL_BLOCKED: "Quarantined terminal",
  RATE_LIMIT: "Flood (rate limit)",
  MALFORMED: "Malformed message",
  MTI_UNSUPPORTED: "Unsupported message type",
  MAC_INVALID: "Altered or unsealed message",
  IMPERSONATION: "Terminal impersonation",
  REPLAY: "Replayed message",
  STALE: "Outdated message",
  PAN_INVALID: "Invalid card number",
  PIN_CRYPTO_ERROR: "Forged PIN block",
  AUTHORIZER_ERROR: "Authorization failure",
  LOGIN_FAILED: "Failed login",
  LOGIN_LOCKED: "Account locked",
  OTP_FAILED: "Wrong transfer code",
  LOG_TAMPERED: "Audit log tampered",
};
export const ACTIONS = {
  QUARANTINE_TERMINAL: "Terminal quarantined",
  RELEASE_TERMINAL: "Terminal released",
  FREEZE_CARD: "Card frozen",
  NOTIFY_CUSTOMER: "Customer notified",
  ACK_ALERT: "Alert acknowledged",
  CLOSE_REVIEW: "Review closed",
  AGENT_ON: "Response agent switched on",
  AGENT_OFF: "Response agent switched off",
};
export const OUTCOME = {
  blocked: { tone: "green", label: "Blocked", icon: "check" },
  detected: { tone: "blue", label: "Detected", icon: "check" },
  partial: { tone: "amber", label: "Partially blocked", icon: "alert" },
  missed: { tone: "red", label: "Not blocked", icon: "x" },
};
export const CATEGORIES = [
  ["all", "All"],
  ["network", "Network"],
  ["message", "Message"],
  ["fraud", "Fraud"],
  ["system", "System"],
];
export const STEP_NAMES = {
  tls: "mTLS", quarantine: "Quarantine", keys: "HSM keys", rate: "Rate limit", syntax: "Format",
  mac: "Seal (MAC)", identity: "Identity", replay: "Anti-replay", card: "Card check", pin: "PIN block",
  ai: "Fraud AI", issuer: "Issuer bank", login: "Login lockout",
};
