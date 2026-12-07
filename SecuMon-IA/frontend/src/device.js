// Lot A : identifiant de cet appareil (un par navigateur) et authentificateur TOTP local.
const DEVICE_KEY = "secubank.device";
const AUTH_KEY = "secubank.authenticator";

export function deviceId() {
  try {
    let id = localStorage.getItem(DEVICE_KEY);
    if (!id) {
      const bytes = crypto.getRandomValues(new Uint8Array(12));
      id = `dev-${[...bytes].map((b) => b.toString(16).padStart(2, "0")).join("")}`;
      localStorage.setItem(DEVICE_KEY, id);
    }
    return id;
  } catch {
    return null; // stockage indisponible : la connexion fonctionne, sans suivi d'appareil
  }
}

function readSecrets() {
  try {
    return JSON.parse(localStorage.getItem(AUTH_KEY) || "{}");
  } catch {
    return {};
  }
}

// La cle du deuxieme facteur reste sur cet appareil, comme dans une application d'authentification.
export const savedSecret = (username) => readSecrets()[username] || null;

export function saveSecret(username, secret) {
  try {
    const all = readSecrets();
    if (secret) all[username] = secret;
    else delete all[username];
    localStorage.setItem(AUTH_KEY, JSON.stringify(all));
  } catch {
    /* non memorise */
  }
}

function base32Decode(text) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const ch of text.replace(/=+$/, "").toUpperCase()) {
    const value = alphabet.indexOf(ch);
    if (value >= 0) bits += value.toString(2).padStart(5, "0");
  }
  const bytes = new Uint8Array(Math.floor(bits.length / 8));
  for (let i = 0; i < bytes.length; i += 1) bytes[i] = parseInt(bits.slice(i * 8, i * 8 + 8), 2);
  return bytes;
}

// Code TOTP (RFC 6238) calcule dans le navigateur : HMAC-SHA1 du numero de periode de 30 s.
export async function totp(secret, when = Date.now()) {
  if (!globalThis.crypto?.subtle) throw new Error("Calcul du code indisponible sur cette connexion (HTTPS ou localhost requis).");
  const counter = new DataView(new ArrayBuffer(8));
  counter.setUint32(4, Math.floor(when / 30000));
  const key = await crypto.subtle.importKey("raw", base32Decode(secret), { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
  const digest = new Uint8Array(await crypto.subtle.sign("HMAC", key, counter.buffer));
  const offset = digest[digest.length - 1] & 0x0f;
  const value = ((digest[offset] & 0x7f) << 24) | (digest[offset + 1] << 16) | (digest[offset + 2] << 8) | digest[offset + 3];
  return String(value % 1000000).padStart(6, "0");
}

// Telechargement d'un fichier protege par la session (releve PDF, export CSV).
export async function download(path, token, filename) {
  const response = await fetch(`/api${path}`, { headers: { Authorization: `Bearer ${token}` } });
  if (!response.ok) {
    let detail = `Téléchargement impossible (${response.status})`;
    try { detail = (await response.json()).detail || detail; } catch { /* pas de JSON */ }
    throw new Error(detail);
  }
  const url = URL.createObjectURL(await response.blob());
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export const day = (iso) => new Date(iso).toLocaleDateString("fr-FR", { day: "numeric", month: "long", year: "numeric" });
export const dayTime = (iso) => new Date(iso).toLocaleString("fr-FR", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
