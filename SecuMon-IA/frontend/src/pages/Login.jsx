import { useEffect, useState } from "react";
import Icon, { Brand } from "../components/Icon.jsx";
import { savedSecret, totp } from "../device.js";

export default function Login({ api, onSignIn, dark, toggleTheme }) {
  const [users, setUsers] = useState([]);
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [second, setSecond] = useState(null); // { challenge, username } : deuxieme facteur attendu
  const [code, setCode] = useState("");
  const [trust, setTrust] = useState(false);

  useEffect(() => {
    api("/demo/users").then(setUsers).catch((e) => setError(e.message));
  }, [api]);

  async function submit(name, pass) {
    setBusy(true);
    setError(null);
    try {
      const result = await api("/auth/login", { method: "POST", body: { username: name, password: pass } });
      if (result.status === "2fa_required") {
        setSecond({ challenge: result.challenge, username: name.trim().toLowerCase() });
        setCode("");
      } else {
        onSignIn(result);
      }
    } catch (e) {
      setError(e.status === 429 ? `${e.message} (${e.data?.retry_after || 120} s)` : e.message);
    } finally {
      setBusy(false);
    }
  }

  async function confirm() {
    setBusy(true);
    setError(null);
    try {
      onSignIn(await api("/auth/2fa", { method: "POST", body: { challenge: second.challenge, code, trust } }));
    } catch (e) {
      setError(e.message);
      if (/expirée|Recommencez/.test(e.message)) setSecond(null);
    } finally {
      setBusy(false);
    }
  }

  async function fillFromDevice() {
    try {
      setCode(await totp(savedSecret(second.username)));
      setError(null);
    } catch (e) {
      setError(e.message);
    }
  }

  return (
    <div className="login">
      <div className="login-art">
        <div className="row between">
          <Brand />
          <button className="icon-btn" onClick={toggleTheme} aria-label={dark ? "Passer au thème clair" : "Passer au thème sombre"}>
            <Icon name={dark ? "sun" : "moon"} />
          </button>
        </div>
        <p>Une banque fictive pour éprouver une vraie sécurité monétique.</p>
      </div>
      <div className="login-side">
      <div className="login-box">

        {second ? (
          <form className="stack" onSubmit={(e) => { e.preventDefault(); confirm(); }}>
            <h1>Vérification en deux étapes</h1>
            <p className="muted">Saisissez le code à 6 chiffres de votre application d'authentification, ou un code de secours à 8 chiffres.</p>
            <label className="field"><span>Code</span>
              <input className="input amount mono" inputMode="numeric" maxLength={8} value={code} autoFocus autoComplete="one-time-code"
                     onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))} />
            </label>
            {savedSecret(second.username) && (
              <button type="button" className="btn" onClick={fillFromDevice}><Icon name="lock" size={16} />Utiliser l'authentificateur de cet appareil</button>
            )}
            <label className="row small"><input type="checkbox" checked={trust} onChange={(e) => setTrust(e.target.checked)} />
              Faire confiance à cet appareil (plus de code ici)</label>
            {error && <p className="error-text" role="alert">{error}</p>}
            <div className="row">
              <button type="button" className="btn grow" onClick={() => { setSecond(null); setError(null); }}>Annuler</button>
              <button className="btn primary grow" disabled={busy || (code.length !== 6 && code.length !== 8)}>
                {busy ? <span className="spinner" /> : "Valider"}
              </button>
            </div>
          </form>
        ) : (
          <>
            <form className="stack" onSubmit={(e) => { e.preventDefault(); submit(username, password); }}>
              <h1>Connexion</h1>
              <label className="field"><span>Identifiant</span>
                <input className="input" value={username} autoComplete="username" autoCapitalize="none"
                       onChange={(e) => setUsername(e.target.value)} />
              </label>
              <label className="field"><span>Mot de passe</span>
                <input className="input" type="password" value={password} autoComplete="current-password"
                       onChange={(e) => setPassword(e.target.value)} />
              </label>
              {error && <p className="error-text" role="alert">{error}</p>}
              <button className="btn primary block" disabled={busy || !username || !password}>
                {busy ? <span className="spinner" /> : "Se connecter"}
              </button>
            </form>

            <h2>Comptes de test</h2>
            <div className="list">
              {users.map((u) => (
                <button key={u.username} className="list-row" disabled={busy} onClick={() => submit(u.username, u.password)}>
                  <span className="avatar round">{u.name.split(" ").map((p) => p[0]).join("")}</span>
                  <span className="grow">
                    <span className="title" style={{ display: "block" }}>{u.name}</span>
                    <span className="sub">
                      {u.role === "customer" ? `Client à ${u.city}, code PIN ${u.pin}` : u.title || { lead: "Responsable SOC", auditor: "Auditeur (lecture seule)" }[u.soc_role] || "Analyste sécurité"}
                    </span>
                  </span>
                  <Icon name="chevron" size={18} style={{ color: "var(--text-3)" }} />
                </button>
              ))}
            </div>
            <p className="hint">
              Touchez un compte pour entrer sans rien saisir. Personnes et argent fictifs. Mots de passe :
              {" "}<b>demo1234</b> pour les clients, <b>soc-demo</b> pour l'analyste,
              {" "}<b>soc-lead</b> pour le responsable SOC, <b>soc-audit</b> pour l'auditeur.
            </p>
          </>
        )}
      </div>
      </div>
    </div>
  );
}
