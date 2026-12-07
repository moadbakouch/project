import { useCallback, useEffect, useState } from "react";
import Icon from "../components/Icon.jsx";
import { dayTime, saveSecret, savedSecret, totp } from "../device.js";

// Securite du compte : double authentification (TOTP) et appareils connectes.
export default function Security({ api, session, notify, signOut }) {
  const username = session.user.username;
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [password, setPassword] = useState("");
  const [setup, setSetup] = useState(null);   // { secret, uri } : cle generee, pas encore activee
  const [code, setCode] = useState("");
  const [backup, setBackup] = useState(null);
  const [live, setLive] = useState(null);     // code courant de l'authentificateur de cet appareil

  const load = useCallback(() => api("/security").then(setData).catch((e) => setError(e.message)), [api]);
  useEffect(() => { load(); }, [load]);

  const secret = setup?.secret || (data?.twofa.enabled ? savedSecret(username) : null);
  useEffect(() => {
    if (!secret) { setLive(null); return undefined; }
    let alive = true;
    const tick = () => totp(secret).then((c) => alive && setLive(c)).catch(() => alive && setLive(null));
    tick();
    const id = window.setInterval(tick, 1000);
    return () => { alive = false; window.clearInterval(id); };
  }, [secret]);

  async function run(fn) {
    setError(null);
    try { await fn(); await load(); } catch (e) { setError(e.message); }
  }
  const start = () => run(async () => {
    setSetup(await api("/security/2fa/setup", { method: "POST", body: { password } }));
    setPassword("");
    setBackup(null);
  });
  const enable = () => run(async () => {
    const result = await api("/security/2fa/enable", { method: "POST", body: { code } });
    saveSecret(username, setup.secret);       // cet appareil devient l'authentificateur
    setBackup(result.backup_codes);
    setSetup(null);
    setCode("");
    notify("Double authentification activée");
  });
  const disable = () => run(async () => {
    await api("/security/2fa/disable", { method: "POST", body: { password } });
    saveSecret(username, null);
    setPassword("");
    setBackup(null);
    notify("Double authentification désactivée");
  });
  const revoke = (device) => run(async () => {
    await api(`/security/devices/${device.id}`, { method: "DELETE" });
    if (device.current) signOut();
    else notify("Appareil retiré, sa session est fermée");
  });

  if (!data) return error ? <p className="error-text" role="alert">{error}</p> : <div className="row muted"><span className="spinner" />Chargement</div>;
  const on = data.twofa.enabled;

  return (
    <div className="narrow" style={{ maxWidth: 640 }}>
      <div className="page-head"><h1>Sécurité</h1></div>
      {error && <div className="notice red" style={{ marginBottom: 16 }}><Icon name="alert" /><div><strong>La demande a échoué</strong><p>{error}</p></div></div>}
      <div className="stack lg">
        <section>
          <div className="section-title">Vérification en deux étapes</div>
          <div className="panel pad stack">
            <div className="row between">
              <div><strong>Code à usage unique à la connexion</strong>
                <div className="small muted">Un mot de passe volé ne suffit plus pour entrer dans votre compte.</div></div>
              <span className={`tag ${on ? "green" : ""}`}>{on ? "Activée" : "Désactivée"}</span>
            </div>

            {!on && !setup && (
              <form className="row wrap" onSubmit={(e) => { e.preventDefault(); start(); }}>
                <label className="field grow"><span>Mot de passe (pour confirmer que c'est vous)</span>
                  <input className="input" type="password" value={password} autoComplete="current-password" onChange={(e) => setPassword(e.target.value)} /></label>
                <button className="btn primary" style={{ alignSelf: "flex-end" }} disabled={!password}>Activer</button>
              </form>
            )}

            {setup && (
              <form className="stack" onSubmit={(e) => { e.preventDefault(); enable(); }}>
                <p className="small">1. Ajoutez cette clé dans une application d'authentification (saisie manuelle, type « basé sur le temps »). Cet appareil peut aussi servir d'authentificateur.</p>
                <dl className="kv data"><dt>Clé secrète</dt><dd>{setup.secret.match(/.{1,4}/g).join(" ")}</dd>
                  <dt>Adresse otpauth</dt><dd>{setup.uri}</dd></dl>
                <p className="small">2. Saisissez le code à 6 chiffres affiché.</p>
                <div className="row wrap">
                  <input className="input mono grow" inputMode="numeric" maxLength={6} placeholder="000000" value={code} aria-label="Code"
                         onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))} />
                  {live && <button type="button" className="btn" onClick={() => setCode(live)}>Code de cet appareil : <span className="mono">{live}</span></button>}
                </div>
                <div className="row">
                  <button type="button" className="btn grow" onClick={() => { setSetup(null); setCode(""); }}>Annuler</button>
                  <button className="btn primary grow" disabled={code.length !== 6}>Vérifier et activer</button>
                </div>
              </form>
            )}

            {backup && (
              <div className="notice amber"><Icon name="lock" />
                <div className="grow"><strong>Codes de secours</strong>
                  <p>Notez-les maintenant : ils ne seront plus affichés. Chacun sert une seule fois si vous perdez votre authentificateur.</p>
                  <div className="mono codes">{backup.map((c) => <span key={c}>{c.slice(0, 4)} {c.slice(4)}</span>)}</div></div>
              </div>
            )}

            {on && (
              <>
                <dl className="kv">
                  <dt>Codes de secours restants</dt><dd>{data.twofa.backup_left}</dd>
                  <dt>Authentificateur de cet appareil</dt>
                  <dd>{live ? <span className="mono">{live}</span> : "Non configuré sur cet appareil"}</dd>
                </dl>
                <form className="row wrap" onSubmit={(e) => { e.preventDefault(); disable(); }}>
                  <label className="field grow"><span>Mot de passe</span>
                    <input className="input" type="password" value={password} autoComplete="current-password" onChange={(e) => setPassword(e.target.value)} /></label>
                  <button className="btn danger" style={{ alignSelf: "flex-end" }} disabled={!password}>Désactiver</button>
                </form>
              </>
            )}
          </div>
        </section>

        <section>
          <div className="section-title">Appareils connectés</div>
          <div className="list">
            {data.devices.length === 0 && <div className="empty">Aucun appareil enregistré</div>}
            {data.devices.map((d) => (
              <div key={d.id} className="list-row">
                <span className="avatar"><Icon name="pay" size={18} /></span>
                <div className="grow">
                  <div className="title">{d.label} {d.current && <span className="tag blue">Cet appareil</span>} {d.trusted && <span className="tag green">De confiance</span>}</div>
                  <div className="sub">Première connexion {dayTime(d.first_seen)}, dernière {dayTime(d.last_seen)}</div>
                </div>
                <button className="btn sm" onClick={() => revoke(d)}>{d.current ? "Déconnecter" : "Retirer"}</button>
              </div>
            ))}
          </div>
          <p className="hint" style={{ marginTop: 8 }}>Retirer un appareil ferme immédiatement sa session. Vous êtes prévenu à chaque connexion depuis un nouvel appareil.</p>
        </section>
      </div>
    </div>
  );
}
