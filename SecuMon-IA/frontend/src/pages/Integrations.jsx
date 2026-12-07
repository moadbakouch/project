import { useCallback, useEffect, useState } from "react";
import { clock } from "../api.js";
import { usePoll } from "../App.jsx";
import Icon from "../components/Icon.jsx";
import { SEVERITY } from "../labels.js";
import { CHANNELS, OUTBOX_STATUS } from "../socLabels.js";

export default function Integrations({ api, me, notify }) {
  const [data, setData] = useState(null);
  const [form, setForm] = useState(null);
  const [secret, setSecret] = useState(null);
  const [busy, setBusy] = useState(false);
  const load = useCallback(async () => {
    try { setData(await api("/soc/integrations")); } catch { /* garde l'affichage courant */ }
  }, [api]);
  usePoll(load, 3000, [load]);
  // Le formulaire part des reglages du serveur, une seule fois (sinon la saisie serait ecrasee).
  useEffect(() => {
    if (data && !form) {
      setForm({ syslog: { ...data.syslog, port: String(data.syslog.port) }, webhook: { enabled: data.webhook.enabled, url: data.webhook.url, secret: "" },
                min_severity: data.min_severity });
    }
  }, [data, form]);

  if (!data || !form) return <div className="row muted"><span className="spinner" />Chargement</div>;
  const lead = me?.is_lead;
  const set = (group, patch) => setForm({ ...form, [group]: { ...form[group], ...patch } });

  async function save(e) {
    e.preventDefault();
    setBusy(true);
    try {
      const saved = await api("/soc/integrations", { method: "PUT", body: {
        syslog: { ...form.syslog, port: Number(form.syslog.port) || 514 },
        webhook: { enabled: form.webhook.enabled, url: form.webhook.url, secret: form.webhook.secret || null },
        min_severity: form.min_severity } });
      setSecret(saved.generated_secret);
      setForm({ ...form, webhook: { ...form.webhook, secret: "" } });
      await load();
      notify("Intégrations enregistrées");
    } catch (err) { notify(err.message); } finally { setBusy(false); }
  }
  async function post(path, done) {
    setBusy(true);
    try { await api(path, { method: "POST" }); await load(); if (done) notify(done); }
    catch (err) { notify(err.message); } finally { setBusy(false); }
  }

  return (
    <div className="cols even">
      <form className="stack" onSubmit={save}>
        {!lead && <div className="notice"><Icon name="lock" /><div><strong>Réglages réservés au responsable SOC</strong><p>Vous pouvez consulter la configuration et la boîte d'envoi, et relancer un envoi en échec.</p></div></div>}
        <fieldset className="panel pad stack" disabled={!lead} style={{ border: "1px solid var(--border)", margin: 0 }}>
          <div className="row between"><h2>SIEM (syslog)</h2>
            <button type="button" className="switch" role="switch" aria-checked={form.syslog.enabled} aria-label="Activer syslog"
                    onClick={() => set("syslog", { enabled: !form.syslog.enabled })} /></div>
          <div className="row wrap">
            <label className="field grow"><span>Adresse du collecteur</span>
              <input className="input mono" value={form.syslog.host} onChange={(e) => set("syslog", { host: e.target.value })} /></label>
            <label className="field" style={{ width: 110 }}><span>Port UDP</span>
              <input className="input mono" inputMode="numeric" value={form.syslog.port} onChange={(e) => set("syslog", { port: e.target.value.replace(/\D/g, "") })} /></label>
          </div>
          <span className="hint">Une ligne RFC 5424 par alerte, en UDP.</span>
        </fieldset>

        <fieldset className="panel pad stack" disabled={!lead} style={{ border: "1px solid var(--border)", margin: 0 }}>
          <div className="row between"><h2>Webhook signé</h2>
            <button type="button" className="switch" role="switch" aria-checked={form.webhook.enabled} aria-label="Activer le webhook"
                    onClick={() => set("webhook", { enabled: !form.webhook.enabled })} /></div>
          <label className="field"><span>Adresse (http ou https)</span>
            <input className="input mono" placeholder="https://exemple.test/alertes" value={form.webhook.url} onChange={(e) => set("webhook", { url: e.target.value })} /></label>
          <label className="field"><span>Secret partagé {data.webhook.has_secret ? "(déjà défini, laisser vide pour le garder)" : "(vide : généré automatiquement)"}</span>
            <input className="input mono" type="password" autoComplete="off" value={form.webhook.secret} onChange={(e) => set("webhook", { secret: e.target.value })} /></label>
          <span className="hint">Corps JSON signé en HMAC-SHA256 de « horodatage.corps », dans l'en-tête X-SecuMon-Signature. Convient à un outil de messagerie d'équipe ou à un service d'astreinte.</span>
          {secret && <div className="notice amber"><Icon name="lock" /><div><strong>Secret généré, affiché une seule fois</strong><p className="mono" style={{ overflowWrap: "anywhere" }}>{secret}</p></div></div>}
        </fieldset>

        <fieldset className="panel pad stack" disabled={!lead} style={{ border: "1px solid var(--border)", margin: 0 }}>
          <label className="field"><span>Gravité minimale envoyée</span>
            <select className="input" value={form.min_severity} onChange={(e) => setForm({ ...form, min_severity: e.target.value })}>
              {["low", "medium", "high", "critical"].map((id) => <option key={id} value={id}>{SEVERITY[id]}</option>)}
            </select></label>
          <div className="row wrap">
            <button className="btn primary" disabled={busy}>Enregistrer</button>
            <button type="button" className="btn" disabled={busy || !(data.syslog.enabled || data.webhook.enabled)}
                    onClick={() => post("/soc/integrations/test", "Message de test envoyé")}>Envoyer un message de test</button>
          </div>
        </fieldset>
      </form>

      <section className="panel">
        <div className="panel-head"><h2>Boîte d'envoi</h2><span className="small muted">{data.outbox.length}</span></div>
        {data.outbox.length === 0 ? <div className="empty">Aucun message. Les nouvelles alertes partent dès qu'un canal est activé.</div> : (
          <div className="table-wrap"><table className="table">
            <thead><tr><th>Heure</th><th>Canal</th><th>Message</th><th>État</th><th /></tr></thead>
            <tbody>
              {data.outbox.map((e) => (
                <tr key={e.id}>
                  <td className="mono small">{clock(e.ts)}</td>
                  <td>{CHANNELS[e.channel]}<div className="small muted mono" style={{ overflowWrap: "anywhere" }}>{e.target}</div></td>
                  <td>{e.title}<div className="small muted mono">{e.alert}</div></td>
                  <td><span className={`tag ${OUTBOX_STATUS[e.status][0]}`}>{OUTBOX_STATUS[e.status][1]}</span>
                    {e.error && <div className="small muted">{e.error}, {e.attempts} tentatives</div>}</td>
                  <td className="right">{e.status === "failed" && me?.can_write && (
                    <button className="btn sm" disabled={busy} onClick={() => post(`/soc/integrations/outbox/${e.id}/retry`)}>Relancer</button>
                  )}</td>
                </tr>
              ))}
            </tbody>
          </table></div>
        )}
      </section>
    </div>
  );
}
