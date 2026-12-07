import { useCallback, useEffect, useState } from "react";
import { fmt } from "../api.js";
import { day, dayTime } from "../device.js";
import Icon from "./Icon.jsx";

// Beneficiaires enregistres : ajout par IBAN (controle modulo 97), delai de securite de 24 h.
export function Beneficiaries({ api, targets, reload, notify }) {
  const [name, setName] = useState("");
  const [iban, setIban] = useState("");
  const [error, setError] = useState(null);
  const saved = targets.filter((t) => !t.own);

  async function run(fn, done) {
    setError(null);
    try { await fn(); await reload(); notify(done); return true; } catch (e) { setError(e.message); return false; }
  }
  return (
    <section>
      <div className="section-title">Bénéficiaires</div>
      <div className="panel">
        {saved.length === 0 && <div className="empty">Aucun bénéficiaire</div>}
        {saved.map((b) => (
          <div key={b.beneficiary_id} className="list-row">
            <span className="avatar">{b.name[0].toUpperCase()}</span>
            <div className="grow">
              <div className="title">{b.name}</div>
              <div className="sub"><span className="mono">{b.iban}</span>, {b.bank}</div>
              {b.limited && <div className="sub warn-text">Nouveau : limité à {fmt(b.limit)} MAD jusqu'au {dayTime(b.available_at)}</div>}
            </div>
            <button className="btn sm" onClick={() => run(() => api(`/beneficiaries/${b.beneficiary_id}`, { method: "DELETE" }), "Bénéficiaire supprimé")}>Supprimer</button>
          </div>
        ))}
        <form className="pad row wrap" style={{ borderTop: "1px solid var(--border)" }}
              onSubmit={async (e) => { e.preventDefault(); if (await run(() => api("/beneficiaries", { method: "POST", body: { name, iban } }), "Bénéficiaire ajouté")) { setName(""); setIban(""); } }}>
          <label className="field grow"><span>Nom</span><input className="input" maxLength={60} value={name} onChange={(e) => setName(e.target.value)} /></label>
          <label className="field grow"><span>IBAN</span><input className="input mono" maxLength={42} value={iban} autoCapitalize="characters" spellCheck={false} onChange={(e) => setIban(e.target.value)} /></label>
          <button className="btn" style={{ alignSelf: "flex-end" }} disabled={name.trim().length < 2 || iban.replace(/\s/g, "").length < 15}>Ajouter</button>
          <span className="hint" style={{ flexBasis: "100%" }}>L'IBAN est vérifié avant l'ajout. Pendant 24 heures, les virements vers un nouveau bénéficiaire sont limités : c'est le temps de réagir si quelqu'un l'a ajouté à votre place.</span>
          {error && <p className="error-text" role="alert" style={{ flexBasis: "100%" }}>{error}</p>}
        </form>
      </div>
    </section>
  );
}

const FREQUENCY = { once: "Une fois", weekly: "Chaque semaine", monthly: "Chaque mois" };
const PLAN_STATUS = { active: ["green", "Actif"], done: ["", "Terminé"], cancelled: ["", "Annulé"] };

// Virements programmes et permanents, executes par la banque a l'echeance.
export function Scheduled({ api, overview, targets, notify, refresh }) {
  const tomorrow = new Date(Date.now() + 86400000).toISOString().slice(0, 10);
  const [plans, setPlans] = useState([]);
  const [form, setForm] = useState({ source: overview.accounts[0].id, target: "", amount: "", label: "", date: tomorrow, frequency: "monthly" });
  const [challenge, setChallenge] = useState(null);
  const [code, setCode] = useState("");
  const [error, setError] = useState(null);
  const load = useCallback(() => api("/scheduled").then(setPlans).catch((e) => setError(e.message)), [api]);
  useEffect(() => { load(); }, [load, overview.accounts.map((a) => a.balance).join()]);
  const options = targets.filter((t) => t.id !== form.source);

  async function run(fn) {
    setError(null);
    try {
      const result = await fn();
      if (result.status === "otp_required") { setChallenge(result.challenge); refresh(); return; }
      setChallenge(null);
      setCode("");
      if (result.status === "scheduled") { setForm({ ...form, amount: "", label: "" }); notify("Virement programmé"); }
      await load();
    } catch (e) {
      setError(e.message);
      if (["cancelled", "expired"].includes(e.data?.code)) { setChallenge(null); setCode(""); }
    }
  }
  return (
    <section>
      <div className="section-title">Virements programmés</div>
      <div className="panel">
        {!challenge ? (
          <form className="pad stack" onSubmit={(e) => { e.preventDefault(); run(() => api("/scheduled", { method: "POST", body: { ...form, amount: Math.round(Number(form.amount) * 100) / 100 } })); }}>
            <div className="row wrap">
              <label className="field grow"><span>Depuis</span>
                <select className="input" value={form.source} onChange={(e) => setForm({ ...form, source: e.target.value, target: "" })}>
                  {overview.accounts.map((a) => <option key={a.id} value={a.id}>{a.label}</option>)}
                </select></label>
              <label className="field grow"><span>Vers</span>
                <select className="input" value={form.target} onChange={(e) => setForm({ ...form, target: e.target.value })}>
                  <option value="">Choisissez le bénéficiaire</option>
                  {options.map((t) => <option key={t.id} value={t.id}>{t.own ? t.label : t.name}</option>)}
                </select></label>
            </div>
            <div className="row wrap">
              <label className="field grow"><span>Montant (MAD)</span>
                <input className="input num" inputMode="decimal" placeholder="0,00" value={form.amount}
                       onChange={(e) => setForm({ ...form, amount: e.target.value.replace(",", ".").replace(/[^0-9.]/g, "") })} /></label>
              <label className="field grow"><span>Première exécution</span>
                <input className="input" type="date" min={tomorrow} value={form.date} onChange={(e) => setForm({ ...form, date: e.target.value })} /></label>
              <label className="field grow"><span>Fréquence</span>
                <select className="input" value={form.frequency} onChange={(e) => setForm({ ...form, frequency: e.target.value })}>
                  {Object.entries(FREQUENCY).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
                </select></label>
            </div>
            <label className="field"><span>Motif (facultatif)</span><input className="input" maxLength={60} value={form.label} onChange={(e) => setForm({ ...form, label: e.target.value })} /></label>
            {error && <p className="error-text" role="alert">{error}</p>}
            <button className="btn" disabled={!form.target || !(Number(form.amount) > 0)}>Programmer</button>
          </form>
        ) : (
          <form className="pad stack" onSubmit={(e) => { e.preventDefault(); run(() => api("/scheduled/confirm", { method: "POST", body: { challenge, code } })); }}>
            <strong>Saisissez le code à 6 chiffres envoyé sur votre téléphone</strong>
            <input className="input amount mono" inputMode="numeric" maxLength={6} value={code} autoFocus autoComplete="one-time-code" aria-label="Code"
                   onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))} />
            {error && <p className="error-text" role="alert">{error}</p>}
            <div className="row">
              <button type="button" className="btn grow" onClick={() => { setChallenge(null); setCode(""); setError(null); }}>Annuler</button>
              <button className="btn primary grow" disabled={code.length !== 6}>Confirmer</button>
            </div>
          </form>
        )}
        {plans.map((p) => (
          <div key={p.id} className="list-row" style={{ borderTop: "1px solid var(--border)", alignItems: "flex-start" }}>
            <span className="avatar"><Icon name="transfer" size={16} /></span>
            <div className="grow">
              <div className="title">{fmt(p.amount)} MAD vers {p.target_name}</div>
              <div className="sub">{FREQUENCY[p.frequency]}, depuis {p.source_label}{p.next_date ? `, prochaine exécution le ${day(p.next_date)}` : ""}</div>
              {p.history.slice(-3).map((h) => (
                <div key={h.date} className={`sub ${h.status === "failed" ? "bad-text" : ""}`}>{day(h.date)} : {h.detail}</div>
              ))}
            </div>
            <span className={`tag ${PLAN_STATUS[p.status][0]}`}>{PLAN_STATUS[p.status][1]}</span>
            {p.status === "active" && <button className="btn sm" onClick={() => run(() => api(`/scheduled/${p.id}`, { method: "DELETE" }))}>Annuler</button>}
          </div>
        ))}
      </div>
    </section>
  );
}
