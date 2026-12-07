import { useCallback, useEffect, useState } from "react";
import { fmt } from "../api.js";
import { day, dayTime } from "../device.js";
import Icon from "./Icon.jsx";

const V_STATUS = { active: ["green", "Active"], used: ["", "Utilisée"], cancelled: ["", "Annulée"], expired: ["", "Expirée"] };

// Cartes virtuelles a usage unique : un numero jetable pour un achat en ligne.
export function VirtualCards({ api, card, notify }) {
  const [cards, setCards] = useState([]);
  const [limit, setLimit] = useState("500");
  const [error, setError] = useState(null);
  const load = useCallback(() => api(`/cards/${card.id}/virtual`).then(setCards).catch((e) => setError(e.message)), [api, card.id]);
  useEffect(() => { load(); }, [load]);

  async function run(fn, done) {
    setError(null);
    try { await fn(); await load(); if (done) notify(done); } catch (e) { setError(e.message); }
  }
  return (
    <section>
      <div className="section-title">Cartes virtuelles à usage unique</div>
      <div className="panel">
        <form className="pad row wrap" onSubmit={(e) => { e.preventDefault(); run(() => api(`/cards/${card.id}/virtual`, { method: "POST", body: { limit: Number(limit) } }), "Carte virtuelle créée"); }}>
          <label className="field grow"><span>Plafond de la carte (MAD)</span>
            <input className="input num" inputMode="numeric" value={limit} onChange={(e) => setLimit(e.target.value.replace(/[^0-9]/g, ""))} /></label>
          <button className="btn" style={{ alignSelf: "flex-end" }} disabled={!(Number(limit) > 0)}>Créer</button>
          <span className="hint" style={{ flexBasis: "100%" }}>Un numéro différent de votre carte, valable 24 heures, pour un seul paiement en ligne. Volé ensuite, il ne vaut plus rien.</span>
          {error && <p className="error-text" role="alert" style={{ flexBasis: "100%" }}>{error}</p>}
        </form>
        {cards.map((v) => (
          <div key={v.id} className="list-row" style={{ borderTop: "1px solid var(--border)" }}>
            <div className="grow">
              <div className="title mono">{v.number || `•••• •••• •••• ${v.last4}`}</div>
              <div className="sub">Plafond {fmt(v.limit)} MAD, {v.status === "used" ? `utilisée chez ${v.used_for}` : `expire ${dayTime(v.expires)}`}</div>
            </div>
            <span className={`tag ${V_STATUS[v.status][0]}`}>{V_STATUS[v.status][1]}</span>
            {v.status === "active" && <button className="btn sm" onClick={() => run(() => api(`/virtual/${v.id}`, { method: "DELETE" }), "Carte virtuelle annulée")}>Annuler</button>}
          </div>
        ))}
      </div>
    </section>
  );
}

// Blocage par categorie de commerce et par pays, applique par la banque a chaque autorisation.
export function CardRules({ api, card, notify }) {
  const [rules, setRules] = useState(null);
  const [error, setError] = useState(null);
  useEffect(() => { api(`/cards/${card.id}/rules`).then(setRules).catch((e) => setError(e.message)); }, [api, card.id]);

  async function toggle(kind, key) {
    const mccs = rules.categories.filter((c) => c.blocked !== (kind === "mcc" && c.mcc === key)).map((c) => c.mcc);
    const countries = rules.countries.filter((c) => c.blocked !== (kind === "country" && c.name === key)).map((c) => c.name);
    setError(null);
    try {
      setRules(await api(`/cards/${card.id}/rules`, { method: "PUT", body: { blocked_mccs: mccs, blocked_countries: countries } }));
      notify("Réglages de la carte enregistrés");
    } catch (e) { setError(e.message); }
  }
  if (!rules) return error ? <p className="error-text" role="alert">{error}</p> : null;
  const nCat = rules.categories.filter((c) => c.blocked).length;
  const nCountry = rules.countries.filter((c) => c.blocked).length;
  return (
    <section>
      <div className="section-title">Blocages par catégorie et par pays</div>
      {error && <p className="error-text" role="alert">{error}</p>}
      <div className="stack" style={{ gap: 8 }}>
        <details className="fold">
          <summary><span>Catégories de commerce</span><span className="caret">{nCat ? `${nCat} bloquée${nCat > 1 ? "s" : ""}` : "Toutes autorisées"}</span></summary>
          <div className="chips">{rules.categories.map((c) => (
            <button key={c.mcc} aria-pressed={c.blocked} onClick={() => toggle("mcc", c.mcc)}>{c.blocked && <Icon name="x" size={14} />}{c.label}</button>
          ))}</div>
        </details>
        <details className="fold">
          <summary><span>Pays (paiements en magasin)</span><span className="caret">{nCountry ? `${nCountry} bloqué${nCountry > 1 ? "s" : ""}` : "Tous autorisés"}</span></summary>
          <div className="chips">{rules.countries.map((c) => (
            <button key={c.name} aria-pressed={c.blocked} onClick={() => toggle("country", c.name)}>{c.blocked && <Icon name="x" size={14} />}{c.name}</button>
          ))}</div>
        </details>
      </div>
      <p className="hint" style={{ marginTop: 8 }}>Touchez une catégorie ou un pays pour le bloquer. Un paiement bloqué est refusé avec le code 57.</p>
    </section>
  );
}

// Avis de voyage : le pays annonce n'est plus une surprise pour l'IA, et ses blocages sont leves.
export function TravelNotices({ api, card, notify }) {
  const today = new Date().toISOString().slice(0, 10);
  const [notices, setNotices] = useState([]);
  const [countries, setCountries] = useState([]);
  const [form, setForm] = useState({ country: "", start: today, end: today });
  const [error, setError] = useState(null);
  useEffect(() => {
    api("/travel").then(setNotices).catch((e) => setError(e.message));
    api(`/cards/${card.id}/rules`).then((r) => setCountries(r.countries.map((c) => c.name))).catch(() => {});
  }, [api, card.id]);

  async function run(fn, done) {
    setError(null);
    try { setNotices(await fn()); notify(done); } catch (e) { setError(e.message); }
  }
  return (
    <section>
      <div className="section-title">Avis de voyage</div>
      <div className="panel">
        <form className="pad row wrap" onSubmit={(e) => { e.preventDefault(); run(() => api("/travel", { method: "POST", body: form }), "Voyage enregistré"); }}>
          <label className="field grow"><span>Pays</span>
            <select className="input" value={form.country} onChange={(e) => setForm({ ...form, country: e.target.value })}>
              <option value="">Choisissez un pays</option>
              {countries.map((c) => <option key={c}>{c}</option>)}
            </select></label>
          <label className="field"><span>Du</span><input className="input" type="date" min={today} value={form.start} onChange={(e) => setForm({ ...form, start: e.target.value })} /></label>
          <label className="field"><span>Au</span><input className="input" type="date" min={form.start} value={form.end} onChange={(e) => setForm({ ...form, end: e.target.value })} /></label>
          <button className="btn" style={{ alignSelf: "flex-end" }} disabled={!form.country}>Ajouter</button>
          <span className="hint" style={{ flexBasis: "100%" }}>Pendant le voyage, vos paiements dans ce pays ne sont plus bloqués par vos réglages « étranger » et ne comptent plus comme un nouveau pays pour la détection de fraude.</span>
          {error && <p className="error-text" role="alert" style={{ flexBasis: "100%" }}>{error}</p>}
        </form>
        {notices.map((n) => (
          <div key={n.id} className="list-row" style={{ borderTop: "1px solid var(--border)" }}>
            <span className="avatar"><Icon name="globe" size={18} /></span>
            <div className="grow"><div className="title">{n.country}</div><div className="sub">Du {day(n.start)} au {day(n.end)}</div></div>
            {n.active && <span className="tag green">En cours</span>}
            <button className="btn sm" onClick={() => run(() => api(`/travel/${n.id}`, { method: "DELETE" }), "Voyage supprimé")}>Supprimer</button>
          </div>
        ))}
      </div>
    </section>
  );
}

const STEP_ICON = { reported: "alert", card_blocked: "snow", refunded: "arrowDown", closed: "check" };

// Suivi des contestations : chaque etape datee, du signalement a la cloture.
export function Disputes({ api, notes }) {
  const [items, setItems] = useState([]);
  useEffect(() => { api("/disputes").then(setItems).catch(() => {}); }, [api, notes?.length]);
  if (!items.length) return null;
  return (
    <section>
      <div className="section-title">Contestations</div>
      <div className="stack">
        {items.map((d) => (
          <div key={d.id} className="panel pad">
            <div className="row between">
              <div><strong>{fmt(d.amount)} MAD chez {d.merchant}</strong><div className="small muted mono">{d.id}</div></div>
              <span className={`tag ${d.status === "open" ? "amber" : "green"}`}>{d.status === "open" ? "En cours d'examen" : "Close"}</span>
            </div>
            <ol className="timeline">
              {d.steps.map((s) => (
                <li key={s.key}><span className="mark"><Icon name={STEP_ICON[s.key] || "info"} size={14} /></span>
                  <div><div>{s.label}</div><div className="small muted">{dayTime(s.ts)}</div></div></li>
              ))}
              {d.status === "open" && <li className="todo"><span className="mark" /><div className="muted">Clôture du dossier par un analyste</div></li>}
            </ol>
          </div>
        ))}
      </div>
    </section>
  );
}
