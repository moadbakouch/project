import { useCallback, useEffect, useState } from "react";
import { fmt, when } from "../api.js";
import { usePoll } from "../App.jsx";
import { Scores } from "../components/Trace.jsx";

const SIGNALS = {
  amt_ratio_avg_90d: "Montant / moyenne sur 90 jours", n_tx_1h: "Paiements, dernière heure",
  n_tx_24h: "Paiements, dernières 24 h", n_err_24h: "Tentatives échouées, 24 h",
  secs_since_prev: "Secondes depuis le précédent", dist_home_km: "Distance du domicile (km)",
  dist_prev_km: "Distance depuis le précédent (km)", speed_kmh: "Vitesse depuis le précédent (km/h)",
  country_new: "Nouveau pays", merchant_new: "Nouveau commerçant", mcc_new: "Nouvelle catégorie de commerce",
};
const show = (v) => (v === null || v === undefined ? "n/d" : v === true ? "oui" : v === false ? "non" : fmt(v));
const STATUS = { pending: ["amber", "Ouvert"], cleared: ["green", "Légitime"], confirmed_fraud: ["red", "Fraude"] };

export default function Reviews({ api, refresh, notify }) {
  const [cases, setCases] = useState(null);
  const [policy, setPolicy] = useState(null);
  const [selected, setSelected] = useState(null);
  const load = useCallback(async () => {
    try { setCases(await api("/soc/reviews")); } catch { /* garde l'affichage courant */ }
  }, [api]);
  usePoll(load, 3000, [load]);
  useEffect(() => { api("/soc/model").then((m) => setPolicy(m.policy)).catch(() => {}); }, [api]);

  async function close(id, verdict) {
    try {
      await api(`/soc/reviews/${id}`, { method: "POST", body: { verdict } });
      await load();
      refresh();
    } catch (e) { notify(e.message); }
  }
  const current = (cases || []).find((c) => c.id === selected) || (cases || [])[0];

  return (
    <>
      <div className="page-head">
        <div><h1>Revue des dossiers</h1><p>Paiements acceptés avec une décision REVUE. Le client est invité au même moment à confirmer dans l'application.</p></div>
      </div>
      {!cases ? <div className="row muted"><span className="spinner" />Chargement</div>
        : cases.length === 0 ? <div className="panel"><div className="empty">Aucun dossier</div></div> : (
          <div className="split">
            <div className="panel">
              {cases.map((c) => (
                <button key={c.id} className="list-row" aria-pressed={current?.id === c.id} onClick={() => setSelected(c.id)}>
                  <span className="grow">
                    <span className="title" style={{ display: "block", fontSize: 14 }}>{c.merchant || "Commerçant inconnu"}</span>
                    <span className="sub"><span className="mono">{c.id}</span>, {c.user}, {when(c.ts)}</span>
                  </span>
                  <span className="right"><span className="amount" style={{ display: "block" }}>{fmt(c.amount)}</span>
                    <span className={`tag ${STATUS[c.status][0]}`}>{STATUS[c.status][1]}</span></span>
                </button>
              ))}
            </div>
            {current && (
              <div className="detail">
                <section className="panel">
                  <div className="panel-head">
                    <h2><span className="mono">{current.id}</span>, {fmt(current.amount)} MAD</h2>
                    {current.status === "pending" ? (
                      <div className="row">
                        <button className="btn sm" onClick={() => close(current.id, "cleared")}>Légitime</button>
                        <button className="btn sm danger" onClick={() => close(current.id, "confirmed_fraud")}>Fraude</button>
                      </div>
                    ) : <span className={`tag ${STATUS[current.status][0]}`}>{STATUS[current.status][1]}</span>}
                  </div>
                  <div className="panel-body stack">
                    <dl className="kv">
                      <dt>Commerçant</dt><dd>{current.merchant || "Inconnu"}{current.country ? `, ${current.country}` : " (en ligne)"}</dd>
                      <dt>Client / carte</dt><dd className="mono">{current.user} / {current.card}</dd>
                      <dt>Terminal</dt><dd className="mono">{current.terminal}</dd>
                      <dt>Réponse de la banque émettrice</dt><dd className="mono">{current.response_code}</dd>
                      <dt>Déclenché par</dt><dd>Moteur {current.triggered_by || "B"}</dd>
                      {current.status !== "pending" && <><dt>Clôturé par</dt><dd>{current.closed_by}
                        {current.customer_answer && ` (client : ${current.customer_answer === "mine" ? "c'était moi" : "ce n'était pas moi"})`}</dd></>}
                    </dl>
                    <Scores result={current} policy={policy} />
                    <span className="hint">Repères sur les barres : seuil de revue (orange), seuil de refus (rouge).</span>
                  </div>
                </section>
                {current.reasons.length > 0 && (
                  <section className="panel">
                    <div className="panel-head"><h2>Principaux facteurs</h2></div>
                    <div className="panel-body"><ul style={{ margin: 0, paddingLeft: 18 }}>{current.reasons.map((r) => <li key={r}>{r}</li>)}</ul></div>
                  </section>
                )}
                <section className="panel">
                  <div className="panel-head"><h2>Signaux</h2></div>
                  <div className="table-wrap"><table className="table"><tbody>
                    {Object.entries(current.signals).map(([k, v]) => (
                      <tr key={k}><td>{SIGNALS[k] || k}</td><td className="mono right">{show(v)}</td></tr>
                    ))}
                  </tbody></table></div>
                </section>
              </div>
            )}
          </div>
        )}
    </>
  );
}
