import { useCallback, useEffect, useState } from "react";
import { fmt, when } from "../api.js";
import { usePoll } from "../App.jsx";
import { Scores } from "../components/Trace.jsx";

const SIGNALS = {
  amt_ratio_avg_90d: "Amount vs 90-day average", n_tx_1h: "Payments in the last hour",
  n_tx_24h: "Payments in the last 24 h", n_err_24h: "Failed attempts in 24 h",
  secs_since_prev: "Seconds since previous", dist_home_km: "Distance from home (km)",
  dist_prev_km: "Distance from previous shop (km)", speed_kmh: "Speed since previous shop (km/h)",
  country_new: "New country", merchant_new: "New merchant", mcc_new: "New type of shop",
};
const show = (v) => (v === null || v === undefined ? "n/a" : v === true ? "yes" : v === false ? "no" : fmt(v));

export default function Reviews({ api, refresh, notify }) {
  const [cases, setCases] = useState(null);
  const [policy, setPolicy] = useState(null);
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
      notify(verdict === "cleared" ? "Marked as legitimate" : "Confirmed as fraud: customer refunded, card frozen");
    } catch (e) { notify(e.message); }
  }

  return (
    <div className="stack lg">
      <div className="page-head">
        <div><h1>Review queue</h1><p>Payments the decision engine let through but found unusual. The customer is asked
          “Was this you?” in the app at the same time. Whoever answers first closes the case.</p></div>
      </div>
      {!cases ? <div className="row muted"><span className="spinner" />Loading</div>
        : cases.length === 0 ? <div className="empty">The queue is empty. Try “One huge online purchase” in the attack lab.</div> : (
          <div className="grid" style={{ gridTemplateColumns: "repeat(auto-fill, minmax(340px, 1fr))", gap: 16 }}>
            {cases.map((c) => (
              <article key={c.id} className="card stack">
                <div className="row between">
                  <span className="mono small muted">{c.id}</span>
                  <span className={`chip ${c.status === "pending" ? "warn" : c.status === "cleared" ? "ok" : "danger"}`}>
                    {c.status === "pending" ? "Waiting" : c.status === "cleared" ? "Legitimate" : "Fraud confirmed"}</span>
                </div>
                <div>
                  <div style={{ fontFamily: "var(--display)", fontSize: 26, fontWeight: 600 }} className="num">{fmt(c.amount)} MAD</div>
                  <div>{c.merchant || "Unknown merchant"}{c.country ? `, ${c.country}` : ", online"}</div>
                  <div className="small muted">{when(c.ts)} · {c.user} · {c.card} · via {c.terminal}
                    {c.response_code !== "00" && ` · refused by the bank (${c.response_code})`}</div>
                </div>
                <Scores result={c} policy={policy} />
                <p className="small muted">Raised by engine {c.triggered_by || "B"}. Orange mark: review threshold. Red mark: refusal threshold.</p>
                {c.reasons.length > 0 && <ul className="small" style={{ margin: 0, paddingLeft: 18 }}>{c.reasons.map((r) => <li key={r}>{r}</li>)}</ul>}
                <details className="more"><summary>Signals the engines looked at</summary>
                  <div><dl className="kv">{Object.entries(c.signals).map(([k, v]) => (
                    <FragmentRow key={k} label={SIGNALS[k] || k} value={show(v)} />))}</dl></div>
                </details>
                {c.status === "pending" ? (
                  <div className="row">
                    <button className="btn grow" onClick={() => close(c.id, "cleared")}>Legitimate</button>
                    <button className="btn danger grow" onClick={() => close(c.id, "confirmed_fraud")}>Fraud</button>
                  </div>
                ) : (
                  <p className="small muted">Closed by {c.closed_by}
                    {c.customer_answer && ` (customer answered: ${c.customer_answer === "mine" ? "it was me" : "not me"})`}.</p>
                )}
              </article>
            ))}
          </div>
        )}
    </div>
  );
}

function FragmentRow({ label, value }) {
  return (<><dt>{label}</dt><dd>{value}</dd></>);
}
