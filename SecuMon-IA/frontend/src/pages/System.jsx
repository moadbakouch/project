import { useCallback, useEffect, useState } from "react";
import { usePoll } from "../App.jsx";
import Icon from "../components/Icon.jsx";

const pct = (v) => `${(v * 100).toFixed(1)}%`;
const BROKEN = {
  content: "line content changed", sequence: "line removed, added or moved",
  previous: "previous line changed", unchained: "missing fingerprint", unreadable: "unreadable line",
};
const SCENARIO_NAMES = {
  big_online: "Single large online purchase", card_testing: "Card testing", cloned_abroad: "Cloned card abroad",
  cnp_burst: "Online purchase burst", stolen_local: "Stolen card, contactless",
};
const KIND = { atm: "ATM", ecom: "E-commerce", pos: "POS" };

export default function System({ api, overview, refresh, notify }) {
  const [terminals, setTerminals] = useState(null);
  const [model, setModel] = useState(null);
  const [audit, setAudit] = useState(null);
  const load = useCallback(async () => {
    try { setTerminals(await api("/soc/terminals")); } catch { /* garde l'affichage courant */ }
  }, [api]);
  usePoll(load, 3000, [load]);
  useEffect(() => { api("/soc/model").then(setModel).catch(() => {}); }, [api]);

  async function post(path, body) {
    try {
      await api(path, { method: "POST", body });
      await load();
      refresh();
    } catch (e) { notify(e.message); }
  }
  async function verify() {
    try { setAudit(await api("/soc/audit")); refresh(); } catch (e) { notify(e.message); }
  }

  const t = model?.meta?.test;
  return (
    <div className="stack lg">
      <div className="page-head"><h1>Infrastructure</h1></div>

      <section className="panel">
        <div className="panel-head"><h2>Terminals</h2><span className="small muted">{(terminals || []).length} registered</span></div>
        <div className="table-wrap"><table className="table">
          <thead><tr><th>ID</th><th>Type</th><th>Location</th><th>TAK KCV</th><th>TPK KCV</th><th>Status</th><th /></tr></thead>
          <tbody>{(terminals || []).map((x) => (
            <tr key={x.id}>
              <td className="mono">{x.id}</td>
              <td>{KIND[x.kind]}</td>
              <td>{x.label}</td>
              <td className="mono">{x.tak_kcv || ""}</td>
              <td className="mono">{x.tpk_kcv || ""}</td>
              <td>{x.quarantined ? <span className="tag red">Quarantined</span>
                : !x.provisioned ? <span className="tag amber">Not provisioned</span> : <span className="tag green">Active</span>}
                {x.quarantine && <div className="small muted">{x.quarantine.reason} ({x.quarantine.by})</div>}</td>
              <td className="right">{x.quarantined
                ? <button className="btn sm" onClick={() => post(`/soc/terminals/${x.id}/release`)}>Release</button>
                : <button className="btn sm" onClick={() => post(`/soc/terminals/${x.id}/quarantine`, { reason: "Manual quarantine" })}>Quarantine</button>}</td>
            </tr>
          ))}</tbody></table></div>
      </section>

      <div className="cols even">
        <section className="panel">
          <div className="panel-head"><h2>Fraud models</h2>
            {model && <span className="tag">{model.meta.source === "demo" ? "Synthetic training data" : "IBM dataset"}</span>}</div>
          {!model ? <div className="empty"><span className="spinner" /></div> : (
            <>
              <div className="panel-body"><dl className="kv">
                <dt>Engine B</dt><dd>{model.meta.engine_b}</dd>
                <dt>Engine A</dt><dd>{model.meta.engine_a}</dd>
                {model.meta.rows && <><dt>Training rows</dt><dd className="num">{model.meta.rows.train.toLocaleString()} ({pct(model.meta.rows.fraud_rate)} fraud)</dd></>}
                <dt>Decline threshold (B)</dt><dd className="mono">{model.policy.decline_b.toFixed(4)}</dd>
                <dt>Review threshold (B)</dt><dd className="mono">{model.policy.review_b.toFixed(4)}</dd>
                <dt>Review threshold (A)</dt><dd className="mono">{model.policy.review_a.toFixed(4)}</dd>
                {t && <><dt>PR-AUC, held-out</dt><dd className="mono">B {t.pr_auc_b.toFixed(3)} / A {t.pr_auc_a.toFixed(3)}</dd></>}
                {t && <><dt>False declines</dt><dd className="num">{t.legit_declined} of {t.legit.toLocaleString()} legitimate ({pct(t.legit_declined / t.legit)})</dd></>}
              </dl></div>
              {t && (
                <div className="table-wrap"><table className="table">
                  <thead><tr><th>Held-out fraud</th><th className="right">Total</th><th className="right">Declined</th><th className="right">Review</th><th className="right">Missed</th></tr></thead>
                  <tbody>
                    {Object.entries(t.by_scenario).map(([name, s]) => (
                      <tr key={name}><td>{SCENARIO_NAMES[name] || name}</td><td className="num right">{s.frauds}</td>
                        <td className="num right">{s.declined}</td><td className="num right">{s.reviewed}</td><td className="num right">{s.missed}</td></tr>
                    ))}
                    <tr style={{ fontWeight: 600 }}><td>All</td><td className="num right">{t.frauds}</td>
                      <td className="num right">{pct(t.fraud_declined / t.frauds)}</td><td className="num right">{pct(t.fraud_reviewed / t.frauds)}</td>
                      <td className="num right">{pct(t.fraud_missed / t.frauds)}</td></tr>
                  </tbody></table></div>
              )}
            </>
          )}
        </section>

        <div className="stack">
          <section className="panel">
            <div className="panel-head"><h2>Audit log</h2><button className="btn sm" onClick={verify}>Verify hash chain</button></div>
            <div className="panel-body">
              {!audit ? <span className="muted">Each log line carries a keyed hash of the previous one. Not verified yet.</span>
                : audit.ok ? <div className="row"><Icon name="check" style={{ color: "var(--green)" }} /><span>Intact. {audit.count} lines verified.</span></div>
                : <div className="row top"><Icon name="alert" style={{ color: "var(--red)" }} /><span><b>Tampered at line {audit.broken_at}</b>: {BROKEN[audit.code] || "hash mismatch"}.</span></div>}
            </div>
          </section>

          {overview && (
            <section className="panel">
              <div className="panel-head"><h2>Gateway and HSM</h2></div>
              <div className="panel-body stack">
                <dl className="kv">
                  <dt>Listener</dt><dd className="mono">127.0.0.1:{overview.gateway.port}</dd>
                  <dt>Transport</dt><dd>{overview.gateway.tls}</dd>
                  <dt>Rate limit</dt><dd>{overview.gateway.rate_limit} msg/s per terminal</dd>
                  <dt>Replay window</dt><dd>{overview.gateway.replay_window} s, clock skew {overview.gateway.max_skew} s</dd>
                  <dt>HSM</dt><dd>{overview.hsm.kind}, {overview.hsm.keys.length} keys</dd>
                </dl>
                <details className="fold"><summary><span>Key labels</span><span className="caret">{overview.hsm.keys.length}</span></summary>
                  <div className="mono small" style={{ padding: 12, columns: "2 160px" }}>{overview.hsm.keys.map((k) => <div key={k}>{k}</div>)}</div>
                </details>
              </div>
            </section>
          )}
        </div>
      </div>
    </div>
  );
}
