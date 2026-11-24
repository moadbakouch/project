import { useCallback, useEffect, useState } from "react";
import { usePoll } from "../App.jsx";
import Icon from "../components/Icon.jsx";

const pct = (v) => `${(v * 100).toFixed(1)}%`;
const BROKEN = {
  content: "the content of the line was changed", sequence: "a line was removed, added or moved",
  previous: "the previous line was changed", unchained: "the line carries no fingerprint",
  unreadable: "the line is not readable",
};
const SCENARIO_NAMES = {
  big_online: "One huge online purchase", card_testing: "Card testing", cloned_abroad: "Cloned card abroad",
  cnp_burst: "Online spree", stolen_local: "Stolen card, small taps",
};

export default function System({ api, overview, refresh, notify }) {
  const [terminals, setTerminals] = useState(null);
  const [model, setModel] = useState(null);
  const [audit, setAudit] = useState(null);
  const load = useCallback(async () => {
    try { setTerminals(await api("/soc/terminals")); } catch { /* garde l'affichage courant */ }
  }, [api]);
  usePoll(load, 3000, [load]);
  useEffect(() => { api("/soc/model").then(setModel).catch(() => {}); }, [api]);

  async function post(path, body, message) {
    try {
      await api(path, { method: "POST", body });
      await load();
      refresh();
      notify(message);
    } catch (e) { notify(e.message); }
  }
  async function verify() {
    try { setAudit(await api("/soc/audit")); refresh(); } catch (e) { notify(e.message); }
  }
  async function reset() {
    await post("/lab/reset", undefined, "Demo reset");
    setAudit(null);
  }

  const t = model?.meta?.test;
  return (
    <div className="stack lg">
      <div className="page-head">
        <div><h1>System</h1><p>The machinery behind the bank: terminals and their keys, the AI models, the audit log.</p></div>
        <button className="btn" onClick={reset}><Icon name="refresh" />Reset demo</button>
      </div>

      <section className="card">
        <h2>Payment terminals</h2>
        <p className="small muted" style={{ margin: "4px 0 10px" }}>Each terminal has its own certificate and two keys from the key ceremony.
          The check values (KCV) prove the terminal and the HSM hold the same key without revealing it.</p>
        <div className="table-wrap"><table className="table">
          <thead><tr><th>Terminal</th><th>Where</th><th>MAC key KCV</th><th>PIN key KCV</th><th>State</th><th /></tr></thead>
          <tbody>{(terminals || []).map((x) => (
            <tr key={x.id}>
              <td><b className="mono">{x.id}</b><div className="small muted">{x.kind === "atm" ? "Cash machine" : x.kind === "ecom" ? "E-commerce" : "Shop terminal"}</div></td>
              <td>{x.label}</td>
              <td className="mono">{x.tak_kcv || "none"}</td>
              <td className="mono">{x.tpk_kcv || "none"}</td>
              <td>{x.quarantined ? <span className="chip danger">Quarantined</span>
                : !x.provisioned ? <span className="chip warn">No keys</span> : <span className="chip ok">Active</span>}
                {x.quarantine && <div className="small muted">{x.quarantine.reason} · by {x.quarantine.by}</div>}</td>
              <td style={{ textAlign: "right" }}>{x.quarantined
                ? <button className="btn sm" onClick={() => post(`/soc/terminals/${x.id}/release`, undefined, `${x.id} released`)}>Release</button>
                : <button className="btn sm" onClick={() => post(`/soc/terminals/${x.id}/quarantine`, { reason: "Manual quarantine by analyst" }, `${x.id} quarantined`)}>Quarantine</button>}</td>
            </tr>
          ))}</tbody></table></div>
      </section>

      <div className="cols even">
        <section className="card stack">
          <h2>Fraud AI model card</h2>
          {!model ? <div className="row muted"><span className="spinner" />Loading</div> : (
            <>
              <p className="small muted">{model.meta.source === "demo"
                ? "Demo models, trained at first start on a synthetic world of fictional Moroccan customers. The real models from the notebooks (IBM dataset) are not in the repository."
                : "Models from notebooks 07 to 10, trained on the IBM synthetic dataset."}</p>
              <dl className="kv">
                <dt>Engine B (supervised)</dt><dd>{model.meta.engine_b}</dd>
                <dt>Engine A (anomalies)</dt><dd>{model.meta.engine_a}</dd>
                {model.meta.rows && <><dt>Training rows</dt><dd>{model.meta.rows.train.toLocaleString()} ({pct(model.meta.rows.fraud_rate)} fraud)</dd></>}
                <dt>Refuse when B is at least</dt><dd>{model.policy.decline_b.toFixed(4)}</dd>
                <dt>Review when B is at least</dt><dd>{model.policy.review_b.toFixed(4)}</dd>
                <dt>Review when A is at least</dt><dd>{model.policy.review_a.toFixed(4)}</dd>
                {t && <><dt>PR-AUC on unseen data</dt><dd>B {t.pr_auc_b.toFixed(3)} · A {t.pr_auc_a.toFixed(3)}</dd></>}
              </dl>
              {t && (
                <>
                  <h3>On {t.frauds} unseen frauds and {t.legit.toLocaleString()} honest payments</h3>
                  <div className="kpis" style={{ gridTemplateColumns: "repeat(3, 1fr)" }}>
                    <div className="kpi"><b>{pct(t.fraud_declined / t.frauds)}</b><span>frauds refused</span></div>
                    <div className="kpi"><b>{pct(t.fraud_reviewed / t.frauds)}</b><span>frauds sent to review</span></div>
                    <div className="kpi alert"><b>{pct(t.fraud_missed / t.frauds)}</b><span>frauds missed</span></div>
                  </div>
                  <p className="small muted">{t.legit_declined} honest payments refused by mistake ({pct(t.legit_declined / t.legit)}), {t.legit_reviewed} sent to review.</p>
                  <div className="table-wrap"><table className="table">
                    <thead><tr><th>Fraud type</th><th>Refused</th><th>Review</th><th>Missed</th></tr></thead>
                    <tbody>{Object.entries(t.by_scenario).map(([name, s]) => (
                      <tr key={name}><td>{SCENARIO_NAMES[name] || name}</td><td className="num">{s.declined}</td><td className="num">{s.reviewed}</td><td className="num">{s.missed}</td></tr>
                    ))}</tbody></table></div>
                </>
              )}
            </>
          )}
        </section>

        <div className="stack lg">
          <section className="card stack">
            <h2>Audit log integrity</h2>
            <p className="small muted">Every line of the event log carries a keyed fingerprint of the line before it.
              Changing or deleting one line breaks the chain from that point.</p>
            <button className="btn" onClick={verify}><Icon name="shield" />Verify the hash chain</button>
            {audit && (audit.ok
              ? <div className="banner ok"><Icon name="check" /><div><strong>Chain intact</strong><p>{audit.count} lines checked, none altered.</p></div></div>
              : <div className="banner danger"><Icon name="alert" /><div><strong>Log tampered at line {audit.broken_at}</strong>
                <p>The chain breaks there: {BROKEN[audit.code] || "inconsistent fingerprint"}. Reset the demo to start a clean log.</p></div></div>)}
          </section>

          {overview && (
            <section className="card stack">
              <h2>Gateway and HSM</h2>
              <dl className="kv">
                <dt>Channel</dt><dd>{overview.gateway.tls}</dd>
                <dt>Gateway port</dt><dd>127.0.0.1:{overview.gateway.port}</dd>
                <dt>Rate limit</dt><dd>{overview.gateway.rate_limit} messages per second per terminal</dd>
                <dt>Anti-replay memory</dt><dd>{overview.gateway.replay_window} s, clock tolerance {overview.gateway.max_skew} s</dd>
                <dt>HSM</dt><dd>{overview.hsm.kind}</dd>
                <dt>Keys held</dt><dd>{overview.hsm.keys.length} (names only, values never leave)</dd>
              </dl>
              <details className="more"><summary>Key inventory</summary>
                <div className="row wrap">{overview.hsm.keys.map((k) => <span key={k} className="chip mono">{k}</span>)}</div>
              </details>
              <p className="small muted">TAK: seals messages. TPK: encrypts the PIN at the terminal. ZPK: carries the PIN to the bank. PVK: checks the PIN.</p>
            </section>
          )}
        </div>
      </div>
    </div>
  );
}
