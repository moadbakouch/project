import { useEffect, useState } from "react";
import { fmt } from "../api.js";
import Icon from "../components/Icon.jsx";
import { Message, Pipeline } from "../components/Trace.jsx";
import { ACTIONS, CATEGORIES, OUTCOME, STEP_NAMES } from "../labels.js";

export default function Lab({ api, notify, refresh }) {
  const [scenarios, setScenarios] = useState([]);
  const [victim, setVictim] = useState("amina");
  const [category, setCategory] = useState("all");
  const [selected, setSelected] = useState(null);
  const [results, setResults] = useState({});
  const [running, setRunning] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => {
    api("/lab/scenarios").then((list) => { setScenarios(list); setSelected(list[0]?.id); })
      .catch((e) => setError(e.message));
  }, [api]);

  const scenario = scenarios.find((s) => s.id === selected);
  const result = results[selected];
  const visible = scenarios.filter((s) => category === "all" || s.category === category);

  async function launch(id) {
    setRunning(id);
    setError(null);
    try {
      const data = await api("/lab/run", { method: "POST", body: { scenario: id, victim } });
      setResults((r) => ({ ...r, [id]: data }));
      refresh();
    } catch (e) {
      setError(e.message);
    } finally {
      setRunning(null);
    }
  }

  async function reset() {
    try {
      await api("/lab/reset", { method: "POST" });
      setResults({});
      refresh();
      notify("Environment reset");
    } catch (e) {
      setError(e.message);
    }
  }

  return (
    <>
      <div className="page-head">
        <div><h1>Attack simulation</h1>
          <p>Each scenario is executed against the running gateway. Results are read from responses, events and alerts.</p></div>
        <div className="row">
          <label className="row small muted">Target customer
            <select className="input" style={{ height: 36, width: "auto" }} value={victim} onChange={(e) => setVictim(e.target.value)}>
              <option value="amina">Amina Bennani</option>
              <option value="youssef">Youssef Alaoui</option>
            </select></label>
          <button className="btn" onClick={reset}><Icon name="refresh" size={16} />Reset</button>
        </div>
      </div>
      {error && <div className="notice red" style={{ marginBottom: 16 }}><Icon name="alert" /><div><strong>Run failed</strong><p>{error}</p></div></div>}

      <div className="split">
        <div className="panel">
          <div className="tabs" style={{ padding: "0 16px" }} role="group" aria-label="Category">
            {CATEGORIES.map(([id, label]) => (
              <button key={id} aria-pressed={category === id} onClick={() => setCategory(id)}>{label}</button>
            ))}
          </div>
          {visible.map((s) => {
            const last = results[s.id] && OUTCOME[results[s.id].outcome];
            return (
              <button key={s.id} className="list-row" aria-pressed={selected === s.id} onClick={() => setSelected(s.id)}>
                <span className="grow">
                  <span className="title" style={{ display: "block", fontSize: 14 }}>{s.title}</span>
                  <span className="sub" style={{ textTransform: "capitalize" }}>{s.category}</span>
                </span>
                {running === s.id ? <span className="spinner" /> : last && <span className={`tag ${last.tone}`}>{last.label}</span>}
              </button>
            );
          })}
        </div>

        <div className="detail" id="lab-result">
          {scenario && (
            <section className="panel">
              <div className="panel-head">
                <h2>{scenario.title}</h2>
                <button className="btn primary" disabled={running !== null} onClick={() => launch(scenario.id)}>
                  {running === scenario.id ? <><span className="spinner" />Running</> : <><Icon name="play" size={14} />Run</>}
                </button>
              </div>
              <div className="panel-body">
                <dl className="kv">
                  <dt>Attack</dt><dd>{scenario.attacker}</dd>
                  <dt>Expected control</dt><dd>{scenario.defence}</dd>
                </dl>
              </div>
            </section>
          )}
          {result && <Result result={result} />}
        </div>
      </div>
    </>
  );
}

function Result({ result }) {
  const o = OUTCOME[result.outcome];
  return (
    <>
      <div className="panel receipt">
        <span className={`status-icon ${o.tone}`}><Icon name={o.icon} /></span>
        <div className="grow">
          <div className="row wrap"><strong>{result.headline}</strong><span className={`tag ${o.tone}`}>{o.label}</span></div>
          <p className="muted" style={{ marginTop: 4 }}>{result.summary}</p>
        </div>
      </div>

      {result.attempts.length > 0 && (
        <section className="panel">
          <div className="panel-head"><h2>Attempts</h2><span className="small muted">{result.attempts.length}</span></div>
          <div className="table-wrap">
            <table className="table">
              <thead><tr><th>Attempt</th><th className="right">Amount</th><th>Outcome</th><th>Stopped by</th></tr></thead>
              <tbody>
                {result.attempts.map((a, i) => (
                  <tr key={i}>
                    <td>{a.label}{a.reasons?.length > 0 && <div className="small muted">{a.reasons.slice(0, 2).join(" · ")}</div>}</td>
                    <td className="num right">{a.amount > 0 ? fmt(a.amount) : ""}</td>
                    <td><span className={a.approved && a.fraudulent ? "bad-text" : a.approved ? "" : "ok-text"}>
                      {a.approved ? "Approved" : "Refused"}</span>
                      <div className="small muted">{a.text}{a.code ? ` (${a.code})` : ""}</div></td>
                    <td>{a.blocked_by ? STEP_NAMES[a.blocked_by] || a.blocked_by
                      : a.decision === "REVIEW" ? <span className="warn-text">Sent to review</span> : ""}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {(result.alerts.length > 0 || result.actions.length > 0) && (
        <section className="panel">
          <div className="panel-head"><h2>Alerts and response</h2></div>
          <div className="table-wrap"><table className="table"><tbody>
            {result.alerts.map((a) => (
              <tr key={a.id}>
                <td style={{ width: 90 }}><span className={`sev ${a.severity}`}>{a.severity}</span></td>
                <td>{a.title}{a.count > 1 ? ` (${a.count})` : ""}<div className="small muted">{a.recommendation}</div></td>
                <td className="mono small">{a.source}</td>
              </tr>
            ))}
            {result.actions.map((a, i) => (
              <tr key={`a${i}`}>
                <td><span className="tag blue">Action</span></td>
                <td>{ACTIONS[a.action] || a.action}<div className="small muted">{a.automatic ? "Automatic (response agent)" : `By ${a.by}`}</div></td>
                <td className="mono small">{a.target}</td>
              </tr>
            ))}
          </tbody></table></div>
        </section>
      )}

      {result.extra?.change && (
        <section className="panel">
          <div className="panel-head"><h2>Log line {result.extra.change.line}</h2></div>
          <div className="panel-body"><dl className="kv data">
            <dt>Before</dt><dd>{JSON.stringify(result.extra.change.before)}</dd>
            <dt>After</dt><dd>{JSON.stringify(result.extra.change.after)}</dd>
            <dt>Integrity check</dt><dd>failed at line {result.extra.verify.broken_at}</dd>
          </dl></div>
        </section>
      )}
      {result.extra?.sample && (
        <section className="panel">
          <div className="panel-head"><h2>Log sample</h2></div>
          <div className="table-wrap"><table className="table">
            <thead><tr><th>Seq</th><th>Terminal</th><th>Token</th><th className="right">Amount</th></tr></thead>
            <tbody>{result.extra.sample.map((e) => (
              <tr key={e.seq}><td className="num">{e.seq}</td><td className="mono">{e.terminal}</td><td className="mono">{e.token}</td><td className="num right">{fmt(e.amount)}</td></tr>
            ))}</tbody></table></div>
        </section>
      )}

      {result.trace && <Pipeline trace={result.trace} />}
      {result.trace && <Message trace={result.trace} />}
    </>
  );
}
