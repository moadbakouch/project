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
      document.getElementById("lab-result")?.scrollIntoView({ behavior: "smooth", block: "start" });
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
      notify("Demo reset: accounts, alerts and logs are back to the start");
    } catch (e) {
      setError(e.message);
    }
  }

  return (
    <div className="stack lg">
      <div className="page-head">
        <div><h1>Attack lab</h1>
          <p>Launch a real attack against the gateway or the bank, then read what actually happened.
            Nothing is scripted: the verdict comes from the responses, the event log and the alerts.</p></div>
        <button className="btn" onClick={reset}><Icon name="refresh" />Reset demo</button>
      </div>
      {error && <div className="banner danger"><Icon name="alert" /><div><strong>Could not run</strong><p>{error}</p></div></div>}

      <div className="lab">
        <div className="stack">
          <div className="field"><span>Customer targeted by card attacks</span>
            <div className="segmented" role="group">
              <button aria-pressed={victim === "amina"} onClick={() => setVictim("amina")}>Amina (Casablanca)</button>
              <button aria-pressed={victim === "youssef"} onClick={() => setVictim("youssef")}>Youssef (Rabat)</button>
            </div>
          </div>
          <div className="row wrap" role="group" aria-label="Category">
            {CATEGORIES.map(([id, label]) => (
              <button key={id} className={`chip ${category === id ? "tint" : ""}`} style={{ cursor: "pointer", padding: "6px 12px" }}
                      aria-pressed={category === id} onClick={() => setCategory(id)}>{label}</button>
            ))}
          </div>
          {visible.map((s) => {
            const last = results[s.id] && OUTCOME[results[s.id].outcome];
            return (
              <button key={s.id} className="scenario" aria-pressed={selected === s.id} onClick={() => setSelected(s.id)}>
                <span className="row between"><b>{s.title}</b>
                  {running === s.id ? <span className="spinner" /> : last && <span className={`chip ${last.tone}`}>{last.label}</span>}</span>
                <span className="small muted">{s.attacker}</span>
              </button>
            );
          })}
        </div>

        <div className="result-panel" id="lab-result">
          {scenario && (
            <section className="card stack">
              <div className="row between wrap">
                <div><h3>{CATEGORIES.find(([id]) => id === scenario.category)?.[1]} attack</h3>
                  <h2 style={{ fontFamily: "var(--display)", fontSize: 22 }}>{scenario.title}</h2></div>
                <button className="btn primary" disabled={running !== null} onClick={() => launch(scenario.id)}>
                  {running === scenario.id ? <><span className="spinner" />Attacking</> : <><Icon name="play" size={16} />Launch attack</>}
                </button>
              </div>
              <dl className="kv" style={{ gridTemplateColumns: "110px minmax(0,1fr)" }}>
                <dt>The attacker</dt><dd style={{ fontFamily: "var(--sans)", fontSize: 14 }}>{scenario.attacker}</dd>
                <dt>The defence</dt><dd style={{ fontFamily: "var(--sans)", fontSize: 14 }}>{scenario.defence}</dd>
              </dl>
            </section>
          )}
          {result ? <Result result={result} /> : scenario && (
            <div className="empty">Press “Launch attack” to run this scenario against the live platform.</div>
          )}
        </div>
      </div>
    </div>
  );
}

function Result({ result }) {
  const o = OUTCOME[result.outcome];
  return (
    <>
      <div className={`verdict ${o.tone}`}>
        <span className="verdict-icon"><Icon name={o.icon} size={24} /></span>
        <div className="grow">
          <h3 style={{ color: "inherit", opacity: 0.8 }}>{o.label}</h3>
          <h2>{result.headline}</h2>
          <p style={{ marginTop: 6 }}>{result.summary}</p>
        </div>
      </div>

      {result.attempts.length > 0 && (
        <section className="card">
          <h2>What the attacker tried</h2>
          <div className="table-wrap">
            <table className="table">
              <thead><tr><th>Attempt</th><th>Result</th><th>Stopped by</th></tr></thead>
              <tbody>
                {result.attempts.map((a, i) => (
                  <tr key={i}>
                    <td>{a.label}{a.amount > 0 && <span className="muted num"> · {fmt(a.amount)} MAD</span>}
                      {a.reasons?.length > 0 && <div className="small muted">{a.reasons.slice(0, 2).join(" · ")}</div>}</td>
                    <td><span className={`chip ${a.approved ? (a.fraudulent ? "danger" : "ok") : "ok"}`}>
                      {a.approved ? (a.fraudulent ? "Went through" : "Approved") : "Refused"}</span>
                      <div className="small muted">{a.text}{a.code ? ` (${a.code})` : ""}</div></td>
                    <td>{a.blocked_by ? STEP_NAMES[a.blocked_by] || a.blocked_by
                      : a.decision === "REVIEW" ? <span className="chip warn">Flagged for review</span> : <span className="muted">nothing</span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {(result.alerts.length > 0 || result.actions.length > 0) && (
        <section className="card stack">
          <h2>What the security team saw</h2>
          {result.alerts.map((a) => (
            <div className="alert-item" key={a.id} style={{ padding: "6px 0", border: 0 }}>
              <span className={`sev ${a.severity}`} />
              <div><b>{a.title}</b> <span className="chip">{a.severity}</span>{a.count > 1 && <span className="chip"> x{a.count}</span>}
                <div className="small muted">Source {a.source} · {a.recommendation}</div></div>
            </div>
          ))}
          {result.actions.map((a, i) => (
            <div className="banner info" key={i}><Icon name="robot" />
              <div><strong>{ACTIONS[a.action] || a.action}: {a.target}</strong>
                <p>{a.automatic ? "Done automatically by the response agent" : `Done by ${a.by}`}. {a.reason}</p></div></div>
          ))}
        </section>
      )}

      {result.extra?.change && (
        <section className="card stack">
          <h2>The edit the intruder made (log line {result.extra.change.line})</h2>
          <dl className="kv">
            <dt>Before</dt><dd>{JSON.stringify(result.extra.change.before)}</dd>
            <dt>After</dt><dd>{JSON.stringify(result.extra.change.after)}</dd>
            <dt>Integrity check</dt><dd>broken at line {result.extra.verify.broken_at} of {result.extra.verify.count} checked</dd>
          </dl>
        </section>
      )}
      {result.extra?.sample && (
        <section className="card stack">
          <h2>What the stolen log really contains</h2>
          <div className="table-wrap"><table className="table">
            <thead><tr><th>Line</th><th>Terminal</th><th>Token (not the card number)</th><th>Amount</th></tr></thead>
            <tbody>{result.extra.sample.map((e) => (
              <tr key={e.seq}><td className="num">{e.seq}</td><td>{e.terminal}</td><td className="mono">{e.token}</td><td className="num">{fmt(e.amount)}</td></tr>
            ))}</tbody></table></div>
        </section>
      )}

      {result.trace && <Pipeline trace={result.trace} />}
      {result.trace && <Message trace={result.trace} />}
    </>
  );
}
