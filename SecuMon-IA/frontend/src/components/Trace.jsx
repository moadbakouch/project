import Icon from "./Icon.jsx";

const GROUPS = [
  ["Getting in", ["tls", "quarantine", "keys", "rate"]],
  ["The message", ["syntax", "mac", "identity", "replay"]],
  ["Card data", ["card", "pin"]],
  ["The decision", ["ai", "issuer", "response"]],
];
const DOT = { passed: "check", failed: "x", warning: "alert", skipped: "minus", info: "info" };

export function Strip({ steps }) {
  return (
    <div className="strip" role="img"
         aria-label={`${steps.filter((s) => s.status === "passed").length} of ${steps.length} checks passed`}>
      {steps.map((s) => <i key={s.key} className={s.status} title={`${s.title}: ${s.status}`} />)}
    </div>
  );
}

// La chaine complete des controles de la passerelle pour un message.
export function Pipeline({ trace, open = true }) {
  if (!trace) return null;
  const byKey = Object.fromEntries(trace.steps.map((s) => [s.key, s]));
  return (
    <details className="more" open={open}>
      <summary>
        <span>How SecuMon-IA handled this message</span>
        <span className="muted small num">{trace.elapsed_ms} ms</span>
      </summary>
      <div className="stack">
        <Strip steps={trace.steps} />
        {GROUPS.map(([label, keys]) => (
          <div key={label}>
            <h3 className="group-label">{label}</h3>
            <ol className="steps">
              {keys.map((key) => {
                const s = byKey[key];
                return (
                  <li key={key} className={`step ${s.status}`}>
                    <span className="step-dot"><Icon name={DOT[s.status]} /></span>
                    <div>
                      <div className="step-title">{s.title}</div>
                      <div className="step-detail">{s.detail}</div>
                      {s.reasons?.length > 0 && (
                        <ul>{s.reasons.map((r) => <li key={r}>{r}</li>)}</ul>
                      )}
                    </div>
                  </li>
                );
              })}
            </ol>
          </div>
        ))}
      </div>
    </details>
  );
}

export function Message({ trace }) {
  if (!trace?.request?.fields?.length) return null;
  const r = trace.request;
  return (
    <details className="more">
      <summary>
        <span>The ISO 8583 message on the wire</span>
        <span className="muted small num">{r.bytes} bytes</span>
      </summary>
      <div>
        <dl className="kv">
          {r.fields.map((f) => (
            <FieldRow key={f.id} f={f} />
          ))}
        </dl>
        <pre className="raw" tabIndex={0}>{r.raw}</pre>
        <p className="small muted" style={{ marginTop: 8 }}>
          Card number shown masked. Field 52 is the PIN, encrypted inside the terminal. Field 64 is the seal.
        </p>
      </div>
    </details>
  );
}

function FieldRow({ f }) {
  return (
    <>
      <dt>{f.id === "t" ? "MTI" : `DE${f.id}`} · {f.name}</dt>
      <dd>{f.value}</dd>
    </>
  );
}

export function Scores({ result, policy }) {
  if (result?.score_b == null) return null;
  const rows = [
    ["Engine B", result.score_b, 1, policy && [["review", policy.review_b], ["decline", policy.decline_b]]],
    ["Engine A", result.score_a, 1, policy && [["review", policy.review_a]]],
  ];
  return (
    <div className="stack" style={{ gap: 8 }}>
      {rows.map(([label, value, max, marks]) => (
        <div className="score" key={label}>
          <span className="muted">{label}</span>
          <span className="track">
            <i style={{ width: `${Math.min(100, (value / max) * 100)}%` }} />
            {(marks || []).map(([kind, at]) => (
              <u key={kind} className={kind} style={{ left: `${Math.min(100, at * 100)}%` }}
                 title={`${kind} threshold ${at.toFixed(3)}`} />
            ))}
          </span>
          <span className="mono num">{value.toFixed(3)}</span>
        </div>
      ))}
    </div>
  );
}
