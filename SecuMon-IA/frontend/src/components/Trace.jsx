import Icon from "./Icon.jsx";

const GROUPS = [
  ["Connexion", ["tls", "quarantine", "keys", "rate"]],
  ["Message", ["syntax", "mac", "identity", "replay"]],
  ["Données de la carte", ["card", "pin"]],
  ["Autorisation", ["ai", "issuer", "response"]],
];
const MARK = { passed: "check", failed: "x", warning: "alert", skipped: "minus", info: "minus" };

// Les 13 controles de la passerelle pour un message, dans l'ordre.
export function Pipeline({ trace, open = true }) {
  if (!trace) return null;
  const byKey = Object.fromEntries(trace.steps.map((s) => [s.key, s]));
  const passed = trace.steps.filter((s) => s.status === "passed").length;
  const failed = trace.steps.find((s) => s.status === "failed");
  return (
    <details className="fold" open={open}>
      <summary>
        <span>Contrôles de la passerelle</span>
        <span className="caret num">
          {failed ? `arrêté au contrôle ${trace.steps.indexOf(failed) + 1} sur ${trace.steps.length}` : `${passed} sur ${trace.steps.length} réussis`}
          {", "}{trace.elapsed_ms} ms
        </span>
      </summary>
      {GROUPS.map(([label, keys]) => (
        <div key={label}>
          <div className="group">{label}</div>
          {keys.map((key) => {
            const s = byKey[key];
            return (
              <div key={key} className={`check ${s.status}`}>
                <Icon name={MARK[s.status]} />
                <div>
                  <div className="name">{s.title}</div>
                  <div className="why">{s.detail}</div>
                  {s.reasons?.length > 0 && <ul>{s.reasons.map((r) => <li key={r}>{r}</li>)}</ul>}
                </div>
              </div>
            );
          })}
        </div>
      ))}
    </details>
  );
}

export function Message({ trace }) {
  if (!trace?.request?.fields?.length) return null;
  const r = trace.request;
  return (
    <details className="fold">
      <summary><span>Message ISO 8583</span><span className="caret num">{r.bytes} octets</span></summary>
      <div style={{ padding: 16 }}>
        <dl className="kv data">
          {r.fields.map((f) => <Field key={f.id} f={f} />)}
        </dl>
        <pre className="raw" tabIndex={0}>{r.raw}</pre>
        <p className="hint" style={{ marginTop: 8 }}>
          Numéro de carte masqué. DE52 est le PIN block chiffré dans le terminal. DE64 est le code d'authentification du message (MAC).
        </p>
      </div>
    </details>
  );
}

function Field({ f }) {
  return (<><dt>{f.id === "t" ? "MTI" : `DE${f.id}`} {f.name}</dt><dd>{f.value}</dd></>);
}

export function Scores({ result, policy }) {
  if (result?.score_b == null) return null;
  const rows = [
    ["Moteur B", result.score_b, policy && [["review", policy.review_b], ["decline", policy.decline_b]]],
    ["Moteur A", result.score_a, policy && [["review", policy.review_a]]],
  ];
  return (
    <div className="stack" style={{ gap: 6 }}>
      {rows.map(([label, value, marks]) => (
        <div className="score" key={label}>
          <span className="muted">{label}</span>
          <span className="track">
            <i style={{ width: `${Math.min(100, value * 100)}%` }} />
            {(marks || []).map(([kind, at]) => (
              <u key={kind} className={kind} style={{ left: `${Math.min(100, at * 100)}%` }}
                 title={`seuil de ${kind === "decline" ? "refus" : "revue"} ${at.toFixed(3)}`} />
            ))}
          </span>
          <span className="mono num right">{value.toFixed(3)}</span>
        </div>
      ))}
    </div>
  );
}
