import { useEffect, useMemo, useState } from "react";
import { fmt } from "../api.js";
import Icon from "../components/Icon.jsx";
import { Message, Pipeline } from "../components/Trace.jsx";

const GROUPS = [
  ["In store, Morocco", (m) => !m.online && m.country === "Morocco"],
  ["In store, abroad", (m) => !m.online && m.country !== "Morocco"],
  ["Online shops", (m) => m.online],
];

export function Verdict({ trace }) {
  const r = trace.result;
  const review = r.approved && r.decision === "REVIEW";
  const tone = !r.approved ? "danger" : review ? "warn" : "ok";
  const title = !r.approved ? "Payment refused" : review ? "Approved, but we will ask you to confirm" : "Payment approved";
  return (
    <div className={`verdict ${tone}`}>
      <span className="verdict-icon"><Icon name={r.approved ? (review ? "alert" : "check") : "x"} size={24} /></span>
      <div className="grow">
        <h2>{title}</h2>
        <p>
          {r.approved ? `${fmt(r.amount)} MAD` : r.text}
          {r.code && <span className="muted"> · response code {r.code}</span>}
        </p>
        {r.reasons.length > 0 && (
          <ul className="small" style={{ margin: "8px 0 0", paddingLeft: 18 }}>
            {r.reasons.map((x) => <li key={x}>{x}</li>)}
          </ul>
        )}
      </div>
    </div>
  );
}

export default function Pay({ api, overview, setOverview, refresh, notify }) {
  const card = overview.cards[0];
  const [merchants, setMerchants] = useState([]);
  const [merchant, setMerchant] = useState(null);
  const [amount, setAmount] = useState("");
  const [method, setMethod] = useState("chip");
  const [pin, setPin] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [trace, setTrace] = useState(null);

  useEffect(() => { api("/merchants").then(setMerchants).catch((e) => setError(e.message)); }, [api]);
  const grouped = useMemo(() => GROUPS.map(([label, test]) => [label, merchants.filter(test)]), [merchants]);
  const value = Number(amount);
  const needsPin = merchant && !merchant.online && method === "chip";
  const ready = merchant && value > 0 && (!needsPin || pin.length >= 4);

  function choose(m) {
    setMerchant(m);
    setMethod(m.online ? "online" : "chip");
    setPin("");
    setTrace(null);
    setError(null);
  }

  async function submit() {
    setBusy(true);
    setError(null);
    try {
      const result = await api("/pay", { method: "POST", body: {
        card_id: card.id, merchant_id: merchant.id, amount: Math.round(value * 100) / 100,
        method: merchant.online ? "online" : method, pin: needsPin ? pin : null,
      } });
      setTrace(result.trace);
      setOverview(result.overview);
      setPin("");
      refresh();
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  }

  function press(key) {
    if (key === "del") setPin((p) => p.slice(0, -1));
    else setPin((p) => (p.length < 6 ? p + key : p));
  }

  return (
    <div className="stack lg">
      <div className="page-head">
        <div>
          <h1>Pay with your card</h1>
          <p>Choose a place, an amount and how you present the card. The payment is sent as a real
            ISO 8583 message through the SecuMon-IA gateway, then you see every check it went through.</p>
        </div>
      </div>

      <div className="cols even">
        <div className="stack lg">
          {grouped.map(([label, list]) => list.length > 0 && (
            <section key={label} className="stack">
              <h3>{label}</h3>
              <div className="grid">
                {list.map((m) => (
                  <button key={m.id} className="merchant" aria-pressed={merchant?.id === m.id} onClick={() => choose(m)}>
                    <b>{m.name}</b>
                    <span className="small muted">{m.category}</span>
                    <span className="small muted">{m.online ? "Online" : `${m.city} · ${m.terminal}`}</span>
                  </button>
                ))}
              </div>
            </section>
          ))}
        </div>

        <div className="stack lg">
          {!merchant ? (
            <div className="empty">Pick a place to pay on the left to start.</div>
          ) : (
            <section className="card stack">
              <div className="row between">
                <div><h2>{merchant.name}</h2>
                  <span className="small muted">{merchant.online ? "Online shop" : `${merchant.city}, ${merchant.country}`} · card ending {card.last4}</span></div>
                <span className="chip">{merchant.terminal}</span>
              </div>
              <label className="field"><span>Amount (MAD)</span>
                <input className="input big num" inputMode="decimal" placeholder="0.00" value={amount}
                       onChange={(e) => setAmount(e.target.value.replace(",", ".").replace(/[^0-9.]/g, ""))} />
              </label>
              <div className="row wrap">
                {[50, 180, 600, 2500].map((v) => (
                  <button key={v} className="btn sm" onClick={() => setAmount(String(v))}>{fmt(v)}</button>
                ))}
              </div>

              {!merchant.online && (
                <div className="field"><span>How do you present the card?</span>
                  <div className="segmented" role="group">
                    <button aria-pressed={method === "chip"} onClick={() => setMethod("chip")}>Chip and PIN</button>
                    <button aria-pressed={method === "contactless"} onClick={() => { setMethod("contactless"); setPin(""); }}>Contactless</button>
                  </div>
                  <span className="small muted" style={{ fontWeight: 400 }}>
                    {method === "chip" ? "Your PIN is encrypted inside the terminal and never travels in clear."
                      : `No PIN. Limited to ${fmt(card.contactless_limit)} MAD per payment.`}
                  </span>
                </div>
              )}

              {needsPin && (
                <div className="stack">
                  <div className="pin-dots" aria-label={`${pin.length} digits entered`}>
                    {[0, 1, 2, 3].map((i) => <i key={i} className={pin.length > i ? "on" : ""} />)}
                  </div>
                  <div className="pinpad">
                    {["1", "2", "3", "4", "5", "6", "7", "8", "9"].map((k) => (
                      <button key={k} onClick={() => press(k)}>{k}</button>
                    ))}
                    <span />
                    <button onClick={() => press("0")}>0</button>
                    <button onClick={() => press("del")} aria-label="Delete last digit"><Icon name="arrowDown" style={{ transform: "rotate(90deg)" }} /></button>
                  </div>
                </div>
              )}

              {error && <p className="error-text" role="alert">{error}</p>}
              <button className="btn primary block" disabled={!ready || busy} onClick={submit}>
                {busy ? <span className="spinner" /> : `Pay ${value > 0 ? fmt(value) : ""} MAD`}
              </button>
            </section>
          )}

          {trace && (
            <div className="stack">
              <Verdict trace={trace} />
              <Pipeline trace={trace} />
              <Message trace={trace} />
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
