import { useState } from "react";
import { fmt } from "../api.js";
import Icon from "../components/Icon.jsx";
import { PlasticCard } from "../components/Activity.jsx";

function Switch({ checked, onChange, label }) {
  return <button className="switch" role="switch" aria-checked={checked} aria-label={label} onClick={() => onChange(!checked)} />;
}

export default function Cards({ api, overview, refresh, notify }) {
  const card = overview.cards[0];
  const [limit, setLimit] = useState(String(card.daily_limit));
  const [pin, setPin] = useState({ current: "", next: "" });
  const [password, setPassword] = useState("");
  const [error, setError] = useState(null);

  async function call(path, options, done) {
    setError(null);
    try {
      await api(path, options);
      await refresh();
      if (done) notify(done);
      return true;
    } catch (e) {
      setError(e.message);
      return false;
    }
  }
  const base = `/cards/${card.id}`;
  const frozen = card.status === "frozen";

  return (
    <div className="stack lg">
      <div className="page-head">
        <div><h1>Your card</h1><p>You decide where and how this card can be used. Changes apply to the very next payment.</p></div>
      </div>
      {error && <div className="banner danger"><Icon name="alert" /><div><strong>That did not work</strong><p>{error}</p></div></div>}

      <div className="cols">
        <div className="stack lg">
          <section className="card">
            <h2>Controls</h2>
            <div className="setting">
              <Icon name="snow" />
              <div className="grow"><b>Freeze card</b>
                <p>{frozen ? `Frozen: ${card.freeze_reason}.` : "Blocks every payment until you unfreeze. Use it if the card is lost."}</p></div>
              <Switch checked={frozen} label="Freeze card"
                      onChange={(on) => call(`${base}/${on ? "freeze" : "unfreeze"}`, { method: "POST" }, on ? "Card frozen" : "Card active again")} />
            </div>
            <div className="setting">
              <Icon name="cart" />
              <div className="grow"><b>Online payments</b><p>Switch off when you do not shop online: stolen card numbers become useless.</p></div>
              <Switch checked={card.online_enabled} label="Online payments"
                      onChange={(on) => call(`${base}/controls`, { method: "PATCH", body: { online_enabled: on } }, on ? "Online payments on" : "Online payments off")} />
            </div>
            <div className="setting">
              <Icon name="globe" />
              <div className="grow"><b>Payments abroad</b><p>Switch off when you are in Morocco: a cloned card cannot be used in another country.</p></div>
              <Switch checked={card.abroad_enabled} label="Payments abroad"
                      onChange={(on) => call(`${base}/controls`, { method: "PATCH", body: { abroad_enabled: on } }, on ? "Payments abroad on" : "Payments abroad off")} />
            </div>
            <div className="setting">
              <Icon name="shield" />
              <div className="grow"><b>Daily limit</b><p>Maximum spent with the card per day, between 100 and 50,000 MAD.</p></div>
              <form className="row" onSubmit={(e) => { e.preventDefault(); call(`${base}/controls`, { method: "PATCH", body: { daily_limit: Number(limit) } }, "Daily limit saved"); }}>
                <input className="input num" style={{ width: 110 }} inputMode="numeric" value={limit} aria-label="Daily limit in MAD"
                       onChange={(e) => setLimit(e.target.value.replace(/[^0-9]/g, ""))} />
                <button className="btn sm">Save</button>
              </form>
            </div>
          </section>

          <section className="card stack">
            <h2>PIN</h2>
            {card.pin_locked ? (
              <>
                <div className="banner warn"><Icon name="lock" /><div><strong>PIN locked</strong>
                  <p>Three wrong PINs were entered. Confirm your online banking password to unlock it.</p></div></div>
                <form className="row wrap" onSubmit={async (e) => {
                  e.preventDefault();
                  if (await call(`${base}/unlock-pin`, { method: "POST", body: { password } }, "PIN unlocked")) setPassword("");
                }}>
                  <input className="input grow" type="password" placeholder="Online banking password" value={password}
                         autoComplete="current-password" onChange={(e) => setPassword(e.target.value)} />
                  <button className="btn primary" disabled={!password}>Unlock PIN</button>
                </form>
              </>
            ) : (
              <form className="stack" onSubmit={async (e) => {
                e.preventDefault();
                if (await call(`${base}/pin`, { method: "POST", body: { current: pin.current, new: pin.next } }, "PIN changed")) setPin({ current: "", next: "" });
              }}>
                <p className="small muted">{card.pin_tries_left} tries left before the PIN locks. Easy codes such as 1234 or 0000 are refused.</p>
                <div className="row wrap">
                  <label className="field grow"><span>Current PIN</span>
                    <input className="input mono" type="password" inputMode="numeric" maxLength={6} value={pin.current} autoComplete="off"
                           onChange={(e) => setPin({ ...pin, current: e.target.value.replace(/\D/g, "") })} /></label>
                  <label className="field grow"><span>New PIN</span>
                    <input className="input mono" type="password" inputMode="numeric" maxLength={6} value={pin.next} autoComplete="off"
                           onChange={(e) => setPin({ ...pin, next: e.target.value.replace(/\D/g, "") })} /></label>
                </div>
                <button className="btn" disabled={pin.current.length < 4 || pin.next.length < 4}>Change PIN</button>
              </form>
            )}
          </section>
        </div>

        <aside className="stack lg">
          <PlasticCard card={card} name={overview.user.name} />
          <section className="card flat stack">
            <h3>What the bank keeps about this card</h3>
            <dl className="kv">
              <dt>Card number</dt><dd>{card.masked}</dd>
              <dt>Stored as</dt><dd>a token (format-preserving encryption)</dd>
              <dt>PIN</dt><dd>never stored: only a check value computed in the HSM</dd>
              <dt>Contactless limit</dt><dd>{fmt(card.contactless_limit)} MAD</dd>
              <dt>Daily limit</dt><dd>{fmt(card.daily_limit)} MAD</dd>
            </dl>
          </section>
        </aside>
      </div>
    </div>
  );
}
