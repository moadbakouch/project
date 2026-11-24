import { useEffect, useState } from "react";
import { fmt } from "../api.js";
import Icon from "../components/Icon.jsx";
import { ActivityRow, PlasticCard, ReviewPrompt } from "../components/Activity.jsx";

export default function Home({ api, overview, notes, refresh, go, notify, setOverview }) {
  const main = overview.accounts.find((a) => a.kind === "current") || overview.accounts[0];
  const [accountId, setAccountId] = useState(main.id);
  const [lines, setLines] = useState(null);
  const account = overview.accounts.find((a) => a.id === accountId) || main;
  const card = overview.cards[0];
  const prompts = notes.filter((n) => n.needs_answer);

  useEffect(() => {
    let alive = true;
    api(`/accounts/${accountId}/statement?limit=15`).then((d) => alive && setLines(d)).catch(() => {});
    return () => { alive = false; };
    // Le releve est recharge quand le solde ou les notifications changent.
  }, [api, accountId, account.balance, notes.length]);

  function answered(result, mine, error) {
    if (error) return notify(error);
    setOverview(result.overview);
    notify(mine ? "Thanks, payment confirmed" : "Card frozen and payment refunded");
    refresh();
  }

  return (
    <div className="stack lg">
      <div className="page-head">
        <div>
          <h1>Hello, {overview.user.name.split(" ")[0]}</h1>
          <p>Your accounts, protected by the SecuMon-IA platform.</p>
        </div>
      </div>

      {prompts.map((note) => <ReviewPrompt key={note.id} note={note} api={api} onDone={answered} />)}
      {card.status === "frozen" && (
        <div className="banner danger"><Icon name="snow" />
          <div><strong>Your card is frozen</strong>
            <p>{card.freeze_reason}. No payment can go through until you unfreeze it.</p></div>
          <button className="btn sm" onClick={() => go("cards")}>Open</button>
        </div>
      )}
      {card.pin_locked && (
        <div className="banner warn"><Icon name="lock" />
          <div><strong>Your card PIN is locked</strong><p>Three wrong PINs were entered. Unlock it from the Cards screen.</p></div>
          <button className="btn sm" onClick={() => go("cards")}>Open</button>
        </div>
      )}

      <div className="cols">
        <div className="stack lg">
          <section className="hero">
            <h3>{account.label}</h3>
            <div className="balance num">{fmt(account.balance)}<small>MAD</small></div>
            <div className="iban">{account.iban}</div>
            <div className="quick">
              <button onClick={() => go("pay")}><Icon name="pay" />Pay</button>
              <button onClick={() => go("transfer")}><Icon name="transfer" />Transfer</button>
              <button onClick={() => go("cards")}><Icon name="card" />Card</button>
              <button onClick={() => go("inbox")}><Icon name="bell" />Alerts</button>
            </div>
          </section>

          {overview.accounts.length > 1 && (
            <div className="segmented" role="group" aria-label="Account">
              {overview.accounts.map((a) => (
                <button key={a.id} aria-pressed={a.id === accountId} onClick={() => { setLines(null); setAccountId(a.id); }}>
                  {a.label}
                </button>
              ))}
            </div>
          )}

          <section className="card">
            <div className="row between"><h2>Recent activity</h2>
              <span className="small muted">{lines ? `${lines.length} latest` : ""}</span></div>
            {!lines ? <div className="row muted" style={{ padding: "16px 0" }}><span className="spinner" />Loading</div>
              : lines.length === 0 ? <div className="empty" style={{ marginTop: 12 }}>No movement on this account yet.</div>
              : lines.map((line) => <ActivityRow key={line.id} line={line} />)}
          </section>
        </div>

        <aside className="stack lg">
          <PlasticCard card={card} name={overview.user.name} />
          <section className="card flat">
            <h3>How you are protected</h3>
            <ul className="stack small" style={{ paddingLeft: 18, margin: "10px 0 0", gap: 8 }}>
              <li>Each payment is sealed by the terminal and checked before it reaches the bank.</li>
              <li>Two AI engines score every payment. Unusual ones are blocked, or we ask you.</li>
              <li>Your card number and PIN are never stored in clear, not even by us.</li>
              <li>You can freeze the card, or switch off online and abroad payments, at any time.</li>
            </ul>
            <button className="btn sm block" style={{ marginTop: 14 }} onClick={() => go("pay")}>
              <Icon name="eye" />Make a payment and watch the checks
            </button>
          </section>
        </aside>
      </div>
    </div>
  );
}
