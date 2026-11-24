import { useEffect, useState } from "react";
import { fmt } from "../api.js";
import Icon from "../components/Icon.jsx";
import { PlasticCard, ReviewPrompt, Transactions } from "../components/Activity.jsx";

const ACTIONS = [["pay", "pay", "Pay"], ["transfer", "transfer", "Transfer"], ["cards", "card", "Card"], ["inbox", "bell", "Inbox"]];

export default function Home({ api, overview, notes, refresh, go, notify, setOverview }) {
  const main = overview.accounts.find((a) => a.kind === "current") || overview.accounts[0];
  const [accountId, setAccountId] = useState(main.id);
  const [lines, setLines] = useState(null);
  const account = overview.accounts.find((a) => a.id === accountId) || main;
  const card = overview.cards[0];
  const prompts = notes.filter((n) => n.needs_answer);

  useEffect(() => {
    let alive = true;
    api(`/accounts/${accountId}/statement?limit=25`).then((d) => alive && setLines(d)).catch(() => {});
    return () => { alive = false; };
    // Recharge quand le solde ou les notifications changent.
  }, [api, accountId, account.balance, notes.length]);

  function answered(result, mine, error) {
    if (error) return notify(error);
    setOverview(result.overview);
    notify(mine ? "Payment confirmed" : "Card frozen, payment refunded");
    refresh();
  }

  return (
    <div className="cols">
      <div className="stack lg">
        <section>
          <h1 className="sr-only">Accounts</h1>
          {overview.accounts.length > 1 && (
            <div className="tabs" role="group" aria-label="Account" style={{ marginBottom: 16 }}>
              {overview.accounts.map((a) => (
                <button key={a.id} aria-pressed={a.id === accountId} onClick={() => { setLines(null); setAccountId(a.id); }}>
                  {a.label}
                </button>
              ))}
            </div>
          )}
          <div className="small muted">{account.label} · {overview.user.name}</div>
          <div className="balance num">{fmt(account.balance)}<span>MAD</span></div>
          <div className="small muted mono">{account.iban}</div>
          <div className="actions">
            {ACTIONS.map(([route, icon, label]) => (
              <button key={route} onClick={() => go(route)}><span className="circle"><Icon name={icon} /></span>{label}</button>
            ))}
          </div>
        </section>

        {prompts.map((note) => <ReviewPrompt key={note.id} note={note} api={api} onDone={answered} />)}
        {card.status === "frozen" && (
          <div className="notice red"><Icon name="snow" />
            <div className="grow"><strong>Card frozen</strong><p>{card.freeze_reason}.</p></div>
            <button className="btn sm" onClick={() => go("cards")}>Manage</button>
          </div>
        )}
        {card.pin_locked && (
          <div className="notice amber"><Icon name="lock" />
            <div className="grow"><strong>PIN locked</strong><p>Three wrong PIN entries.</p></div>
            <button className="btn sm" onClick={() => go("cards")}>Unlock</button>
          </div>
        )}

        <section>
          <h2 style={{ marginBottom: 12 }}>Transactions</h2>
          {!lines ? <div className="row muted"><span className="spinner" />Loading</div>
            : lines.length === 0 ? <div className="list"><div className="empty">No transactions yet</div></div>
            : <Transactions lines={lines} />}
        </section>
      </div>

      <aside className="stack">
        <PlasticCard card={card} name={overview.user.name} />
        <div className="list">
          <div className="list-row"><span className="grow">Status</span>
            <span className={card.status === "frozen" ? "bad-text" : "ok-text"}>{card.status === "frozen" ? "Frozen" : "Active"}</span></div>
          <div className="list-row"><span className="grow">Online payments</span><span className="muted">{card.online_enabled ? "On" : "Off"}</span></div>
          <div className="list-row"><span className="grow">Payments abroad</span><span className="muted">{card.abroad_enabled ? "On" : "Off"}</span></div>
          <div className="list-row"><span className="grow">Daily limit</span><span className="muted num">{fmt(card.daily_limit)} MAD</span></div>
          <button className="list-row" onClick={() => go("cards")}><span className="grow" style={{ color: "var(--accent)", fontWeight: 600 }}>Card settings</span></button>
        </div>
      </aside>
    </div>
  );
}
