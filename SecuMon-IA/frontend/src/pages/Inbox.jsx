import { useEffect } from "react";
import { when } from "../api.js";
import Icon from "../components/Icon.jsx";
import { ReviewPrompt } from "../components/Activity.jsx";

const ICON = { review: "alert", fraud: "shield", card: "card", pin: "lock", otp: "lock", info: "info" };
const TONE = { review: "warn", fraud: "danger", card: "info", pin: "warn", otp: "info" };

export default function Inbox({ api, notes, refresh, notify, setOverview }) {
  useEffect(() => {
    // Ouvrir la page marque tout comme lu.
    api("/notifications/read", { method: "POST" }).then(refresh).catch(() => {});
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [api, notes.length]);

  function answered(result, mine, error) {
    if (error) return notify(error);
    setOverview(result.overview);
    notify(mine ? "Thanks, payment confirmed" : "Card frozen and payment refunded");
    refresh();
  }

  return (
    <div className="stack lg">
      <div className="page-head">
        <div><h1>Security alerts</h1><p>What the bank noticed on your account, newest first.</p></div>
      </div>
      {notes.length === 0 && <div className="empty">Nothing to report. Alerts appear here when a payment is blocked or looks unusual.</div>}
      <div className="stack" style={{ maxWidth: 720 }}>
        {notes.map((note) => note.needs_answer ? (
          <ReviewPrompt key={note.id} note={note} api={api} onDone={answered} />
        ) : (
          <article key={note.id} className="card tight row" style={{ alignItems: "flex-start" }}>
            <span className={`tx-icon ${TONE[note.kind] === "danger" ? "declined" : TONE[note.kind] === "warn" ? "flag" : ""}`}>
              <Icon name={ICON[note.kind] || "info"} /></span>
            <div className="grow">
              <div className="row between"><b>{note.title}</b><span className="small muted">{when(note.ts)}</span></div>
              <p className="small" style={{ marginTop: 2 }}>{note.body}</p>
            </div>
          </article>
        ))}
      </div>
    </div>
  );
}
