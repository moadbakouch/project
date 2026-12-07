# How this works

A very simple tour of SecuMon-IA and of SecuBank, the test bank built around it.
No background needed. Every hard word is explained the first time it appears.

---

## 1. The whole thing in one minute

When you pay with a bank card, the little machine in the shop (the **terminal**) sends a
message to the bank that says "this card wants to pay this amount". Bad people try to cheat
at every step: they build fake machines, change the amount on the way, send the same message
twice, steal card numbers, or simply use a stolen card.

**SecuMon-IA** is a guard post that stands between the shops and the bank. Every payment
message has to walk past a row of guards. Each guard checks one thing. If one guard says no,
the message stops there.

**SecuBank** is a pretend bank with a real-looking app (phone and computer). It exists so you
can:

1. pay like a normal customer and **watch each guard do its job**;
2. play the bad guy on the **Attack simulation** page and see which guard catches you;
3. sit in the security room (the **SOC**) and see the alarms ring.

Everything is fake money and fake people. The security checks are real: real encryption, real
messages, real AI models.

---

## 2. How to start it

You need Python 3.11 or newer and Node.js 18 or newer.

```bash
cd SecuMon-IA
./scripts/run_bankapp.sh
```

Then open **http://localhost:8000**.

The script creates a Python environment, installs what is missing, builds the screens and
starts the bank. The very first start takes about 10 seconds longer because the AI models are
being trained. After that they are kept in `data/processed/bankapp/models/`.

Doing it by hand instead:

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cd frontend && npm install && npm run build && cd ..
python -m bankapp
```

**On your phone:** start with `./scripts/run_bankapp.sh --host 0.0.0.0`, then on a phone
connected to the same Wi-Fi open `http://IP-OF-YOUR-PC:8000`. The screens rearrange
themselves for a small screen (tabs at the bottom, like a banking app).

**Who to sign in as** (the sign-in page lists them under "Test accounts"; one click signs you in):

| Person | Role | Password | Card PIN |
|---|---|---|---|
| Amina Bennani, Casablanca | customer | `demo1234` | `4821` |
| Youssef Alaoui, Rabat | customer | `demo1234` | `7350` |
| Salma Idrissi | security analyst | `soc-demo` | none |

**The best way to demo it:** open two windows. In one, sign in as Amina (or use your phone).
In the other, sign in as the analyst and launch attacks on Amina. A few seconds later Amina's
app shows "Payment blocked" or asks "Did you make this payment?".

To put everything back to the start, the analyst presses **Reset** on the Attack simulation page.

---

## 3. The journey of one payment

Imagine the payment is a letter, and the gateway is a castle with thirteen guards standing in
a line. This is exactly the list you see on screen after each payment.

| # | Guard | What the guard asks | In baby words |
|---|---|---|---|
| 1 | Secure channel (mutual TLS 1.3) | "Show me your ID card. Here is mine." | Both sides prove who they are, then talk in a secret language nobody else understands. |
| 2 | Quarantine | "Are you on the banned list?" | A machine that misbehaved is locked out until a human says it is fine. |
| 3 | Keys in the HSM | "Do we have your secret key in the safe?" | A machine that never got its keys cannot do anything. |
| 4 | Rate limit | "Are you talking too fast?" | More than 10 messages in one second and the line is cut. |
| 5 | ISO 8583 format | "Is this really a payment message?" | Garbage is thrown away politely, without breaking anything. |
| 6 | Seal (AES-CMAC) | "Is the wax seal intact?" | If one single digit was changed on the way, the seal no longer matches. |
| 7 | Terminal identity | "Does the name in the letter match your ID card?" | A machine cannot pretend to be another machine. |
| 8 | Anti-replay | "Have I already seen this exact letter? Is it fresh?" | The same message never counts twice, and old messages are refused. |
| 9 | Card check and tokenization | "Is this a real card number? Let me replace it with a nickname." | After this guard, nobody further down the line ever sees the real card number. |
| 10 | PIN block | "Let me move your secret code from one locked box to another." | The PIN is never visible, not even to the gateway program. |
| 11 | Fraud AI | "Does this look like something this customer would do?" | Two AI engines give a suspicion score. |
| 12 | Issuer bank | "Right PIN? Card not frozen? Enough money?" | The customer's own bank has the last word. |
| 13 | Signed response | "Here is my answer, with my own seal." | The terminal checks that the answer really comes from the gateway. |

The message stops at the first guard that says no. On screen that guard is red, the ones
after it are grey ("not reached").

---

## 4. Each technology, explained simply

For each one: what it is, why it matters, where it lives in the code, and how to see it.

### ISO 8583, the language of card payments

- **What:** a very old and very strict way to write "card X wants to pay amount Y at shop Z".
  The message is a list of numbered boxes. Box 2 is the card number, box 4 the amount, box 41
  the terminal name, box 52 the encrypted PIN, box 64 the seal, box 39 the answer.
- **Why:** every bank in the world speaks it, so the project uses the real thing.
- **Code:** `secumon/iso8583/messages.py`.
- **See it:** after any payment, open "The ISO 8583 message on the wire".

### Certificates, PKI and mutual TLS 1.3

- **What:** a **certificate** is an ID card for a machine. A **certificate authority** (CA) is
  the office that prints ID cards. **PKI** is just the name for the whole ID card system.
  **TLS** is the secret language used by websites with a padlock. **Mutual** TLS means *both*
  sides must show an ID card, not only the server.
- **Why:** a fake payment terminal built by a thief has no ID card signed by our office, so it
  cannot even say hello.
- **Code:** `secumon/gateway/tls.py`, test ID cards made by `bankapp/pki.py` (same idea as
  `scripts/generate_pki.sh`).
- **See it:** Attack simulation, "Fake payment terminal" and "Connect with no certificate".

### The seal: MAC with AES-CMAC

- **What:** a **MAC** is a short code computed from the whole message *and* a secret key. Only
  someone with the key can compute it. Think of a wax seal on a letter.
- **Why:** if a thief changes 150.00 into 9,999.00 on the way, the seal no longer matches and
  the gateway refuses.
- **Code:** `secumon/iso8583/mac.py`. The seal sits in box 64.
- **See it:** Attack simulation, "Change the amount in transit" and "Remove the seal".

### The HSM, the safe for keys

- **What:** an **HSM** (hardware security module) is a safe that holds secret keys. You can
  ask the safe to *use* a key ("please seal this message"). You can never ask it to *show*
  the key.
- **Why:** if someone steals the gateway computer, they still do not get the keys.
- **The four kinds of keys:**

  | Key | Full name | Job |
  |---|---|---|
  | TAK | terminal authentication key | makes and checks the seal of one terminal |
  | TPK | terminal PIN key | locks the PIN inside one terminal |
  | ZPK | zone PIN key | locks the PIN on the road from the gateway to the bank |
  | PVK | PIN verification key | lets the bank check a PIN without storing it |

  One key has one job. The seal key cannot open PINs, and the PIN keys cannot make seals.
- **Key ceremony:** the moment each terminal receives its keys. Afterwards both sides compare
  a tiny fingerprint of the key called **KCV** (key check value). Same fingerprint means same
  key, and the fingerprint reveals nothing about the key itself.
- **Code:** `secumon/hsm/hsm.py` talks to a real SoftHSM2 through the PKCS#11 standard.
  `secumon/hsm/software.py` is a stand-in with the same buttons, used by the demo so you do
  not have to install SoftHSM2.
- **See it:** analyst, Infrastructure page: the terminal table shows the KCVs, "Key inventory" lists
  the key names. Attack simulation, "Stolen brand-new cash machine".

### Anti-replay

- **What:** the gateway remembers every (terminal, message number, time) for five minutes and
  refuses any message whose time stamp is more than two minutes off.
- **Why:** a thief who records a real payment and sends it again would otherwise charge the
  customer twice.
- **Code:** `secumon/gateway/replay.py`.
- **See it:** Attack simulation, "Replay a recorded payment" and "Send an old recorded payment later".

### Rate limit

- **What:** a counter per terminal per second. Above 10, the connection is cut.
- **Why:** stops a machine from drowning the gateway in messages.
- **Code:** `secumon/gateway/ratelimit.py`.
- **See it:** Attack simulation, "Flood the gateway".

### Luhn check

- **What:** the last digit of every card number is computed from the others. It is a spelling
  check for card numbers.
- **Why:** invented or mistyped numbers are thrown out before any heavy work.
- **Code:** `luhn_valid` in `secumon/iso8583/messages.py`.

### Tokenization with FF3-1

- **What:** the real card number is replaced by a **token**: a fake number of the same length
  that keeps the first 6 and last 4 digits and scrambles the middle with a secret key.
  FF3-1 is the name of the scrambling recipe (a standard from NIST).
- **Why:** logs, the AI and the security screens only ever see tokens. If someone steals the
  logs, there is no card number in them to sell.
- **Code:** `secumon/gateway/tokenization.py`.
- **See it:** Attack simulation, "Steal the event log for card numbers".

### PIN block (ISO 9564 format 4)

- **What:** the PIN is mixed with the card number and locked with AES *inside the terminal*.
  The locked box is called a PIN block. At the gateway, the HSM opens it with the terminal's
  key and immediately locks it again with the bank's key. This is called **translation**.
- **Why:** the PIN is never readable outside a terminal or an HSM.
- **Code:** `secumon/hsm/pinblock.py`.
- **See it:** Attack simulation, "Forge the encrypted PIN".

### Terminal quarantine

- **What:** a banned list. A terminal on the list is refused even though its ID card is still
  valid.
- **Why:** cancelling an ID card takes time. The banned list is the emergency stop button.
- **Code:** `secumon/gateway/blocklist.py`.
- **See it:** Attack simulation, "Guess the seal again and again", then the Infrastructure page to release it.

### The tamper-proof diary (hash chain)

- **What:** the gateway writes everything it sees in a diary (the **event log**). Each line
  contains a fingerprint of the line before it, computed with a secret key. Lines are chained
  like paper dolls holding hands.
- **Why:** if an intruder edits or deletes one line to hide something, the chain breaks at
  that exact line.
- **Code:** `secumon/gateway/events.py` (`EventLog`, `verify_chain`).
- **See it:** Attack simulation, "Edit the audit log to hide tracks", or Infrastructure page, "Verify hash chain".

### Fail closed

- **What:** if the AI or the bank step crashes, the answer is "no" (code 96), never "yes".
- **Why:** a broken guard must not become an open door.
- **Code:** the `authorizer` block in `secumon/gateway/server.py`.

---

## 5. The fraud AI

### What it looks at

The AI does not look at the card number. It looks at **behaviour**, described by 32 numbers
called **features**. A few of them:

| Feature | Plain meaning |
|---|---|
| amount, hour, day of week | how much, and when |
| payments in the last hour, 24 hours, 7 days | is the card suddenly very busy? |
| seconds since the previous payment | two payments one second apart is odd |
| amount compared with the 90-day average | 20 times more than usual is odd |
| distance from home, distance from the previous shop | Casablanca, then Moscow? |
| speed since the previous shop | 4,000 km in ten minutes is impossible |
| new country, new shop, new kind of shop | first time ever for this customer |

Every feature is computed **only from the past**. The AI never peeks at what happened after.

There are two places where these features are computed: once in SQL for training on years of
data (`secumon/ml/features/`), and once live for each payment
(`secumon/fraud/features.py`). A test (`tests/test_fraud_features.py`) checks that both give
exactly the same numbers. Without that check, the model could be trained on one thing and
fed another.

### Engine B: the student who studied old cases (LightGBM)

- **What:** a **supervised** model. It was shown many past payments, each labelled "fraud" or
  "honest", and learned what fraud tends to look like. LightGBM builds hundreds of small
  decision trees ("if the speed is above this and the shop is new, add suspicion").
- **Output:** a score between 0 and 1.
- **Strong point:** very good at fraud that looks like fraud it has seen before.

### Engine A: the guard who notices anything weird (Isolation Forest)

- **What:** an **unsupervised** model. Nobody tells it what fraud is. It only learns what
  *normal* looks like and gives a high score to anything unusual.
- **Strong point:** can react to brand-new tricks that engine B never studied.
- **Weak point:** unusual does not always mean dishonest, so on its own it would annoy many
  honest customers.

### The decision engine: three possible answers

```
score B very high                         ->  DECLINE  (refused, code 59)
score B a bit high, or score A high       ->  REVIEW   (allowed, but a human looks)
otherwise                                 ->  APPROVE
```

- Code: `secumon/ml/decision.py`. The three thresholds are settings, not magic numbers.
- **REVIEW** is the clever middle answer: the payment goes through, the analyst gets a case
  in the review queue, and the customer gets a "Did you make this payment?" question in the app. One tap
  on "No" refunds the money and freezes the card.

### Why did the AI say no?

For every refused or reviewed payment the screen lists the reasons, for example
"Impossible travel: 375,030 km/h since the last in-store purchase". These come from the model
itself (a method called SHAP that measures how much each feature pushed the score up). Code:
`_reasons` in `secumon/fraud/scorer.py`.

### Honest numbers

The demo models were tested on payments they had never seen (253 frauds and 19,777 honest
payments, all synthetic):

| | Result |
|---|---|
| Frauds refused outright | 68% |
| Frauds sent to review | 8% |
| Frauds missed | 24% |
| Honest payments refused by mistake | 9 out of 19,777 |

So the AI is good, not perfect. (These figures are from our run; yours are on the Infrastructure page and can differ slightly.) The hardest frauds are online shopping sprees and small taps
with a stolen card, because they look a lot like normal shopping. That is exactly why the
other layers exist (card settings, PIN counter, the confirmation question). You can see these numbers
live on the analyst's Infrastructure page, and you will see some attacks get partly through in the
simulation. That is the truth, not a bug.

### Important: demo models versus the real ones

The notebooks in this project train the real models on a public IBM dataset with 24 million
payments. That data and those model files are not in the repository (too big). So that the
app works for anybody, at first start it creates a small pretend world (600 fictional
Moroccan customers, 120 days of shopping, five kinds of fraud) and trains the *same two
engines with the same code* on it. If you have the real model files in
`data/processed/models/`, start with `SECUMON_MODELS=ibm` to use them instead.

---

## 6. The security room: detection, SOC, and the robot helper

### Intrusion detection (IDS)

The IDS reads the gateway's diary and raises alerts. It has two brains.

1. **Rules** (`secumon/ids/detector.py`). Simple "if this happens, ring the bell". They also
   count: one broken seal is a "high" alert, three in a minute becomes "critical" because
   somebody is clearly trying to guess the key. The same alert repeated is grouped with a
   counter instead of filling the screen.
2. **Behaviour model** (`secumon/ids/behaviour.py`). A second Isolation Forest that learned
   what a normal shop terminal does in 30 seconds (a few payments, few refusals). It catches
   things that break no rule, like a terminal quietly trying 40 card numbers at 8 per second,
   just under the rate limit. See it with "Slow card-number guessing under the limit".

### The SOC console

SOC means security operations centre: the room where people watch the alarms. In the app it
is the analyst's side:

- **Events:** every event as it happens, and counters.
- **Alerts:** what the IDS raised, with a plain explanation and a recommended action.
- **Case review:** payments the AI found unusual, with both scores and the reasons.
- **Infrastructure:** terminals and their keys, the AI models, the diary check.

Code: `secumon/soc/center.py`.

### The response agent

A small robot that follows written instructions (called playbooks) the second a serious
alert arrives, without waiting for a human:

- critical alert on a terminal: put it in quarantine;
- the AI refuses several payments on the same card: freeze the card and tell the customer;
- three wrong PINs: tell the customer.

Everything it does is written in the diary and can be undone by the analyst. It can be
switched off from the Events page; then alerts simply wait. Code:
`secumon/agent/responder.py`.

---

## 7. The bank app features

| Feature | What it protects against | Where |
|---|---|---|
| Passwords stored with **bcrypt** | a stolen database: bcrypt turns a password into a scramble that cannot be turned back | `bankapp/auth.py` |
| Same error for "unknown user" and "wrong password" | attackers finding out which usernames exist | `bankapp/auth.py` |
| Lockout after 5 wrong passwords | guessing passwords | `bankapp/auth.py` |
| Short session ticket (**JWT**, 30 minutes) | a stolen session living forever | `bankapp/auth.py` |
| Roles: customer or analyst | a customer opening the security console, or another customer's account | `bankapp/api.py` |
| PIN counter: 3 wrong tries lock the PIN | guessing the PIN at a cash machine | `bankapp/bank.py` |
| Contactless limit (600 MAD without PIN) | a found card being emptied by tapping | `bankapp/bank.py` |
| Freeze, online on/off, abroad on/off, daily limit | the customer closing doors they do not use | Card screen |
| One-time code for big transfers | a thief who knows the password but does not have the phone | Transfer screen |
| The code is tied to the amount and the recipient | reusing a code for a different transfer | `bankapp/bank.py` |
| "Did you make this payment?" | frauds the AI was not sure about | Home and Notifications screens |
| The bank stores a token, not the card number, and a check value, not the PIN | a stolen bank database | `bankapp/bank.py` |

In this demo the "text message" with the one-time code appears as a small pop-up on screen,
because there is no real phone network.

The screens are deliberately plain: system fonts, grouped lists and day-by-day
transactions on the customer side like everyday banking apps, and dense tables on the
analyst side like real security consoles.

---

## 8. Attack simulation: 22 attacks and who stops them

Sign in as the analyst. Each attack is really sent. The result is read from what actually
happened, so it can differ a little from this table, especially for the AI ones.

| Attack | What the bad guy does | Stopped by |
|---|---|---|
| Fake payment terminal | uses an ID card printed by his own fake office | mutual TLS |
| Connect with no certificate | shows no ID card at all | mutual TLS |
| Stolen brand-new cash machine | real ID card, but never received keys | HSM key lookup |
| Flood the gateway | 40 messages at full speed | rate limit |
| Slow card-number guessing | 40 invented cards at 8 per second, under the limit | behaviour AI, then the robot quarantines the terminal |
| Throw garbage at the parser | sends nonsense bytes | format check |
| Change the amount in transit | 150.00 becomes 9,999.00 | the seal |
| Remove the seal | sends a message without seal | the seal |
| Replay a recorded payment | sends the same bytes twice | anti-replay |
| Send an old recorded payment later | sends a 15-minute-old message | freshness check |
| Terminal pretending to be another | café terminal signs as the supermarket | identity check |
| Forge the encrypted PIN | locks a PIN with his own key | PIN translation in the HSM |
| Guess the seal again and again | five invented seals | the seal, then critical alert, then automatic quarantine |
| Cloned card used abroad | copy of the card used in Moscow and Lagos | fraud AI and PIN rule |
| Card testing with tiny payments | many tiny online payments, then a big one | fraud AI, then the card is frozen |
| Online shopping spree | four expensive online purchases | fraud AI, partly (the hardest one) |
| One huge online purchase | one very large online payment | fraud AI review, then the customer is asked to confirm |
| Lost card, contactless taps | small taps without PIN | fraud AI after a few taps |
| Guess the PIN at a cash machine | three wrong PINs | PIN counter |
| Edit the audit log | rewrites a line of the diary | hash chain |
| Steal the event log | copies the diary to find card numbers | tokenization |
| Guess the online banking password | tries common passwords | lockout and alert |

---

## 9. What is real and what is pretend

Being clear about this matters.

**Real:**

- the TLS 1.3 connections with certificates on both sides (on your own computer);
- the ISO 8583 messages, the seals, the PIN blocks, the tokens: real cryptography from the
  original SecuMon-IA code;
- the gateway: the app runs the project's actual `handle_connection` and `process_message`;
- the AI: real LightGBM and Isolation Forest models, really trained, really scoring.

**Pretend:**

- the people, cards, money, shops and terminals;
- the HSM: the demo uses a software stand-in that follows the same rules but is *not* a
  security boundary. Production would use a real HSM (the project already supports SoftHSM2);
- Redis: the demo keeps the anti-replay memory inside the program instead;
- the training data of the demo models: synthetic, so the quality numbers above describe the
  pretend world and not real-life fraud;
- the terminals all connect from the same computer, so "Moscow" is only a label on a shop.

---

## 10. Where things live

```
SecuMon-IA/
  secumon/                 the security platform
    iso8583/               payment messages and seals
    gateway/               the castle: TLS, anti-replay, rate limit, tokens, diary, quarantine
    hsm/                   key safe (real PKCS#11 one and the demo stand-in), PIN blocks
    ml/                    offline data work and the decision engine (original notebooks code)
    fraud/                 live features, AI scoring, the pretend training world
    ids/                   intrusion detection: rules and behaviour model
    soc/                   alerts, review queue, counters
    agent/                 the response robot
    simulator/             original command-line terminal and attacks
  bankapp/                 the pretend bank and its web server
    bank.py                accounts, cards, issuer checks, transfers
    terminals.py           simulated terminals that really connect to the gateway
    payments.py            runs a payment and builds the list of 13 checks
    scenarios.py           the 22 attacks
    api.py                 the web API
  frontend/                the screens (React), phone and computer layouts
  tests/                   160 automated tests
  notebooks/               the original data science work
```

Run the tests with `python -m pytest`. The 84 tests of the original project still pass, and
71 new ones were added (7 more are skipped unless SoftHSM2 is installed).

---

## 11. What was added to the original project

The original SecuMon-IA already had the gateway, the HSM link, the PIN block, the data
pipeline, the two models in notebooks and the decision engine. These pieces were missing or
empty and are now filled in:

| Area | Added |
|---|---|
| Gateway | Luhn check, quarantine list, the hook where the AI and the bank decide (it was a comment saying "AI scoring will come here"), refuse-by-default when that step fails, amount validation, hash-chained diary, in-memory stand-in for Redis |
| HSM | software stand-in with the same interface, so no SoftHSM2 install is needed for the demo |
| Fraud | live feature computation equal to the SQL one, AI scoring with reasons, authorization pipeline |
| IDS | the whole module: rules with escalation, behaviour model |
| SOC | the whole module: feed, alerts, review queue, quarantine |
| Agent | the whole module: automatic response playbooks |
| Bank app | everything in `bankapp/` and `frontend/` |
| Dependencies | `duckdb`, `pandas`, `numpy`, `pyarrow` and friends were used by the code but missing from `requirements.txt` |

---

## 12. Tiny dictionary

| Word | Meaning |
|---|---|
| Terminal (TPE) | the card machine in a shop |
| ATM (GAB) | a cash machine |
| Acquirer | the shop's bank. The gateway plays this role |
| Issuer | the customer's bank, the one that printed the card |
| PAN | the long number on the front of a card |
| PIN | the secret 4-digit code |
| MCC | a code that says what kind of shop it is (5411 is a supermarket) |
| STAN | a message number chosen by the terminal |
| Token | a harmless stand-in for the card number |
| MAC | the seal on a message |
| HSM | the safe for keys |
| KCV | a tiny fingerprint to compare two keys |
| TLS | the secret language used on networks |
| Certificate | an ID card for a machine |
| Feature | one number describing a payment for the AI |
| Supervised | learns from examples that have the answer written on them |
| Unsupervised | learns what normal looks like, with no answers given |
| False positive | an honest payment refused by mistake |
| IDS | the system that watches for break-in attempts |
| SOC | the room, or the team, that watches the alarms |
| Playbook | a written instruction: "when this happens, do that" |
| Fail closed | when something breaks, the answer is no |
| Response code | box 39 of the answer: 00 yes, 59 suspected fraud, 55 wrong PIN, 63 security problem, 94 duplicate |
