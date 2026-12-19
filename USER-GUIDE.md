# Future Cash — User Guide

**Send money to the future.** Lock up MINIMA so it can only be spent after a date you choose — for yourself (savings you can't touch early) or for someone else (a gift that unlocks on their birthday). Future Cash does the locking, watches the clock, and collects the money safely when the time comes.

---

## The 30-second version

1. **Install Future Cash** and switch it to **WRITE** in MiniHub (it will remind you if you forget).
2. Open the **Stakes** tab, type an amount, pick an unlock date, press **Lock it**.
3. That's it. When the date arrives, the **Guardian** collects the money for you, safely.

Everything else in this guide is detail. If you only do the three steps above, Future Cash works.

---

## Why there's a "Guardian" (the simple explanation)

Minima wallets sign with **one-time keys**. Each key is meant to be used **once** — like a stamp that fades every time you press it. Use the same key twice and it becomes weaker; use it many times and, in theory, someone could copy your stamp.

Most wallets quietly reuse keys and nobody notices. Future Cash doesn't leave that to chance:

- Before touching your money, it **checks all your keys** (the audit).
- Money unlocking onto a **fresh, never-reused address** is simply collected. Nothing to worry about.
- Money unlocking onto a **reused address** is treated as urgent: the Guardian collects it and **immediately moves it to a safe wallet**, before anyone could take advantage.

You don't need to understand the cryptography. Just know: **green means relax, red means move your funds now, and the guide below tells you the few things only you can do** (like choosing where rescued money should go).

> **Your money can never be stolen at collection time.** The lock is enforced by the blockchain itself: collected coins can *only* go to the address you chose when you locked them. The Guardian's job is what happens *after* they land.

---

## First time you open Future Cash

1. **The audit runs by itself.** You'll see "Auditing your 64 keys…" and then one of:
   - ✓ **"No key-reuse risk"** (green) — perfect, nothing to do.
     Signing many times is normal: every signature takes a fresh one-time leaf. If some of your addresses have signed since before the witness archive begins (block 1,169,000, Nov 2024), the green banner adds a note: that older history can't be checked. Act on it only if this seed was ever run on two devices at once, restored with too low a keyuses, or rolled back.
   - ⛔ **"Key re-use detected — move these funds now"** (red) — one re-use is enough to forge: the earlier signatures are public in block-explorer archives, and on 16 Dec 2026 a matured FutureCash stake was stolen one block after payout from an address re-used just once. The Guardian rescues your stakes; move everything else on those addresses to a brand-new seed. Jump to [If you see a key-reuse warning](#if-you-see-a-key-reuse-warning).
   - **"Couldn't reach the audit service"** — the checking service didn't answer. Future Cash retries by itself, and **your previous result stays in force**, so collecting normally carries on. It only pauses if there was no earlier audit to fall back on, if one of your keys has signed again since that audit, or after 24 hours without a successful one.
2. **If you see a big orange banner saying "READ mode — Future Cash cannot work like this":** open **MiniHub**, find **Future Cash**, and switch it to **WRITE**. Future Cash runs as a background daemon that auto-collects your stakes the moment they mature — in READ mode every action gets stuck as a "pending request", and approving those by hand will not work, because the daemon must act unattended. WRITE is required; it's a Minima safety rule that only you can grant. Prefer a fully manual app with no background daemon? [Download classic Future Cash 2.7.1](https://eurobuddha.com/store/dapps/futurecash-2.7.1.mds.zip) (no key-reuse protection).
3. Only your **public** keys are ever sent to the audit service. Public keys are safe to share — they can't be used to take your money.

---

## Locking a payment (Stakes tab)

1. Enter the **amount** of MINIMA.
2. Choose when it **unlocks**:
   - **Date & time** — use the quick buttons (+1 hour / day / week / month) or pick your own. The preview shows the estimated unlock time.
   - **Blocks** — for the technically minded (one block ≈ 50 seconds).
3. Choose who it **pays out to**:
   - **Me** — the app automatically uses a *fresh, safe* address on your node. Recommended.
   - **Someone else** — paste their Mx… address. Tell them to install Future Cash too, so their Guardian collects it when it matures.
4. Press **Lock it**.

Your stake now appears under **Pending** with a countdown. When it matures it moves to **Matured**, and the Guardian takes over.

**Once locked, nobody — not even you — can unlock it early.** That's the point. Double-check the amount and date before pressing the button.

---

## What happens when a stake matures (usually: nothing you need to do)

The Guardian runs in the background whenever your node is on, even with the app closed. On every new block it checks your stakes:

- **Safe stake** (pays out to a clean address) → collected automatically, as long as your key audit is still good. An audit under 30 minutes old counts straight away; an older one is **re-confirmed on your own node** by re-reading your key counters — no internet required — so collecting keeps working even when the audit service is down. You'll see it in the **"Ready to collect — SAFE"** card and in the Activity log. Prefer to do it yourself? Every safe matured stake also has its own **Collect now** button on the Stakes tab, and the Guardian tab has **Collect all now**.
- **At-risk stake** (pays out to a reused address) → the Guardian collects it and **immediately sweeps it onward to your safe wallet**, then verifies it actually arrived. For this it needs three things from you, one time only:
  1. **Rescue turned on** (the app walks you through this),
  2. **A safe destination** chosen (see next section),
  3. **Your vault unlocked** (if you use a vault password, the Guardian can't sign while it's locked — you'll see "🔒 vault locked").

If it can't act — READ mode, locked vault, an audit it can no longer stand behind, or a safe destination that's been flagged reused — it **waits and tells you why** rather than doing something unsafe. Nothing is ever lost by waiting: matured coins stay locked to your payout address until collected.

---

## If you see a key-reuse warning

The orange **"Rescue your at-risk stakes"** panel offers two paths:

- **Quick sweep** (the usual choice) — each matured at-risk stake is collected and immediately moved to a safe place. You pick where:
  - **"Fresh clean address on THIS node"** — easiest, best if you only have one device. Funds stay on your node, on a brand-new unused address.
  - **An external wallet** — paste an Mx… address from a *different* node/seed if you have one. Strongest option.
- **Full seed migration** — one re-use is enough to forge, and the Guardian only moves FutureCash stakes, so any other funds on a re-used address must go to a brand-new seed now; if several addresses are re-used, treat the whole seed as compromised. The app hands you off to the **AnyPhraseRecovery** MiniDapp with step-by-step instructions to move *everything* to a clean wallet.

**Your destination gets checked too.** When you paste an external safe address, Future Cash looks it up in the known-reuse database before accepting it, and refuses it outright if that address has already signed — sweeping rescued money onto another exposed key would defeat the whole point. It also **re-checks on every audit**, because an address that's clean today can be flagged later. If your saved destination ever gets flagged, you'll see a loud warning and rescue of *new* stakes pauses until you set a fresh one. (Coins already sitting on an exposed address still get swept — leaving them there would be worse.)

If the reuse database can't be reached when you set the address, Future Cash accepts it anyway rather than blocking you, and tells you it's unverified — it will check again on the next audit.

After a rescue, the Guardian confirms every coin arrived. In the extremely unlikely case a coin was spent but never arrived, you'll get a loud **"TAKEN"** alert in the Activity log and a notification — that's the one alarm that means "someone exploited a reused key; check your node and consider full seed migration."

### The "Harden" panel

If the audit finds reused addresses, a **Harden** panel appears. Your node keeps a rotation of "change" addresses, and if a reused one is still in that rotation, fresh money keeps landing on it — like re-locking a broken lock. For each reused address the panel offers:

- **Sweep** — move any coins sitting on it to a fresh clean address (one click, coins stay on your node).
- **Retire** — once empty, drop it from the rotation for good so it's never used again. No funds move.

Do the sweeps, then **Retire all**, then restart your node to top up the rotation with fresh addresses. Two minutes, done. (If you ever reinstall your node from seed, run Harden again — retirements don't survive a reseed.)

---

## The four tabs at a glance

| Tab | What it's for |
|---|---|
| **Guardian** | Health check. Audit result, what's ready to collect, rescue setup, Harden panel. Green = relax. |
| **Stakes** | Your money. See pending/matured stakes, collect matured ones, lock new payments. |
| **Activity** | The diary. Every action the Guardian took, with times. "Reset history" clears the log only — it never touches your coins. |
| **Help** | The short version of this guide, always in your pocket. |

---

## Questions people actually ask

**Do I need to keep the app open?**
No. The Guardian runs with your node. Opening the app occasionally is still worth it — that's when the key audit refreshes against the chain — but if you don't, collecting doesn't stop: the last audit is re-confirmed locally against your node's own key counters.

**My stake matured but nothing happened. Why?**
In order of likelihood: ① the app is in **READ mode** (fix in MiniHub — pending approvals don't work), ② the audit isn't fresh *and* a key has signed since it ran — open the app or press **Re-audit**, ③ for at-risk stakes: rescue isn't set up or your **vault is locked**, ④ your safe destination has been flagged **REUSED** — set a fresh one, ⑤ auto-collect is switched off — press **Collect now** on the stake itself, or **Collect all now** on the Guardian tab. The Guardian card always tells you which one it's waiting on.

**Can I cancel a lock or get the money early?**
No. Locks are enforced by the blockchain and cannot be undone by anyone. That's the feature.

**Someone locked money for me. What do I do?**
Install Future Cash on your node and switch it to WRITE. Your Guardian will spot the stake and collect it when it matures.

**What does the audit send over the internet?**
Only your **public** keys and addresses — never anything secret. Safe to share by design.

**What do the statuses in the key table mean?**
**RE-USED ×N** (red): the witness archive saw one of that key's one-time leaves sign more than one transaction; N is the worst leaf's count. Any N is enough to forge, so everything landing there is at-risk. **AT RISK** (red): the chain shows more signatures than your node's counter. **USED ×N**: signed in N blocks with no re-use found — normal use. **USED 1** / **UNUSED**: normal.

**Does "Reset history" delete my stakes?**
No. It only clears the Activity log and status display. Your coins and locks live on the blockchain, untouched.

---

*Future Cash by eurobuddha · runs entirely on your own Minima node · v3.2.3*
