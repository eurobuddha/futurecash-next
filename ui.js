/**
 * Future Cash — page controller (loaded after guardian.js, which provides the callback API).
 * The PAGE runs the KeyUses audit (HTTP via MDS.net.GET) and writes the at-risk address set to
 * keypair (setAtRiskAddrs) for the background service; it also renders the guardian dashboard and
 * drives the Lock (create) form. All chain WRITES for collect/sweep happen in the service.
 */
var AUDIT_API = "https://eurobuddha.com/keyaudit";
var REUSE_API = "https://eurobuddha.com/reuse";
var APR_STORE = "https://eurobuddha.com/pandadapps.json"; // where AnyPhraseRecovery lives (hand-off)

var LAST_AUDIT = null;   // {atRisk:[], rows:[], anyRisk, maxReuse, tip}
var TIP = 0;

function $(id) { return document.getElementById(id); }
function esc(s) { return String(s == null ? "" : s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;"); }
function shortA(s) { s = String(s || ""); return s.length > 18 ? s.slice(0, 10) + "…" + s.slice(-6) : s; }
function fmtAmt(a) { var n = Number(a); if (isNaN(n)) return String(a); return (n === Math.floor(n)) ? String(n) : n.toFixed(4).replace(/0+$/, "").replace(/\.$/, ""); }

var LAST_AUDIT_MS = 0;
var AUDIT_MIN_GAP = 90000;   // re-audit at most this often on NEWBLOCK (keeps the at-risk set fresh so
                             // the service's safe-collect gate stays valid without hammering the API)

MDS.init(function (msg) {
  if (msg.event === "inited") { boot(); }
  else if (msg.event === "NEWBLOCK") { TIP = parseInt(msg.data.txpow.header.block, 10) || TIP; refresh(); runAudit(false); }
  else if (msg.event === "NEWBALANCE") { refresh(); }
});

function boot() {
  storageSelfTest(function (ok) { if (!ok) toast("Warning: this node's keypair storage isn't persisting — settings may not save.", true); });
  MDS.cmd("block", function (b) { TIP = (b && b.response && parseInt(b.response.block, 10)) || 0; });
  setTab("guardian");
  refresh();
  runAudit(true);           // audit on launch, as the user asked
  setInterval(refresh, 8000);
}

/* ---------- Tabs ---------- */
function setTab(t) {
  var tabs = ["guardian", "lock", "activity"];
  for (var i = 0; i < tabs.length; i++) {
    var on = tabs[i] === t;
    var v = $("view-" + tabs[i]); if (v) v.classList.toggle("hidden", !on);
    var b = $("tab-" + tabs[i]); if (b) b.classList.toggle("active", on);
  }
  if (t === "activity") refresh();
}

/* ---------- Audit (page-side; writes at-risk set + freshness for the service) ----------
 * audit_ok=1 is set ONLY when BOTH /keyaudit AND /reuse returned usable data. On any failure we
 * set audit_ok=0 so the service will NOT bare-collect against an untrusted/partial verdict (it
 * either sweeps as a fail-safe, if rescue is configured, or waits). */
function runAudit(force) {
  if (!force && LAST_AUDIT_MS && (Date.now() - LAST_AUDIT_MS < AUDIT_MIN_GAP)) return;
  LAST_AUDIT_MS = Date.now();
  var el = $("auditStatus"); if (el) { el.className = "audit-status show"; el.textContent = "Auditing your 64 keys…"; }
  MDS.cmd("keys action:list", function (res) {
    if (!res || !res.status || !res.response || !res.response.keys) {
      cfgSet("audit_ok", "0", function () {});
      if (el) { el.className = "audit-status show err"; el.textContent = "Couldn't read your keys (keys action:list) — this dapp must run on your own node."; }
      return;
    }
    var localKeys = res.response.keys; // [{publickey, uses, ...}]
    var pubs = localKeys.map(function (k) { return k.publickey; }).join(",");
    MDS.net.GET(AUDIT_API + "?keys=" + encodeURIComponent(pubs), function (ar) {
      var data = parseNet(ar);
      if (!data || !data.keys) {
        cfgSet("audit_ok", "0", function () {});
        if (el) { el.className = "audit-status show err"; el.textContent = "Couldn't reach the audit service. Auto-collect of safe stakes is paused until it succeeds; your funds are untouched."; }
        return;
      }
      var keyRows = data.keys;
      var addrs = keyRows.filter(function (k) { return k.address; }).map(function (k) { return k.address; }).join(",");
      MDS.net.GET(REUSE_API + "?addrs=" + encodeURIComponent(addrs), function (rr) {
        var rd = parseNet(rr), reuseByAddr = {};
        var full = !!(rd && rd.results);   // reuse DB also answered => a complete, trustworthy audit
        if (full) rd.results.forEach(function (r) { if (r.address) reuseByAddr[String(r.address).toUpperCase()] = r; });
        classifyAndStore(localKeys, keyRows, reuseByAddr, data.archive_tip, full);
      });
    });
  });
}
function parseNet(res) {
  if (!res) return null;
  var b = res.response;
  if (typeof b === "string") { try { b = JSON.parse(b); } catch (e) { return null; } }
  return b || null;
}

function classifyAndStore(localKeys, keyRows, reuseByAddr, archiveTip, full) {
  var byPk = {};
  keyRows.forEach(function (u) { if (u && u.publickey) byPk[String(u.publickey).toUpperCase()] = u; });
  var atRiskAddrs = [], rows = [], anyRisk = false, maxReuse = 0;
  localKeys.forEach(function (k, i) {
    var local = Number(k.uses) || 0;
    var u = byPk[String(k.publickey).toUpperCase()] || {};
    var sigs = Number(u.spend_blocks || 0);
    var rinfo = u.address ? reuseByAddr[String(u.address).toUpperCase()] : null;
    var reused = !!(rinfo && rinfo.reused);
    var reuseCount = rinfo ? (Number(rinfo.reuse_count) || 0) : 0;
    var countRisk = sigs > local;                    // chain proves more sigs than the node counter
    var risk = reused || countRisk;
    if (risk) {
      anyRisk = true;
      if (u.address) atRiskAddrs.push(u.address);    // store BOTH forms so a hex OR Mx payout matches
      if (u.miniaddress) atRiskAddrs.push(u.miniaddress);
    }
    if (reuseCount > maxReuse) maxReuse = reuseCount;
    rows.push({ i: i + 1, addr: u.miniaddress || u.address || "(n/a)", local: local, sigs: sigs, risk: risk, reused: reused, reuseCount: reuseCount });
  });
  LAST_AUDIT = { atRisk: atRiskAddrs, rows: rows, anyRisk: anyRisk, maxReuse: maxReuse, archiveTip: archiveTip, full: full };
  // Hand the at-risk set to the background service (so it knows which payouts to sweep), then mark
  // the audit's success + freshness. audit_ok=1 ONLY on a COMPLETE audit (both APIs) — a partial one
  // can under-report reuse, so it must not license bare-collecting a "safe" coin.
  setAtRiskAddrs(atRiskAddrs, function () {
    cfgSet("audit_ok", full ? "1" : "0", function () {
      cfgSet("audit_at", "" + Date.now(), function () {
        cfgSet("audit_archive_tip", "" + (archiveTip || 0), function () { renderAudit(); renderHarden(); refresh(); });
      });
    });
  });
}

function renderAudit() {
  var el = $("auditStatus");
  if (!LAST_AUDIT) { if (el) { el.className = "audit-status"; } return; }
  if (el) {
    if (LAST_AUDIT.anyRisk) {
      var sev = LAST_AUDIT.maxReuse > 3 ? "err" : "warn";
      el.className = "audit-status show " + sev;
      el.textContent = "⚠ Key-reuse risk detected" + (LAST_AUDIT.maxReuse ? " (reused ×" + LAST_AUDIT.maxReuse + ")" : "") + ". At-risk stakes must be swept to a safe wallet.";
    } else if (!LAST_AUDIT.full) {
      // Partial audit (reuse DB unreachable): we can't fully clear you, so auto-collect of "safe"
      // stakes stays paused — but the at-risk sweep still runs on whatever risk we did see.
      el.className = "audit-status show warn";
      el.textContent = "Audit incomplete (reuse database unreachable). Safe auto-collect is paused until a full audit succeeds; at-risk rescue is unaffected.";
    } else {
      el.className = "audit-status show ok";
      el.textContent = "✓ No key-reuse risk. Your matured stakes can be collected safely.";
    }
  }
  // key table
  var box = $("keyTable");
  if (box && LAST_AUDIT.rows) {
    var h = '<table class="keys"><tr><th>#</th><th>Address</th><th>Node uses</th><th>On-chain</th><th>Status</th></tr>';
    LAST_AUDIT.rows.forEach(function (r) {
      var cls = r.reused ? (r.reuseCount > 3 ? "risk" : "warn") : (r.risk ? "warn" : "");
      var chip = r.reused ? ("RE-USED ×" + r.reuseCount) : (r.risk ? "AT RISK" : "ok");
      h += '<tr class="' + cls + '"><td>' + r.i + '</td><td class="mono">' + esc(shortA(r.addr)) + '</td><td>' + r.local + '</td><td>' + r.sigs + '</td><td>' + chip + '</td></tr>';
    });
    h += '</table>';
    box.innerHTML = h;
  }
}

/* ---------- Harden: retire reused addresses ---------- */
function renderHarden() {
  var panel = $("hardenPanel"); if (!panel) return;
  if (!LAST_AUDIT || !LAST_AUDIT.anyRisk || typeof listReusedDefaults !== "function") { panel.classList.add("hidden"); return; }
  listReusedDefaults(function (list) {
    if (!list.length) { panel.classList.add("hidden"); return; }
    var actives = list.filter(function (x) { return x.isDefault; });
    var retired = list.filter(function (x) { return !x.isDefault; });
    panel.classList.remove("hidden");
    var h = '<h3>Harden — retire reused addresses</h3>';
    h += '<p class="dim">These reused (forgeable) addresses of yours are still in the node\'s change rotation, so fresh change keeps landing on them. Retiring one drops it from that rotation for good — kept watch-only, moves no funds.</p>';
    var readyCount = 0;
    actives.forEach(function (x) {
      var empty = (x.coins === 0);
      if (empty) readyCount++;
      h += '<div class="retire-row"><div class="retire-a"><div class="mono">' + esc(shortA(x.mx || x.addr)) + '</div>'
        + (empty ? '<div class="dim2">empty · ready to retire</div>' : '<div class="warn-text">holds ' + x.coins + ' coin(s) — sweep to safety first</div>')
        + '</div>'
        + (empty ? '<button class="btn danger sm" onclick="retireOne(\'' + esc(x.addr) + '\')">Retire</button>' : '<span class="pill warn">sweep first</span>')
        + '</div>';
    });
    if (!actives.length) h += '<div class="inline-msg ok">All your reused addresses are already retired from the change rotation. ✓</div>';
    if (retired.length) h += '<div class="dim2" style="margin-top:8px">✓ ' + retired.length + ' already retired (no longer a change address).</div>';
    if (readyCount > 1) h += '<button class="btn danger" style="margin-top:12px" onclick="retireAll()">Retire all ' + readyCount + ' empty</button>';
    h += '<p class="fineprint">Retiring survives node restarts but NOT a full reinstall-from-seed (these addresses derive from your seed and would return as defaults) — re-run this after any reseed. Tip: restart your node afterwards to top the change pool back up with fresh addresses.</p>';
    panel.innerHTML = h;
  });
}
function retireOne(addr) {
  if (!confirm("Retire this reused address? It will be dropped from your node's change rotation and kept watch-only. No funds move.")) return;
  retireAddress(addr, function (r) {
    if (r.ok) toast("Address retired — change will never land there again.");
    else toast(r.error, true);
    renderHarden();
  });
}
function retireAll() {
  if (!confirm("Retire ALL empty reused addresses from the change rotation? No funds move.")) return;
  listReusedDefaults(function (list) {
    var todo = list.filter(function (x) { return x.isDefault && x.coins === 0; });
    var i = 0, done = 0, failed = 0;
    (function nextOne() {
      if (i >= todo.length) { toast("Retired " + done + " address(es)" + (failed ? " · " + failed + " skipped" : "") + "."); renderHarden(); return; }
      var a = todo[i]; i++;
      retireAddress(a.addr, function (r) {
        if (r && r.ok) { done++; nextOne(); return; }
        failed++;
        // Stop the batch on a blocking condition (READ mode, pool floor) so we don't queue a pile of
        // pending actions or repeat a guaranteed failure; surface why.
        if (r && r.error && /READ mode|Pending|Keep at least|pool/i.test(r.error)) { toast(r.error, true); renderHarden(); return; }
        nextOne();
      });
    })();
  });
}

/* ---------- Dashboard ---------- */
function refresh() {
  if (typeof getSnapshot !== "function") return;
  getSnapshot(function (s) { renderDash(s); renderLog(s); });
}

function renderDash(s) {
  var c = s.counts || {};
  var safeN = c.readySafeN || 0, safeA = c.readySafeA || 0, riskN = c.readyRiskN || 0, riskA = c.readyRiskA || 0;
  var body = $("dashBody"); if (!body) return;
  var mode = s.mode === "READ" ? '<span class="pill warn">READ mode — grant WRITE in MiniHub to act</span>' : '';
  var locked = (c.vaultLocked) ? '<span class="pill warn">🔒 vault locked — unlock to sweep</span>' : '';
  var audited = s.auditAt ? ("audited " + timeAgo(s.auditAt)) : "not audited yet";

  var auditClean = !!(LAST_AUDIT && LAST_AUDIT.full && !LAST_AUDIT.anyRisk);
  var html = '';
  // Safe ready card. Bare-collect is only offered on a fresh, complete, clean audit — otherwise the
  // service won't act on it (auditFresh gate), so we must not present a button that does nothing.
  var safeAction = '';
  if (safeN) {
    if (s.autoCollectSafe) safeAction = '<span class="pill ok">auto-collecting</span> <button class="btn ghost" onclick="toggleSafe(false)">Stop</button>';
    else if (auditClean) safeAction = '<button class="btn ok" onclick="toggleSafe(true)">Collect ' + fmtAmt(safeA) + ' MINIMA safely</button>';
    else safeAction = '<span class="pill warn">run a full audit to enable safe collect</span>';
  }
  html += card("safe", "Ready to collect — SAFE",
    (safeN ? (fmtAmt(safeA) + " MINIMA in " + safeN + " matured stake" + (safeN === 1 ? "" : "s") + " on clean addresses.") : "No safe matured stakes right now."),
    safeAction);

  // At-risk ready card
  var riskDetail = riskN
    ? (fmtAmt(riskA) + " MINIMA in " + riskN + " matured stake" + (riskN === 1 ? "" : "s") + " paying out to REUSED (forgeable) addresses. Rescue them to a safe wallet before they can be taken.")
    : (LAST_AUDIT && LAST_AUDIT.anyRisk ? "No matured at-risk stakes yet — the guardian will act the moment one matures." : "No at-risk stakes detected.");
  var riskAction = '';
  if (riskN || (LAST_AUDIT && LAST_AUDIT.anyRisk)) {
    if (s.rescueEnabled) {
      riskAction = '<span class="pill ok">rescue ON → safe ' + esc(shortA(s.safe)) + '</span> <button class="btn ghost" onclick="disableRescue()">Stop</button>';
    } else {
      riskAction = '<button class="btn danger" onclick="openChooser()">Rescue at-risk stakes…</button>';
    }
  }
  html += card(riskN ? "risk" : "", "At-risk stakes", riskDetail, riskAction);

  // Status line
  var moving = (c.collecting || 0) + (c.sweeping || 0);
  var statusBits = [];
  if (c.watching) statusBits.push(c.watching + " watching");
  if (moving) statusBits.push(moving + " in flight");
  if (c.swept) statusBits.push(c.swept + " secured");
  if (c.collectedSafe) statusBits.push(c.collectedSafe + " collected");
  if (c.taken) statusBits.push('<span class="danger-text">' + c.taken + " TAKEN — check now</span>");
  html += '<div class="statusline">' + (statusBits.join(" · ") || "idle") + '<br><span class="dim">' + esc(audited) + (s.lastTip ? " · block " + s.lastTip : "") + " " + mode + " " + locked + '</span></div>';

  body.innerHTML = html;
}
function card(kind, title, detail, action) {
  return '<div class="fcard ' + (kind || "") + '"><div class="fcard-t">' + esc(title) + '</div><div class="fcard-d">' + detail + '</div>' + (action ? '<div class="fcard-a">' + action + '</div>' : '') + '</div>';
}
function timeAgo(ms) {
  var d = Date.now() - Number(ms); if (isNaN(d) || d < 0) return "just now";
  var m = Math.floor(d / 60000); if (m < 1) return "just now"; if (m < 60) return m + "m ago";
  var h = Math.floor(m / 60); return h + "h ago";
}

/* ---------- Actions ---------- */
function toggleSafe(on) {
  setAutoCollectSafe(on, function () { toast(on ? "Collecting your safe matured stakes…" : "Stopped auto-collect."); refresh(); });
}
function disableRescue() { setRescueEnabled(false, function () { toast("At-risk rescue stopped."); refresh(); }); }

function openChooser() { $("chooser").classList.remove("hidden"); }
function closeChooser() { $("chooser").classList.add("hidden"); }

function chooseFlowA() {
  closeChooser();
  $("flowA").classList.remove("hidden");
  $("flowB").classList.add("hidden");
}
function chooseFlowB() {
  closeChooser();
  $("flowB").classList.remove("hidden");
  $("flowA").classList.add("hidden");
}
function saveSafeAndEnable() {
  var addr = $("safeInput").value.trim();
  var msg = $("flowAmsg");
  setSafeAddress(addr, function (r) {
    if (!r.ok) { msg.className = "inline-msg err"; msg.textContent = r.error; return; }
    setRescueEnabled(true, function (r2) {
      if (!r2.ok) { msg.className = "inline-msg err"; msg.textContent = r2.error; return; }
      msg.className = "inline-msg ok"; msg.textContent = "Rescue is ON. The guardian will collect + sweep every at-risk stake to your safe wallet.";
      $("flowA").classList.add("hidden");
      refresh();
    });
  });
}

/* ---------- Lock (create FutureCash) ---------- */
function updateLockPreview() {
  var blocks = parseInt($("lockBlocks").value, 10) || 0;
  var mins = Math.round(blocks * 50 / 60);
  var when = mins < 90 ? (mins + " min") : (mins < 1440 ? Math.round(mins / 60) + " h" : Math.round(mins / 1440) + " days");
  $("lockPreview").textContent = blocks > 0 ? ("Unlocks in ~" + when + " (block " + (TIP + blocks) + ")") : "";
}
function toggleRecipient() {
  var to = $("lockTo").value;
  $("recipientRow").classList.toggle("hidden", to !== "someone");
}
function doLock() {
  var amount = $("lockAmount").value.trim();
  var blocks = parseInt($("lockBlocks").value, 10);
  var to = $("lockTo").value;
  var msg = $("lockMsg");
  msg.className = "inline-msg"; msg.textContent = "";
  if (!(Number(amount) > 0)) { msg.className = "inline-msg err"; msg.textContent = "Enter a positive amount."; return; }
  if (!(blocks > 0)) { msg.className = "inline-msg err"; msg.textContent = "Enter a lock duration in blocks."; return; }
  function withPayout(hex) {
    createFutureCash(amount, "0x00", blocks, hex, function (r) {
      if (r.ok) { msg.className = "inline-msg ok"; msg.textContent = "Locked " + amount + " MINIMA until block " + r.matBlock + "."; $("lockAmount").value = ""; refresh(); }
      else { msg.className = "inline-msg err"; msg.textContent = r.error; }
    });
  }
  if (to === "someone") {
    var mx = $("lockRecipient").value.trim();
    if (!/^M[xX]/.test(mx)) { msg.className = "inline-msg err"; msg.textContent = "Enter the recipient's Mx address."; return; }
    MDS.cmd("checkaddress address:" + mx, function (r) {
      var hex = r && r.response && (r.response["0xaddress"] || r.response.address);
      if (!hex) { msg.className = "inline-msg err"; msg.textContent = "Couldn't resolve that recipient address."; return; }
      withPayout(hex);
    });
  } else {
    MDS.cmd("getaddress", function (r) {
      var hex = r && r.response && r.response.address;
      if (!hex) { msg.className = "inline-msg err"; msg.textContent = "Couldn't get a payout address."; return; }
      withPayout(hex);
    });
  }
}

/* ---------- Activity ---------- */
function renderLog(s) {
  var box = $("logBox"); if (!box) return;
  var lg = s.log || [];
  if (!lg.length) { box.innerHTML = '<div class="dim">No activity yet.</div>'; return; }
  var h = "";
  for (var i = 0; i < lg.length; i++) {
    var e = lg[i], cls = e.level === "error" ? "err" : e.level === "warn" ? "warn" : "";
    h += '<div class="logrow ' + cls + '"><span class="logt">' + esc(new Date(e.ts).toLocaleTimeString()) + '</span> ' + esc(e.msg) + '</div>';
  }
  box.innerHTML = h;
}
function doReset() {
  if (!confirm("Reset history? Clears completed records and counts (keeps in-flight rescues + your safe address). Moves no funds.")) return;
  clearAllState(function () { toast("History reset."); refresh(); });
}

/* ---------- toast ---------- */
var toastT = null;
function toast(m, isErr) {
  var el = $("toast"); if (!el) return;
  el.textContent = m; el.className = "toast show" + (isErr ? " err" : "");
  if (toastT) clearTimeout(toastT);
  toastT = setTimeout(function () { el.className = "toast"; }, 4200);
}
