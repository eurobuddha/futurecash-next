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
// Escapes quotes too, because several call sites interpolate into ATTRIBUTES (data-filter="…"), where
// &,<,> alone are not enough. Every value reaching those today is node-derived and hex-shaped, so this
// is prevention, not a fix — but audit-service strings do reach renderAudit, and the next person to
// add a field shouldn't have to know which sink is which.
function esc(s) { return String(s == null ? "" : s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;"); }
function escJs(s) { return String(s == null ? "" : s).replace(/\\/g, "\\\\").replace(/'/g, "\\'"); }
function shortA(s) { s = String(s || ""); return s.length > 18 ? s.slice(0, 10) + "…" + s.slice(-6) : s; }
function fmtAmt(a) { var n = Number(a); if (isNaN(n)) return String(a); return (n === Math.floor(n)) ? String(n) : n.toFixed(4).replace(/0+$/, "").replace(/\.$/, ""); }
function maturesInText(block, tip) {
  var blocks = Math.max(0, (block || 0) - (tip || 0)), mins = Math.round(blocks * 50 / 60);
  var when = mins < 90 ? mins + " min" : mins < 1440 ? Math.round(mins / 60) + " h" : Math.round(mins / 1440) + " days";
  return "in ~" + when + " (block " + block + ")";
}

/* ---------- Audit scheduling ----------
 * Until 3.1.21 this re-audited on every NEWBLOCK behind a 90s floor. Blocks are ~50s, so every open
 * app hit BOTH endpoints every ~90-100s — while the only consumer, the guardian's safe-collect gate,
 * needs a verdict no older than AUDIT_FRESH_MS (30 min). That was ~20x more traffic than the gate
 * required, from every open app, and is the most likely cause of the audit-service timeouts users
 * reported. We now refresh on a clock instead: once the verdict is nearing expiry, on launch when it
 * is already stale, and whenever the user presses Re-audit. */
var AUDIT_REFRESH_MS = 20 * 60000;  // refresh once the current verdict is this old (gate expires at 30)
var AUDIT_FAIL_GAP   =  5 * 60000;  // ...but after a failure, retry sooner than a full refresh cycle
var AUDIT_NEXT_MS    = 0;           // epoch ms before which a non-forced runAudit() is a no-op
var AUDIT_IN_FLIGHT  = false;       // guards re-entry: a stalled request must not let a second pile up
var AUDIT_START_MS   = 0;           // ...but see AUDIT_STUCK_MS — the guard must not become permanent
var AUDIT_STUCK_MS   = 3 * 60000;   // an audit in flight longer than this is presumed dead, not running
var AUDIT_TRIES      = 3;           // attempts per request before giving up
var AUDIT_BACKOFF    = [2000, 8000, 30000];
var AUDIT_TIMEOUT_MS = 20000;       // abandon a stalled GET — see netGetRetry
var AUDIT_DEADLINE_MS = 90000;      // ...and abandon the whole AUDIT after this, however many
                                    // requests are left. Per-request timeouts alone don't bound the
                                    // total: 3 tries plus the chunked fallback could otherwise run
                                    // for minutes and outlive AUDIT_STUCK_MS, letting a second audit
                                    // start on top of the first. Must stay well under AUDIT_STUCK_MS.
var AUDIT_CHUNK      = 16;          // fallback batch size when the whole-set query fails

MDS.init(function (msg) {
  if (msg.event === "inited") { boot(); }
  else if (msg.event === "NEWBLOCK") { try { TIP = parseInt(msg.data.txpow.header.block, 10) || TIP; } catch (e) {} refresh(); runAudit(false); if (typeof renderStakes === "function") renderStakes(false); }
  else if (msg.event === "NEWBALANCE") { refresh(); if (typeof renderStakes === "function") renderStakes(false); }
});

function boot() {
  storageSelfTest(function (ok) { if (!ok) toast("Warning: this node's keypair storage isn't persisting — settings may not save.", true); });
  MDS.cmd("block", function (b) { TIP = (b && b.response && parseInt(b.response.block, 10)) || 0; });
  setTab("guardian");
  // Re-assert the contract script on every page load too, so simply opening the app repairs a node
  // whose script went missing. Never swallow the result: a repair that fails silently is the same
  // class of bug as the missing script itself.
  registerFcScript(function (addr) {
    if (!addr) logMsg("warn", "Couldn't confirm the FutureCash contract script on this node — collecting a matured stake may fail. Reopen the app, or check the node is reachable.", function () {});
  });
  refresh();
  // Show the stored verdict first, then audit only if it is actually due. Forcing a fresh audit on
  // every launch (as 3.1.x did) meant a user who opens the app ten times an hour made ten full
  // round trips for a verdict that was still valid — load the audit service does not need.
  restoreAudit(function () { runAudit(false); });
  renderRecover();          // surface any coins stuck on retired addresses
  var lw = $("lockWhen"); if (lw) lw.min = toLocalInput(new Date());
  updateLockPreview();
  setInterval(refresh, 8000);
  setInterval(renderRecover, 180000);   // stuck coins don't appear on their own — a 30s poll bought nothing
}

/* ---------- Recover coins stuck on retired addresses ---------- */
// Cheap pre-check before the expensive one. listRetiredWithCoins costs `keys action:list` + `scripts`
// + one `coins address:` PER retired address, and on a hardened node that is dozens of node commands
// every poll to render a banner that is empty in the normal case. retiredAddrs is the first two of
// those commands and answers "is there anything to look at at all?" — the same short-circuit
// detectStrandedForSweep already uses.
function renderRecover() {
  var el = $("recoverBanner"); if (!el || typeof listRetiredWithCoins !== "function") return;
  retiredAddrs(function (cands) {
    if (!cands || !cands.length) { el.className = "hidden"; el.innerHTML = ""; return; }
    renderRecoverFull(el);
  });
}
function renderRecoverFull(el) {
  listRetiredWithCoins(function (list) {
    var total = 0; (list || []).forEach(function (x) { total += x.coins; });
    if (!total) { el.className = "hidden"; el.innerHTML = ""; return; }
    el.className = "recover-banner";
    var addrs = (list || []).map(function (x) { return esc(shortA(x.addr)) + " · " + x.coins + " coin" + (x.coins === 1 ? "" : "s"); }).join("<br>");
    el.innerHTML = '<div class="rb-t">⚠ ' + total + ' coin' + (total === 1 ? "" : "s") + ' stuck on retired addresses</div>'
      + '<div class="rb-d">Retiring nulled those addresses’ keys, so normal sends can’t spend them (this also blocks other apps from sending). Recover moves them to your clean address using each address’s real key.</div>'
      + '<pre class="rb-addrs">' + addrs + '</pre>'
      + '<button class="btn danger" style="margin-top:10px" onclick="doRecover()">Recover ' + total + ' coin' + (total === 1 ? "" : "s") + '</button>';
  });
}
function doRecover() {
  if (!confirm("Recover all coins stuck on retired addresses to your clean same-node address?\n\nSigns with each address's real key. No coins leave your node.")) return;
  toast("Recovering stuck coins…");
  recoverRetiredCoins(function (r) {
    if (r && r.ok) toast("Recovered " + (r.recovered || 0) + " coin(s) from " + (r.addresses || 0) + " address(es) to your clean address.");
    else toast((r && r.error) || "Recovery failed", true);
    renderRecover(); refresh();
  });
}

/* ---------- Tabs ---------- */
function setTab(t) {
  var tabs = ["guardian", "lock", "activity", "help"];
  for (var i = 0; i < tabs.length; i++) {
    var on = tabs[i] === t;
    var v = $("view-" + tabs[i]); if (v) v.classList.toggle("hidden", !on);
    var b = $("tab-" + tabs[i]); if (b) b.classList.toggle("active", on);
  }
  if (t === "activity") refresh();
  if (t === "lock") { renderStakes(true); refreshPayoutInfo(); updateLockPreview(); }
}

/* ---------- Audit (page-side; writes at-risk set + freshness for the service) ----------
 * ALL HTTP lives here in the page, never in the service. MDS services call NETService.GET
 * SYNCHRONOUSLY on the service thread, and core's RPCClient.sendGETHTTPS sets a connect timeout but
 * NO read timeout — a server that accepts the connection and then stalls would block the guardian's
 * message loop, freezing collects and sweeps. The page has timers and can abandon a stalled request,
 * so the audit runs here and hands its verdict to the service through MDS.keypair.
 *
 * audit_ok=1 is set ONLY when BOTH /keyaudit AND /reuse returned usable data, so the service never
 * bare-collects against a partial verdict (a missing reuse answer can only UNDER-report risk).
 * A FAILED audit no longer clears anything — see auditFailed. */

// One GET with an abandon-guard and bounded retry. MDS.net.GET has no read timeout, so without the
// timer a stalled response hangs the callback (and the "Auditing…" message) forever. `settled`
// makes the timer and the callback mutually exclusive, so a late reply can't resurrect a request we
// already gave up on and double-call cb.
function netGetRetry(url, tries, deadline, cb) {
  var attempt = 0;
  function go() {
    attempt++;
    var settled = false;
    var timer = setTimeout(function () {
      if (settled) return;
      settled = true;
      retryOrFail("timed out");
    }, AUDIT_TIMEOUT_MS);
    try {
      MDS.net.GET(url, function (res) {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        var body = parseNet(res);
        if (body) { cb(body, null); return; }
        retryOrFail((res && res.error) ? String(res.error) : "no response");
      });
    } catch (e) {
      if (settled) return;
      settled = true; clearTimeout(timer);
      retryOrFail(errMsg(e));
    }
  }
  function retryOrFail(why) {
    if (attempt >= tries) { cb(null, why); return; }
    if (deadline && Date.now() >= deadline) { cb(null, why + " (gave up)"); return; }
    setTimeout(go, AUDIT_BACKOFF[Math.min(attempt - 1, AUDIT_BACKOFF.length - 1)]);
  }
  go();
}
// Absolute cut-off for every request belonging to the CURRENT audit.
function auditDeadline() { return (AUDIT_START_MS || Date.now()) + AUDIT_DEADLINE_MS; }

// The whole-key query is ~4.3KB of URL (64 pubkeys). That is under the usual 8KB proxy header limit
// but not by much, and we can't see the proxy in front of the service. So: try the single request
// first (cheapest for the server), and only if it fails split into chunks — an automatic workaround
// for a URL-size limit that costs extra requests only on a path that has already failed.
function fetchKeyAudit(localKeys, dests, cb) {
  var pubs = [];
  for (var i = 0; i < localKeys.length; i++) { if (localKeys[i] && localKeys[i].publickey) pubs.push(localKeys[i].publickey); }
  if (!pubs.length) { cb(null, "this node reported no keys"); return; }
  var url = AUDIT_API + "?keys=" + encodeURIComponent(pubs.join(","));
  // Ask for the reuse verdicts in the SAME response. A server that supports it answers with
  // reuse_included:true and the whole audit costs one round trip instead of two. Older deployments
  // ignore the extra parameter, and we fall back to the separate /reuse call — so this must never be
  // assumed, only detected.
  if (dests && dests.length) url += "&reuse=" + encodeURIComponent(dests.join(","));
  netGetRetry(url, AUDIT_TRIES, auditDeadline(), function (body, err) {
    if (body && body.keys) { cb(body, null); return; }
    // Only fall back to chunking for the failure the chunking EXISTS for — a URL the proxy won't take.
    // Chunking a service that is simply down spends 4 more requests × 2 tries against a dead endpoint
    // (exactly the load this release set out to shed) and then reports a generic "unreachable",
    // burying the real cause the user needs to see.
    if (!looksLikeUrlTooLong(err)) { cb(null, err || "no response"); return; }
    fetchKeyAuditChunked(pubs, function (body2, err2) { cb(body2, body2 ? null : (err2 || err)); });
  });
}
// 414 URI Too Long is the honest signal; some proxies answer an oversized request line with 400 or by
// dropping the connection before any status, so treat those as maybes too. A timeout is NOT one of
// them — that is a slow or dead server, and chunking it just multiplies the load.
function looksLikeUrlTooLong(err) {
  var s = String(err || "");
  if (/timed out/i.test(s)) return false;
  return /414|too long|too large|request.?line|header|400/i.test(s) || s === "no response";
}

// Address -> reuse verdict, from a /keyaudit response that already carries the verdicts inline.
// Key entries and destination entries have the same shape (address/miniaddress/reused/reuse_count),
// which is what lets classifyAndStore read either without caring where it came from.
function reuseMapFrom(keys, dests) {
  var m = {};
  function add(r) {
    if (!r) return;
    if (r.address) m[String(r.address).toUpperCase()] = r;
    if (r.miniaddress) m[String(r.miniaddress).toUpperCase()] = r;
  }
  var i;
  for (i = 0; i < (keys || []).length; i++) add(keys[i]);
  for (i = 0; i < (dests || []).length; i++) add(dests[i]);
  return m;
}
function fetchKeyAuditChunked(pubs, cb) {
  var out = [], tip = 0, i = 0;
  function nextChunk() {
    if (i >= pubs.length) { cb({ keys: out, archive_tip: tip }, null); return; }
    // The deadline must bound the CHUNK LOOP, not just the retries inside one chunk. netGetRetry only
    // consults it before scheduling a retry, so without this the total is (chunks × per-request
    // timeout) — fine at the 64 keys this app expects, but past AUDIT_STUCK_MS on a node with more,
    // which lets a second audit start on top of this one. That is the very thing AUDIT_DEADLINE_MS
    // was introduced to prevent, so enforce it where the loop actually advances.
    if (Date.now() >= auditDeadline()) { cb(null, "audit timed out"); return; }
    var slice = pubs.slice(i, i + AUDIT_CHUNK); i += AUDIT_CHUNK;
    netGetRetry(AUDIT_API + "?keys=" + encodeURIComponent(slice.join(",")), 2, auditDeadline(), function (body) {
      // Any failed chunk aborts the whole audit. A PARTIAL key set is not a cheaper audit — it is a
      // wrong one: the keys we didn't get back are exactly the ones whose reuse we'd be missing.
      if (!body || !body.keys) { cb(null, "audit service unreachable"); return; }
      for (var j = 0; j < body.keys.length; j++) out.push(body.keys[j]);
      if (body.archive_tip) tip = body.archive_tip;
      nextChunk();
    });
  }
  nextChunk();
}

// /reuse takes ANY Mx or 0x address, not just our own keys, so the same call that checks this node's
// addresses also checks where we SEND money (the rescue safe). Keyed by both hex and Mx so either
// form resolves. cb(map|null) — null means the reuse DB didn't answer.
function fetchReuse(addrs, deadline, cb) {
  if (!addrs.length) { cb({}); return; }
  netGetRetry(REUSE_API + "?addrs=" + encodeURIComponent(addrs.join(",")), AUDIT_TRIES, deadline, function (body) {
    if (!body || !body.results) { cb(null); return; }
    var m = {};
    for (var i = 0; i < body.results.length; i++) {
      var r = body.results[i];
      if (!r) continue;
      if (r.address) m[String(r.address).toUpperCase()] = r;
      if (r.miniaddress) m[String(r.miniaddress).toUpperCase()] = r;
    }
    cb(m);
  });
}

// Bring back the last stored verdict (and its freshness clock) so the page renders without a network
// call. Freshness must survive a page reload — otherwise every reopen looks "due" and re-audits.
function restoreAudit(cb) {
  cfgGet("audit_view", "", function (raw) {
    if (raw) { try { LAST_AUDIT = JSON.parse(raw); } catch (e) { LAST_AUDIT = null; } }
    cfgGet("audit_at", "0", function (at) {
      var t = Number(at) || 0;
      if (t) AUDIT_NEXT_MS = t + AUDIT_REFRESH_MS;
      if (LAST_AUDIT) { renderAudit(); renderHarden(); }
      cb();
    });
  });
}

function runAudit(force) {
  // The in-flight guard must never become permanent. Every path out of an audit clears it, but they
  // all hang off callbacks — if MDS.cmd itself never calls back (a wedged node), a one-way flag would
  // silently stop this app ever auditing again, which is precisely the "stuck forever" failure we're
  // fixing. So the guard expires.
  if (AUDIT_IN_FLIGHT && (Date.now() - AUDIT_START_MS) < AUDIT_STUCK_MS) return;
  if (!force && AUDIT_NEXT_MS && Date.now() < AUDIT_NEXT_MS) return;
  AUDIT_IN_FLIGHT = true;
  AUDIT_START_MS = Date.now();
  setAuditMsg("Auditing your 64 keys…", "");
  MDS.cmd("keys action:list", function (res) {
    if (!res || !res.status || !res.response || !res.response.keys) {
      auditFailed("Couldn't read your keys (keys action:list) — this dapp must run on your own node.");
      return;
    }
    var localKeys = res.response.keys; // [{publickey, uses, ...}]
    // The addresses we SEND money to go into the same request as our own keys. /reuse (and the newer
    // /keyaudit) take any address, so verifying the rescue destination costs no extra round trip.
    collectDestinations(function (dests) {
      fetchKeyAudit(localKeys, dests, function (data, err) {
        if (!data || !data.keys) {
          auditFailed("Couldn't reach the audit service" + (err ? " (" + err + ")" : "") + ".");
          return;
        }
        var keyRows = data.keys, addrs = [];
        for (var i = 0; i < keyRows.length; i++) { if (keyRows[i] && keyRows[i].address) addrs.push(keyRows[i].address); }
        // No addresses back means we have nothing to judge — which would otherwise sail through as a
        // "complete" audit that actually verified nothing at all.
        if (!addrs.length) { auditFailed("The audit service returned no usable key data."); return; }

        // One round trip: the server already answered the reuse question inline.
        if (data.reuse_included) {
          classifyAndStore(localKeys, keyRows, reuseMapFrom(keyRows, data.destinations), data.archive_tip, true, dests);
          return;
        }
        // Older server (or the chunked fallback): ask /reuse separately.
        fetchReuse(addrs.concat(dests), auditDeadline(), function (reuseByAddr) {
          var full = !!reuseByAddr;   // reuse DB answered too => a complete, trustworthy audit
          classifyAndStore(localKeys, keyRows, reuseByAddr || {}, data.archive_tip, full, dests);
        });
      });
    });
  });
}

// One-off reuse lookup for a single address the user is about to trust with money.
// cb({reused,count}) on an answer, cb(null) when the reuse DB couldn't be reached — the caller
// decides what an unverifiable address means, since blocking on an unreachable service is the very
// failure mode this release exists to remove.
function checkAddrReuse(addr, cb) {
  if (!addr) { cb(null); return; }
  // Interactive: the user is waiting on a button, so this gets its own short deadline rather than
  // the audit's — it is not part of an audit and must not inherit a cut-off that has already passed.
  fetchReuse([addr], Date.now() + 30000, function (m) {
    if (!m) { cb(null); return; }
    var r = m[String(addr).toUpperCase()];
    cb(r ? { reused: !!r.reused, count: Number(r.reuse_count) || 0 } : { reused: false, count: 0 });
  });
}

// The addresses this app SENDS money to, for the reuse batch above: the configured rescue safe and
// the minted same-node clean address.
function collectDestinations(cb) {
  cfgGet("safe_address", "", function (safe) {
    cfgGet("clean_addr", "", function (raw) {
      var out = [], blob = null;
      if (safe) out.push(safe);
      try { blob = raw ? JSON.parse(raw) : null; } catch (e) { blob = null; }
      if (blob && blob.mx && blob.mx !== safe) out.push(blob.mx);
      cb(out);
    });
  });
}

/* A failed audit must NEVER clear a verdict that is still inside its freshness window.
 *
 * Before 3.2.0 every failure path wrote audit_ok=0 immediately, so a single unreachable request
 * threw away a perfectly good audit that might have been two minutes old — and gated every collect
 * behind "Couldn't reach the audit service" even though the user's keys were demonstrably fine.
 * That is the bug behind the bulk of those reports. The verdict now expires on its own clock
 * (guardian.js AUDIT_FRESH_MS, backed by the offline uses-drift check), and a failure records only
 * why, for the UI. */
function auditFailed(msg) {
  AUDIT_IN_FLIGHT = false;
  AUDIT_NEXT_MS = Date.now() + AUDIT_FAIL_GAP;
  cfgSet("audit_last_err", msg, function () {
    cfgSet("audit_last_try", "" + Date.now(), function () {
      // Ask the guardian's OWN gate whether the previous verdict still counts, rather than
      // re-deriving the rule here — a message that disagrees with what the daemon actually does is
      // how users end up believing collecting has stopped when it hasn't.
      auditUsable(function (v) {
        setAuditMsg(msg + (v.ok
          ? " Using your last good audit (" + timeAgo(v.at) + ") — collecting continues."
          : " Auto-collect of safe stakes is paused until it succeeds; your funds are untouched."),
          v.ok ? "warn" : "err");
        refresh();
      });
    });
  });
}
function setAuditMsg(text, cls) {
  var el = $("auditStatus"); if (!el) return;
  el.className = "audit-status show" + (cls ? " " + cls : "");
  el.textContent = text;
}
function parseNet(res) {
  if (!res) return null;
  var b = res.response;
  if (typeof b === "string") { try { b = JSON.parse(b); } catch (e) { return null; } }
  return b || null;
}

function classifyAndStore(localKeys, keyRows, reuseByAddr, archiveTip, full, dests) {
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
      // SHAPE-CHECK EVERYTHING FROM THE AUDIT SERVICE. These strings are persisted to atrisk_addrs and
      // later interpolated into `scripts address:…` by the guardian, and MDS.cmd chains commands on
      // ';' — so an unvalidated field here is arbitrary command execution on the user's node driven by
      // a remote endpoint. validAddr comes from guardian.js; the daemon re-checks at every sink too.
      if (validAddr(u.address)) atRiskAddrs.push(u.address);    // store BOTH forms so a hex OR Mx payout matches
      if (validAddr(u.miniaddress)) atRiskAddrs.push(u.miniaddress);
    }
    if (reuseCount > maxReuse) maxReuse = reuseCount;
    rows.push({ i: i + 1, addr: u.miniaddress || u.address || "(n/a)", local: local, sigs: sigs, risk: risk, reused: reused, reuseCount: reuseCount });
  });
  // Is a destination we SEND rescued money to itself a known-reused address? The reuse DB is
  // refreshed every 30 min by the harvester, so an address that was clean when the user chose it can
  // be flagged later — this re-check rides along on the audit at no extra request cost.
  var badDest = null;
  if (full) {
    for (var d = 0; d < (dests || []).length; d++) {
      var ri = reuseByAddr[String(dests[d]).toUpperCase()];
      if (ri && ri.reused) { badDest = { addr: dests[d], count: Number(ri.reuse_count) || 0 }; break; }
    }
  }
  LAST_AUDIT = { atRisk: atRiskAddrs, rows: rows, anyRisk: anyRisk, maxReuse: maxReuse, archiveTip: archiveTip, full: full, badDest: badDest };

  AUDIT_IN_FLIGHT = false;
  AUDIT_NEXT_MS = Date.now() + AUDIT_REFRESH_MS;

  // WRITE ORDER MATTERS and is not arbitrary (see setAtRiskAddrs in guardian.js):
  //   at-risk set -> uses fingerprint -> destination verdict -> audit_ok -> audit_at
  // audit_at goes LAST so freshness can never outrun the verdict it describes, and the fingerprint
  // goes BEFORE audit_ok so the guardian's offline re-confirm can never test a fresh verdict against
  // a stale snapshot. audit_ok=1 ONLY on a COMPLETE audit (both APIs) — a partial one can
  // under-report reuse, so it must not license bare-collecting a "safe" coin.
  setAtRiskAddrs(atRiskAddrs, function () {
    cfgSet("audit_uses", usesFingerprint(localKeys), function () {
      setSafeReused(badDest, function () {
        cfgSet("audit_ok", full ? "1" : "0", function () {
          cfgSet("audit_at", "" + Date.now(), function () {
            cfgSet("audit_archive_tip", "" + (archiveTip || 0), function () {
              // Persist the rendered verdict too, so reopening the app shows the last result
              // immediately — and still shows it when the audit service can't be reached at all.
              cfgSet("audit_view", JSON.stringify(LAST_AUDIT), function () {
                cfgSet("audit_last_err", "", function () { renderAudit(); renderHarden(); refresh(); });
              });
            });
          });
        });
      });
    });
  });
}

function renderAudit() {
  var el = $("auditStatus");
  if (!LAST_AUDIT) { if (el) { el.className = "audit-status"; } return; }
  if (el) {
    if (LAST_AUDIT.badDest) {
      // Loudest state in the app: the place we sweep RESCUED money to is itself a reused address.
      // Ranked above key-reuse risk because it breaks the escape route, not just the front door.
      el.className = "audit-status show err";
      el.textContent = "⚠ Your safe destination " + shortA(LAST_AUDIT.badDest.addr) + " is a REUSED address (signed ×"
        + LAST_AUDIT.badDest.count + "). Rescuing there would move your money onto another exposed key — set a fresh safe address on the Guardian tab.";
    } else if (LAST_AUDIT.anyRisk) {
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
    h += '<p class="dim">These reused (at-risk) addresses of yours are still in the node\'s change rotation, so fresh change keeps landing on them. Retiring one drops it from that rotation for good — kept watch-only, moves no funds.</p>';
    var readyCount = 0;
    actives.forEach(function (x) {
      var empty = (x.coins === 0);
      if (empty) readyCount++;
      h += '<div class="retire-row"><div class="retire-a"><div class="mono">' + esc(shortA(x.mx || x.addr)) + '</div>'
        + (empty ? '<div class="dim2">empty · ready to retire</div>' : '<div class="warn-text">holds ' + x.coins + ' coin(s) — sweep them off first</div>')
        + '</div>'
        + (empty ? '<button class="btn danger sm" onclick="retireOne(\'' + escJs(x.addr) + '\')">Retire</button>' : '<button class="btn ok sm" onclick="sweepAddr(\'' + escJs(x.addr) + '\')">Sweep</button>')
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
    if (r && r.ok) toast("Address retired — change will never land there again.");
    else toast((r && r.error) || "Retire failed", true);
    renderHarden();
  });
}
function sweepAddr(addr) {
  if (!confirm("Sweep every coin off this reused address to a fresh clean address on THIS node?\n\nIt signs once with the reused key to move them — recommended, since the address has already been reused. No coins leave your node.")) return;
  toast("Sweeping to a clean address…");
  sweepAddressToClean(addr, function (r) {
    if (r && r.ok) toast("Swept " + (r.swept || 0) + " coin(s) → clean " + shortA(r.dest || "") + ". You can retire it now.");
    else toast((r && r.error) || "Sweep failed", true);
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
  getSnapshot(function (s) { updateModeBanner(s); renderDash(s); renderLog(s); });
}
// A guardian stuck in READ mode silently can't collect or sweep — surface it loudly, above the tabs,
// on every tab. Minima won't let a dapp self-elevate; only the user can grant WRITE in MiniHub.
function updateModeBanner(s) {
  var mb = $("modeBanner"); if (!mb) return;
  if (s && s.mode === "READ") {
    mb.className = "mode-banner";
    mb.innerHTML = '⚠ <b>READ mode — Future Cash cannot work like this.</b> This version runs as a background daemon: it watches your stakes and auto-collects them the moment they mature. In READ mode every action gets stuck as a "pending request" — and approving those by hand will not work, because the daemon must act unattended. Open <b>MiniHub → Future Cash</b> and switch it to <b>WRITE</b>. Prefer a fully manual app with no background daemon? <a href="https://eurobuddha.com/store/dapps/futurecash-2.7.1.mds.zip">Download classic Future Cash 2.7.1</a> (no key-reuse protection).';
  } else { mb.className = "mode-banner hidden"; mb.innerHTML = ""; }
}

function renderDash(s) {
  var c = s.counts || {};
  var safeN = c.readySafeN || 0, safeA = c.readySafeA || 0, riskN = c.readyRiskN || 0, riskA = c.readyRiskA || 0;
  var body = $("dashBody"); if (!body) return;
  var mode = s.mode === "READ" ? '<span class="pill warn">READ mode — switch to WRITE in MiniHub (pending approvals don\'t work)</span>' : '';
  var locked = (c.vaultLocked) ? '<span class="pill warn">🔒 vault locked — unlock to sweep</span>' : '';
  var audited = s.auditAt ? ("audited " + timeAgo(s.auditAt)) : "not audited yet";

  // A COMPLETE audit (both APIs) is enough to offer safe-collect — safety is decided PER COIN
  // (at_risk=0), so a coin paying to a clean address is collectable even if OTHER addresses are
  // reused. The engine still gates the actual collect on audit freshness.
  var auditComplete = !!(LAST_AUDIT && LAST_AUDIT.full);
  var html = '';
  var safeAction = '';
  // The auto-collect switch is offered even when nothing has matured yet. Previously it lived inside
  // `if (safeN)`, so a clean node had no route to arm the daemon up front — the switch only appeared
  // once money was already sitting there waiting.
  var safeDetail = safeN
    ? (fmtAmt(safeA) + " MINIMA in " + safeN + " matured stake" + (safeN === 1 ? "" : "s") + " on clean addresses.")
    : "No safe matured stakes right now.";
  if (s.autoCollectSafe) {
    safeDetail += " Auto-collect is <b>on</b> — matured stakes are collected to your own address whenever Future Cash is open. There's no rush: until then they stay safely locked away.";
    safeAction = '<span class="pill ok">auto-collect ON</span> <button class="btn ghost" onclick="toggleSafe(false)">Turn off</button>';
    if (safeN) safeAction += ' <button class="btn ghost" onclick="collectAllSafeNow()">Collect all now</button>';
  } else if (auditComplete) {
    safeDetail += " Turn on auto-collect and Future Cash will gather up your matured stakes to your own address each time you open it — no buttons to hunt for.";
    safeAction = '<button class="btn ok" onclick="toggleSafe(true)">Turn on auto-collect</button>';
    if (safeN) safeAction += ' <button class="btn ghost" onclick="collectAllSafeNow()">Collect ' + fmtAmt(safeA) + ' now</button>';
  } else {
    safeAction = '<span class="pill warn">run a full audit to enable auto-collect</span>';
  }
  html += card("safe", "Ready to collect — SAFE", safeDetail, safeAction);

  // At-risk ready card
  var pendRiskN = c.pendRiskN || 0, pendRiskA = c.pendRiskA || 0, pendSoonest = c.pendRiskSoonest || 0, curTip = c.lastTip || TIP;
  var riskDetail;
  if (riskN) {
    riskDetail = fmtAmt(riskA) + " MINIMA in " + riskN + " matured stake" + (riskN === 1 ? "" : "s") + " paying out to REUSED (at-risk) addresses — rescuing to safety now.";
  } else if (pendRiskN) {
    riskDetail = fmtAmt(pendRiskA) + " MINIMA in " + pendRiskN + " at-risk stake" + (pendRiskN === 1 ? "" : "s") + " maturing (soonest " + maturesInText(pendSoonest, curTip) + "). The guardian collects + sweeps each the moment it matures.";
  } else {
    riskDetail = (LAST_AUDIT && LAST_AUDIT.anyRisk) ? "No at-risk stakes right now — the guardian is watching and acts the moment one matures." : "No at-risk stakes detected.";
  }
  var riskAction = '';
  if (riskN || (LAST_AUDIT && LAST_AUDIT.anyRisk)) {
    var destTxt = s.safe ? (esc(shortA(s.safe)) + (s.safeMode === "samenode" ? " · this node" : " · external")) : "not set";
    // The destination itself has been flagged by the reuse DB. Say so here as well as in the audit
    // banner — this is the card the user acts on, and rescue of NEW at-risk stakes is paused.
    if (s.safeReused) {
      riskDetail += ' <span class="danger-text">Your safe destination is a REUSED address (signed ×' + esc(s.safeReused.count)
        + '). Rescuing new stakes is paused so your money isn\'t moved onto another exposed key — set a fresh destination below.</span>';
    }
    if (s.rescueEnabled) {
      riskAction = '<div class="dest-row">rescue ON → <b>' + destTxt + '</b></div>'
        + '<button class="btn ghost sm" onclick="chooseFlowA()">Change destination</button> <button class="btn ghost sm" onclick="disableRescue()">Stop</button>';
    } else {
      riskAction = (s.safe ? '<div class="dest-row">destination: <b>' + destTxt + '</b></div>' : '')
        + '<button class="btn danger" onclick="chooseFlowA()">' + (s.safe ? 'Change / turn on rescue…' : 'Set up rescue…') + '</button>';
    }
  }
  html += card(riskN ? "risk" : "", "At-risk stakes", riskDetail, riskAction);

  // Status line
  var moving = (c.collecting || 0) + (c.sweeping || 0);
  var statusBits = [];
  if (c.watching) statusBits.push(c.watching + " stake" + (c.watching === 1 ? "" : "s") + " watched");
  if (moving) statusBits.push(moving + " collecting/sweeping (confirming on-chain)");
  if (c.swept) statusBits.push(c.swept + " secured to safe");
  if (c.collectedSafe) statusBits.push(c.collectedSafe + " collected");
  if (c.taken) statusBits.push('<span class="danger-text">' + c.taken + " need checking</span>");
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
  var el = $("flowA"); if (el && el.scrollIntoView) { try { el.scrollIntoView({ behavior: "smooth", block: "center" }); } catch (e) { el.scrollIntoView(); } }
}
function chooseFlowB() {
  closeChooser();
  $("flowB").classList.remove("hidden");
  $("flowA").classList.add("hidden");
}
function saveSafeAndEnable() {
  var addr = $("safeInput").value.trim();
  var msg = $("flowAmsg");
  function save(reuse) {
    setSafeAddress(addr, reuse, function (r) {
      if (!r || !r.ok) { msg.className = "inline-msg err"; msg.textContent = (r && r.error) || "Invalid address."; return; }
      setRescueEnabled(true, function (r2) {
        if (!r2 || !r2.ok) { msg.className = "inline-msg err"; msg.textContent = (r2 && r2.error) || "Couldn't enable rescue."; return; }
        msg.className = "inline-msg ok";
        msg.textContent = "Rescue is ON → external wallet. Collected at-risk stakes will be swept there."
          + (r.verified ? " Address verified clean." : " (Couldn't reach the reuse database to verify it — Future Cash re-checks on every audit and warns you if it turns out to be reused.)");
        $("flowA").classList.add("hidden");
        refresh();
      });
    });
  }
  // Verify the destination is not itself a reused address BEFORE trusting it with rescued money.
  // Skip the lookup for a malformed address — setSafeAddress rejects it anyway, no point in a request.
  if (!/^M[xX][0-9A-Za-z]+$/.test(addr)) { save(null); return; }
  msg.className = "inline-msg"; msg.textContent = "Checking that address is clean…";
  checkAddrReuse(addr, save);
}
function useSameNodeSafe() {
  var msg = $("flowAmsg");
  msg.className = "inline-msg"; msg.textContent = "Minting a fresh clean address…";
  setSafeSameNode(function (r) {
    if (!r || !r.ok) { msg.className = "inline-msg err"; msg.textContent = (r && r.error) || "Couldn't set up a same-node address."; return; }
    setRescueEnabled(true, function (r2) {
      if (!r2 || !r2.ok) { msg.className = "inline-msg err"; msg.textContent = (r2 && r2.error) || "Couldn't enable rescue."; return; }
      msg.className = "inline-msg ok"; msg.textContent = "Rescue ON → fresh clean address on this node (" + shortA(r.address) + "). At-risk stakes will be collected + swept there.";
      $("flowA").classList.add("hidden");
      refresh();
    });
  });
}

/* ---------- Lock (create FutureCash) — date/time picker ---------- */
var BLOCK_MS = 50000;   // ~50s/block, the estimate used to convert a chosen time → target block
function nowMsUI() { return Date.now(); }
function toLocalInput(d) { function p(n) { return (n < 10 ? "0" : "") + n; } return d.getFullYear() + "-" + p(d.getMonth() + 1) + "-" + p(d.getDate()) + "T" + p(d.getHours()) + ":" + p(d.getMinutes()); }
function parseWhen() { var el = $("lockWhen"); if (!el || !el.value) return 0; var ms = new Date(el.value).getTime(); return isNaN(ms) ? 0 : ms; }
function whenToBlocks(ms) { if (!ms || ms <= nowMsUI()) return 0; return Math.max(1, Math.round((ms - nowMsUI()) / BLOCK_MS)); }
function humanDur(ms) { var d = ms - nowMsUI(); if (d < 0) d = 0; var mins = Math.round(d / 60000); if (mins < 90) return mins + " min"; var hrs = Math.round(mins / 60); if (hrs < 48) return hrs + " h"; return Math.round(hrs / 24) + " days"; }
function fmtWhen(ms, full) {
  try { return new Date(ms).toLocaleString([], full ? { weekday: "short", day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" } : { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }); }
  catch (e) { return new Date(ms).toString(); }
}
function setLockPreset(mins) {
  var el = $("lockWhen"); if (el) el.value = toLocalInput(new Date(nowMsUI() + mins * 60000));
  updateLockPreview();
}
var LOCK_MODE = "date";
function setLockMode(mode) {
  LOCK_MODE = mode; var isDate = mode === "date";
  $("lockModeDate").classList.toggle("active", isDate);
  $("lockModeBlocks").classList.toggle("active", !isDate);
  $("lockPaneDate").classList.toggle("hidden", !isDate);
  $("lockPaneBlocks").classList.toggle("hidden", isDate);
  updateLockPreview();
}
function currentLockBlocks() {
  if (LOCK_MODE === "blocks") { var n = parseInt(($("lockBlocks").value || "").trim(), 10); return n > 0 ? n : 0; }
  var ms = parseWhen(); if (!ms || ms <= nowMsUI()) return 0; return whenToBlocks(ms);
}
function updateLockPreview() {
  var el = $("lockPreview"); if (!el) return;
  if (LOCK_MODE === "blocks") {
    var b = currentLockBlocks();
    if (!b) { el.textContent = "Enter how many blocks until it unlocks (~50s each)."; el.className = "preview dim2"; return; }
    var msb = nowMsUI() + b * BLOCK_MS;
    el.className = "preview";
    el.textContent = "Matures " + fmtWhen(msb, true) + " · block " + (TIP + b) + " · in ~" + humanDur(msb);
    return;
  }
  var ms = parseWhen();
  if (!ms) { el.textContent = "Pick when it unlocks — or tap a preset above."; el.className = "preview dim2"; return; }
  if (ms <= nowMsUI()) { el.textContent = "That time is in the past — pick a future time."; el.className = "preview errtext"; return; }
  el.className = "preview";
  el.textContent = "Matures " + fmtWhen(ms, true) + " · block " + (TIP + whenToBlocks(ms)) + " · in ~" + humanDur(ms);
}
function toggleRecipient() {
  $("recipientRow").classList.toggle("hidden", $("lockTo").value !== "someone");
  refreshPayoutInfo();
}
function refreshPayoutInfo() {
  var el = $("payoutInfo"); if (!el) return;
  if ($("lockTo").value === "someone") {
    var mx = ($("lockRecipient").value || "").trim();
    el.textContent = mx ? ("↳ pays to " + shortA(mx)) : "↳ enter the recipient's Mx address";
    return;
  }
  el.textContent = "↳ resolving your safe address…";
  if (typeof getOrMintCleanAddr !== "function") return;
  getOrMintCleanAddr(function (r) {
    if (r && r.ok) el.textContent = "↳ pays to your safe address " + shortA(r.mx) + " (this node)";
    else el.textContent = "↳ couldn't get a safe address" + (r && r.error ? " — " + r.error : "");
  });
}
var LOCK_BUSY = false;
function doLock() {
  if (LOCK_BUSY) return;   // guard against double-submit locking funds twice
  var amount = ($("lockAmount").value || "").trim();
  var to = $("lockTo").value;
  var msg = $("lockMsg"), btn = $("lockBtn");
  msg.className = "inline-msg"; msg.textContent = "";
  function fail(m) { msg.className = "inline-msg err"; msg.textContent = m; LOCK_BUSY = false; if (btn) btn.disabled = false; }
  function ok(m) { msg.className = "inline-msg ok"; msg.textContent = m; LOCK_BUSY = false; if (btn) btn.disabled = false; }
  if (!(Number(amount) > 0)) { fail("Enter a positive amount."); return; }
  var blocks = currentLockBlocks();
  if (!blocks) { fail(LOCK_MODE === "blocks" ? "Enter a block count (1 or more)." : "Pick a maturity date/time in the future."); return; }
  var ms = nowMsUI() + blocks * BLOCK_MS;   // approx maturity time, for the confirmation text
  LOCK_BUSY = true; if (btn) btn.disabled = true;
  msg.className = "inline-msg"; msg.textContent = "Creating stake… (approve it if your node asks)";
  function withPayout(hex, label) {
    createFutureCash(amount, "0x00", blocks, hex, ms, function (r) {
      if (r && r.ok) {
        ok("✓ Locked " + amount + " MINIMA → " + label + " · matures " + fmtWhen(r.maturityMs || ms) + " (block " + r.matBlock + "). It appears under Pending in a moment.");
        $("lockAmount").value = "";
        setTimeout(function () { renderStakes(true); }, 2000);
      } else { fail((r && r.error) || "Lock failed."); }
    });
  }
  // Locking to a recipient whose key is already reused means the money lands on an exposed address
  // at maturity. Warn, but do NOT block: it may be a third party's address and the choice is the
  // user's. An unreachable reuse DB is silent here — a warning we can't substantiate is just noise.
  function withPayoutChecked(hex, label) {
    checkAddrReuse(hex, function (reuse) {
      if (reuse && reuse.reused) {
        if (!confirm("Warning: " + label + " is a REUSED address (signed " + reuse.count + " times).\n\nIts key is already exposed, so anything that lands there when this stake matures could be taken. Lock to it anyway?")) {
          fail("Cancelled — ask the recipient for a fresh address.");
          return;
        }
      }
      withPayout(hex, label);
    });
  }
  if (to === "someone") {
    var rcp = ($("lockRecipient").value || "").trim();
    if (/^0x[0-9a-fA-F]{2,}$/.test(rcp)) { withPayoutChecked(rcp, shortA(rcp)); return; }   // already a 0x address
    if (!/^M[xX][0-9A-Za-z]+$/.test(rcp)) { fail("Enter the recipient's Mx (or 0x) address."); return; }
    MDS.cmd("checkaddress address:" + rcp, function (r) {
      var resp = r && r.response;                                          // checkaddress hex is under "0x" (or "original")
      var hex = resp && (resp["0x"] || resp.original || resp["0xaddress"] || resp.address);
      if (!hex || !/^0x/i.test(hex)) { fail("Couldn't resolve that recipient address."); return; }
      withPayoutChecked(hex, shortA(rcp));
    });
  } else {
    getOrMintCleanAddr(function (r) {
      if (!r || !r.ok) { fail((r && r.error) || "Couldn't get a safe payout address."); return; }
      withPayout(r.hex, "your safe address " + shortA(r.mx));
    });
  }
}

/* ---------- Your stakes (Lock tab) ---------- */
function isPayoutAtRisk(payout) {
  if (!LAST_AUDIT || !LAST_AUDIT.atRisk) return false;
  var p = String(payout || "").toLowerCase();
  for (var i = 0; i < LAST_AUDIT.atRisk.length; i++) { if (String(LAST_AUDIT.atRisk[i]).toLowerCase() === p) return true; }
  return false;
}
var STAKE_TAB = "pending";
function setStakeTab(which) {
  var isP = which === "pending"; STAKE_TAB = which;
  $("stakesTabPending").classList.toggle("active", isP);
  $("stakesTabMatured").classList.toggle("active", !isP);
  $("stakesTabPending").setAttribute("aria-selected", isP);
  $("stakesTabMatured").setAttribute("aria-selected", !isP);
  $("stakesPendingList").classList.toggle("hidden", !isP);
  $("stakesMaturedList").classList.toggle("hidden", isP);
}
function filterStakes() {
  var f = $("stakesFilter"); if (!f) return;
  var q = (f.value || "").trim().toLowerCase();
  ["stakesPendingList", "stakesMaturedList"].forEach(function (id) {
    var box = $(id); if (!box) return;
    var rows = box.querySelectorAll(".stake-row"), shown = 0;
    for (var i = 0; i < rows.length; i++) {
      var hit = !q || (rows[i].getAttribute("data-filter") || "").indexOf(q) > -1;
      rows[i].classList.toggle("hidden", !hit); if (hit) shown++;
    }
    var none = box.querySelector(".filter-none");
    if (q && rows.length && shown === 0) {
      if (!none) { none = document.createElement("div"); none.className = "stake-empty dim filter-none"; box.appendChild(none); }
      none.textContent = 'No stakes match "' + q + '".'; none.classList.remove("hidden");
    } else if (none) { none.classList.add("hidden"); }
  });
}
function renderStakes(force) {
  if (typeof listStakes !== "function") return;
  var pend = $("stakesPendingList"), mat = $("stakesMaturedList");
  if (!pend || !mat) return;
  if (force && !pend.querySelector(".stake-row")) pend.innerHTML = '<div class="stake-empty dim">Loading…</div>';
  listStakes(function (res) {
    var stakes = (res && res.stakes) || [], tip = (res && res.tip) || 0;
    var ready = [], pending = [];
    stakes.forEach(function (s) { (s.ready ? ready : pending).push(s); });
    pending.sort(function (a, b) { return a.matureBlock - b.matureBlock; });
    pend.innerHTML = pending.length ? pending.map(function (s) { return stakeRow(s, tip); }).join("") : '<div class="stake-empty dim">No pending stakes. Lock one below and it appears here.</div>';
    mat.innerHTML = ready.length ? ready.map(function (s) { return stakeRow(s, tip); }).join("") : '<div class="stake-empty dim">Nothing matured yet. The Guardian collects these automatically.</div>';
    $("stakeCountPending").textContent = pending.length;
    var mc = $("stakeCountMatured"); mc.textContent = ready.length; mc.classList.toggle("ok", ready.length > 0);
    filterStakes();
  });
}
function stakeRow(s, tip) {
  var risk = isPayoutAtRisk(s.payout);
  var unit = (s.tokenid === "0x00") ? "MINIMA" : "token";
  var amt = fmtAmt(s.amount), addr = shortA(s.payout);
  var when, whenCls = "stake-sub";
  if (s.ready) { when = "ready to collect"; whenCls += " ready"; }
  else {
    var blocks = Math.max(0, s.matureBlock - tip), mins = Math.round(blocks * 50 / 60);
    var human = mins < 90 ? mins + " min" : mins < 1440 ? Math.round(mins / 60) + " h" : Math.round(mins / 1440) + " days";
    when = "matures in ~" + human + " · block " + s.matureBlock;
  }
  // Manual collect: only for safe payouts backed by a fresh full audit (guardian re-checks both).
  // At-risk stakes stay on the rescue path — no bare-collect button for them.
  var action = "";
  if (s.ready && !risk) {
    var auditComplete = !!(LAST_AUDIT && LAST_AUDIT.full);
    action = auditComplete
      ? '<button class="btn ok sm" onclick="collectOne(\'' + escJs(s.coinid) + '\')">Collect now</button>'
      : '<button class="btn ghost sm" onclick="runAudit(true)">Re-audit to collect</button>';
  }
  var key = (amt + " " + unit + " " + s.payout + " " + addr).toLowerCase();
  return '<div class="stake-row' + (risk ? " at-risk" : "") + '" data-filter="' + esc(key) + '">'
    + '<div class="stake-main"><div class="stake-amt">' + esc(amt) + ' <span class="stake-unit">' + unit + '</span>'
    + (risk ? ' <span class="pill warn stake-flag">reused payout</span>' : '') + '</div>'
    + '<div class="' + whenCls + '">' + esc(when) + '</div></div>'
    + '<div class="stake-side"><span class="mono stake-addr">' + esc(addr) + '</span>'
    + (action ? '<div class="stake-act">' + action + '</div>' : '') + '</div></div>';
}

/* ---------- Manual collect ---------- */
function collectOne(coinid) {
  toast("Collecting…");
  collectStakeNow(coinid, function (r) {
    if (r && r.ok) {
      toast("Collect posted — confirms in about a block.");
      setTimeout(function () { renderStakes(true); refresh(); }, 2500);
    } else toast((r && r.error) || "Collect failed", true);
  });
}
function collectAllSafeNow() {
  listStakes(function (res) {
    var stakes = ((res && res.stakes) || []).filter(function (s) { return s.ready && !isPayoutAtRisk(s.payout); });
    if (!stakes.length) { toast("No safe matured stakes to collect."); return; }
    toast("Collecting " + stakes.length + " stake" + (stakes.length === 1 ? "" : "s") + "…");
    var i = 0, done = 0, failed = 0, lastErr = null;
    (function nextOne() {
      if (i >= stakes.length) {
        if (failed) toast("Posted " + done + " collect(s) · " + failed + " failed: " + (lastErr || ""), true);
        else toast("Posted " + done + " collect(s) — they confirm in about a block.");
        setTimeout(function () { renderStakes(true); refresh(); }, 2500);
        return;
      }
      var s = stakes[i]; i++;
      collectStakeNow(s.coinid, function (r) {
        if (r && r.ok) { done++; nextOne(); return; }
        failed++; lastErr = (r && r.error) || "unknown error";
        // A blocking condition (READ mode, stale audit) fails every remaining stake identically — stop.
        if (/READ mode|audit/i.test(lastErr)) { toast(lastErr, true); return; }
        nextOne();
      });
    })();
  });
}

/* ---------- Activity ---------- */
function shortTime(ts) { try { return new Date(ts).toLocaleTimeString(); } catch (e) { return ""; } }
var LOG_CACHE = [];
function renderLog(s) {
  var box = $("logBox"); if (!box) return;
  var lg = s.log || []; LOG_CACHE = lg;
  if (!lg.length) { box.innerHTML = '<div class="dim">No activity yet. Every collect, sweep and recovery shows here — with the full coin id, token, amount and addresses (copyable).</div>'; return; }
  var h = "";
  for (var i = 0; i < lg.length; i++) {
    var e = lg[i], msg = e.msg || "", cls = e.level === "error" ? "err" : e.level === "warn" ? "warn" : "";
    var icon = "·";
    if (/^(SWEPT|Secured|Collected|Recovered|Retired|Swept )/i.test(msg)) { icon = "✓"; if (!cls) cls = "ok"; }
    else if (/(posted|queued|Detected|Audit|Sweeping|Collecting)/i.test(msg)) icon = "→";
    if (/(TAKEN|fail|pending|couldn|error)/i.test(msg)) icon = "⚠";
    var parts = msg.split(" | "), summary = parts[0], detail = parts.length > 1 ? parts.slice(1).join("\n") : "";
    h += '<div class="logrow ' + cls + '"><div class="logtop"><span class="logi">' + icon + '</span><span class="logt">' + esc(shortTime(e.ts)) + '</span> <span class="logsum">' + esc(summary) + '</span>'
      + (detail ? ' <button class="logcopy" onclick="copyLog(' + i + ')">copy</button>' : '') + '</div>'
      + (detail ? '<pre class="logdetail">' + esc(detail) + '</pre>' : '') + '</div>';
  }
  box.innerHTML = h;
}
function copyLog(i) {
  var e = LOG_CACHE[i]; if (!e) return;
  copyText(String(e.msg || "").split(" | ").join("\n"));
  toast("Copied to clipboard");
}
function copyText(str) {
  try { if (navigator.clipboard && navigator.clipboard.writeText) { navigator.clipboard.writeText(str); return; } } catch (e) {}
  try { var ta = document.createElement("textarea"); ta.value = str; ta.style.position = "fixed"; ta.style.opacity = "0"; document.body.appendChild(ta); ta.focus(); ta.select(); document.execCommand("copy"); document.body.removeChild(ta); } catch (e) {}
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
