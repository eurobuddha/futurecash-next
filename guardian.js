/**
 * Future Cash (next) — shared guardian core (PURE ES5, CALLBACK STYLE).
 *
 * The Minima service worker runs in an ES5 engine (Nashorn/Rhino). NO async/await, Promise,
 * Set, arrow functions, let/const or template literals — any of them makes service.js fail to
 * parse and the daemon never starts. Everything here is plain ES5 with callbacks.
 *
 * Loaded by BOTH contexts:
 *   - service.js — this file is CONCATENATED with svc-main.js at build time (build.sh).
 *   - index.html — via <script src="guardian.js">; ui.js calls these callback APIs.
 *
 * WHAT IT DOES (the WOTS-safe FutureCash):
 *   Collecting a matured FutureCash coin needs NO signature (the script authorises any collector
 *   and VERIFYOUT forces the funds to the pre-committed payout address, state port 2). So COLLECT
 *   is always WOTS-safe. The danger is only that the funds then sit on a payout address whose WOTS
 *   leaf key was REUSED (signed >=2 times => publicly forgeable). This guardian:
 *     - audits the node's keys (the UI page runs the KeyUses audit and writes the at-risk address
 *       set to keypair `atrisk_addrs`);
 *     - detects your matured/maturing FutureCash coins;
 *     - SAFE payout (not reused): just COLLECT (funds land safely) when you opt in;
 *     - AT-RISK payout (reused): COLLECT then immediately SWEEP the collected coin to a safe
 *       external address (one signed txn, racing any attacker), verifying it landed.
 *
 * State model: MDS.keypair = shared config/status/log between service + page. MDS.sql = the
 * daemon's own work tables (fc_collect / fc_sweep), read+written in the service context.
 */

/* ----- Constants ----- */
var FCSCRIPT = "RETURN (@BLOCK GTE PREVSTATE(1) OR @COINAGE GTE PREVSTATE(4)) AND VERIFYOUT(@INPUT PREVSTATE(2) @AMOUNT @TOKENID FALSE)";
var SWEEP_CONFIRM_DEPTH = 0;   // sweep the instant the collected coin is sendable — minimal time on the exposed key
var RETRY_BLOCKS        = 8;   // a *_POSTED coin still unspent this long => re-try
var MAX_ATTEMPTS        = 5;   // after this many failed posts, raise a one-time alarm (never give up)
var VERIFY_GRACE        = 3;   // after the collected coin is spent, blocks to keep looking for OUR output at safe
var VERIFY_MAX          = 30;  // if the safe lookup stays unreliable this long, record swept-but-unverified
var MIN_DEFAULTS_KEEP   = 8;   // never retire so many default addresses that the node's change pool
                               // (Wallet.getDefaultAddress = a random pick) could hit zero and throw,
                               // breaking every change-making txn. Restart refills the pool to 64.
var AUDIT_FRESH_MS      = 30 * 60000; // a SAFE bare-collect requires a successful audit no older than this.
                               // Older/failed/never-run => the payout can't be TRUSTED safe, so we never
                               // bare-collect onto it; if rescue is configured we sweep it (fail-safe), else wait.

// Known FutureCash / Maximize contract address (matured collections land here) — scanned directly
// as a backup to deriving the address from the script string.
var KNOWN_FC_ADDRESSES = ["0xEA8823992AB3CEBBA855D68006F0D05B0C4838FE55885375837D90F98954FA13"];

/* ----- Module state ----- */
var g_busy = false;
var g_busyAt = 0;
var g_seq = 0;
var notifyOn = true;
var g_fcCoins = {};
var g_tablesReady = false;
var g_vaultLocked = false;
var g_lockNotified = false;
var g_atRisk = {};      // canonAddr -> true, the at-risk payout addresses (from the page audit)

/* ----- ES5 helpers ----- */
function nowMs() { return (Date && Date.now) ? Date.now() : new Date().getTime(); }
function isArr(a) { return Object.prototype.toString.call(a) === "[object Array]"; }
function errMsg(e) { return (e && e.message) ? e.message : ("" + e); }
function looksLikeVaultLockError(msg) { return /password|vault|unlock/i.test(String(msg || "")); }
function q(s) { return "'" + String(s == null ? "" : s).replace(/'/g, "''") + "'"; }
function toInt(v) { var n = parseInt(v, 10); return isNaN(n) ? 0 : n; }
function parseNum(v) { if (v == null) return null; var n = Number(v); return isNaN(n) ? null : n; }
function short(s) { s = String(s == null ? "" : s); return s.length > 14 ? s.slice(0, 8) + "…" + s.slice(-4) : s; }
function tokLabel(t) { return (t === "0x00") ? "MINIMA" : short(t); }
function txid(kind) { g_seq = (g_seq + 1) % 1000000; return "FC" + kind + nowMs() + "_" + g_seq; }
function isMinima(t) { return t === "0x00"; }
function canonAddr(a) {
  a = String(a == null ? "" : a).trim();
  if (/^0x/i.test(a)) return "h" + a.slice(2).toLowerCase();
  if (/^M[xX]/.test(a)) return "m" + a;
  if (/^[0-9a-fA-F]{8,}$/.test(a)) return "h" + a.toLowerCase();
  return "x" + a.toLowerCase();
}
function validMx(s) { return /^M[xX][0-9A-Za-z]{30,100}$/.test(String(s || "")); }
function coinOutAmount(coin) { return isMinima(coin.tokenid) ? coin.amount : coin.tokenamount; }
function getState(coin, port) {
  try { var v = MDS.util.getStateVariable(coin, port); if (v !== undefined && v !== null) return v; } catch (e) {}
  if (coin && isArr(coin.state)) {
    for (var i = 0; i < coin.state.length; i++) {
      var st = coin.state[i];
      if (st && (st.port == port || String(st.port) === String(port))) return st.data;
    }
  }
  return undefined;
}
function eachSeries(arr, iter, done) {
  if (!isArr(arr)) { if (done) done(); return; }
  var i = 0;
  function step() {
    if (i >= arr.length) { if (done) done(); return; }
    var idx = i; i++;
    try { iter(arr[idx], idx, step); } catch (e) { step(); }
  }
  step();
}

/* ----- Low-level MDS wrappers ----- */
function mcmd(command, cb) {
  try { MDS.cmd(command, function (res) { cb(res); }); }
  catch (e) { cb({ status: false, error: errMsg(e) }); }
}
function msql(sql, cb) {
  try { MDS.sql(sql, function (res) { cb(res); }); }
  catch (e) { cb({ status: false }); }
}

/* ----- Cross-context config (MDS.keypair) ----- */
function cfgGet(k, dflt, cb) {
  try {
    MDS.keypair.get(k, function (r) {
      if (r && r.status && r.value !== undefined && r.value !== null && r.value !== "") cb(r.value);
      else cb(dflt === undefined ? null : dflt);
    });
  } catch (e) { cb(dflt === undefined ? null : dflt); }
}
function cfgSet(k, v, cb) {
  try { MDS.keypair.set(k, (v == null ? "" : "" + v), function () { if (cb) cb(); }); }
  catch (e) { if (cb) cb(); }
}
function logMsg(level, msg, cb) {
  try { MDS.log("[FutureCash][" + level + "] " + msg); } catch (e) {}
  cfgGet("fc_log", "[]", function (raw) {
    var arr = []; try { arr = JSON.parse(raw); } catch (e) { arr = []; }
    if (!isArr(arr)) arr = [];
    arr.unshift({ ts: nowMs(), level: level, msg: String(msg).slice(0, 300) });
    if (arr.length > 80) arr = arr.slice(0, 80);
    cfgSet("fc_log", JSON.stringify(arr), function () { if (cb) cb(); });
  });
}

/* ----- The at-risk set (written by the page audit) ----- */
function loadAtRisk(cb) {
  cfgGet("atrisk_addrs", "[]", function (raw) {
    var arr = []; try { arr = JSON.parse(raw); } catch (e) { arr = []; }
    g_atRisk = {};
    if (isArr(arr)) for (var i = 0; i < arr.length; i++) { if (arr[i]) g_atRisk[canonAddr(arr[i])] = true; }
    cb();
  });
}
function isAtRisk(addr) { return !!(addr && g_atRisk[canonAddr(addr)] === true); }

/* ----- Status snapshot for the UI ----- */
function writeStatus(tip, cb) {
  countByStatus("fc_collect", function (c) {
    countByStatus("fc_sweep", function (s) {
      // Ready-to-act sums (matured, not yet posted), split safe vs at-risk.
      msql("SELECT at_risk, COUNT(*) AS N, SUM(CAST(out_amount AS DOUBLE)) AS A FROM fc_collect WHERE status='DETECTED' AND mature_block>0 AND mature_block<=" + toInt(tip) + " AND tokenid='0x00' GROUP BY at_risk", function (rr) {
        var safeN = 0, safeA = 0, riskN = 0, riskA = 0, rows = (rr && rr.rows) || [];
        for (var i = 0; i < rows.length; i++) {
          if (toInt(rows[i].AT_RISK) === 1) { riskN = toInt(rows[i].N); riskA = parseNum(rows[i].A) || 0; }
          else { safeN = toInt(rows[i].N); safeA = parseNum(rows[i].A) || 0; }
        }
        cfgSet("fc_status", JSON.stringify({
          lastTip: tip,
          watching: (c.DETECTED || 0),
          collecting: (c.COLLECT_POSTED || 0) + (c.COLLECT_POSTED_SAFE || 0),
          collectedSafe: (c.COLLECTED_SAFE || 0),
          collected: (c.COLLECTED || 0) + (c.SWEEP_QUEUED || 0),
          sweeping: (s.PENDING || 0) + (s.SWEEP_POSTED || 0),
          swept: (s.SWEPT || 0),
          taken: (s.TAKEN || 0),
          vaultLocked: g_vaultLocked,
          readySafeN: safeN, readySafeA: safeA, readyRiskN: riskN, readyRiskA: riskA,
          atRiskKnown: countKeys(g_atRisk)
        }), function () { if (cb) cb(); });
      });
    });
  });
}
function countKeys(o) { var n = 0; for (var k in o) if (o.hasOwnProperty(k)) n++; return n; }

/* ----- Work tables ----- */
function ensureTables(cb) {
  msql("CREATE TABLE IF NOT EXISTS `fc_collect` (" +
    " `fc_coinid` varchar(80) PRIMARY KEY, `payout_address` varchar(80), `tokenid` varchar(80)," +
    " `out_amount` varchar(80), `mature_block` int DEFAULT 0, `at_risk` int DEFAULT 0," +
    " `status` varchar(24), `collect_block` int, `attempts` int DEFAULT 0," +
    " `updated` bigint, `note` varchar(256))", function () {
    msql("CREATE TABLE IF NOT EXISTS `fc_sweep` (" +
      " `coinid` varchar(80) PRIMARY KEY, `address` varchar(80), `tokenid` varchar(80)," +
      " `amount` varchar(80), `status` varchar(24), `sweep_block` int, `attempts` int DEFAULT 0," +
      " `updated` bigint, `note` varchar(256))", function () { if (cb) cb(); });
  });
}
function cleanScript(s) { return String(s || "").replace(/\s+/g, " ").trim(); }

function ensureScriptRegistered(cb) {
  cfgGet("script_address", null, function (cached) {
    if (cached) { cb(cached); return; }
    mcmd('newscript trackall:true clean:true script:"' + FCSCRIPT + '"', function (nr) {
      var addr = (nr && nr.response && nr.response.address) ? nr.response.address : null;
      function done(a) {
        if (a) { cfgSet("script_address", a, function () { logMsg("info", "FutureCash script address: " + short(a), function () { cb(a); }); }); }
        else cb(null);
      }
      if (addr) { done(addr); return; }
      mcmd("scripts", function (sr) {
        var arr = (sr && isArr(sr.response)) ? sr.response : [];
        for (var i = 0; i < arr.length; i++) {
          if (arr[i] && cleanScript(arr[i].script) === cleanScript(FCSCRIPT)) { addr = arr[i].address; break; }
        }
        done(addr);
      });
    });
  });
}

function getAddressSets(cb) {
  mcmd("scripts", function (r) {
    var arr = (r && isArr(r.response)) ? r.response : [];
    var ownDefault = {}, allTracked = {};
    for (var i = 0; i < arr.length; i++) {
      var s = arr[i];
      if (!s) continue;
      if (s.address) allTracked[s.address.toLowerCase()] = true;
      if (s.miniaddress) allTracked[s.miniaddress] = true;
      var signable = s.default || s.publickey || (s.script && /SIGNEDBY/i.test(s.script) && !/VERIFYOUT/i.test(s.script));
      if (signable) {
        if (s.address) ownDefault[canonAddr(s.address)] = true;
        if (s.miniaddress) ownDefault[canonAddr(s.miniaddress)] = true;
      }
    }
    cb({ ownDefault: ownDefault, allTracked: allTracked });
  });
}
function ownsAddress(ownObj, addr) { if (!addr) return false; return ownObj[canonAddr(addr)] === true; }

function addressIsLocal(addr, cb) {
  mcmd("scripts address:" + addr, function (r) {
    var arr = (r && isArr(r.response)) ? r.response : ((r && r.response && r.response.address) ? [r.response] : []);
    for (var i = 0; i < arr.length; i++) {
      var s = arr[i];
      if (s && (s.default === true || s.publickey || (s.script && /SIGNEDBY/i.test(s.script) && !/VERIFYOUT/i.test(s.script)))) { cb(true); return; }
    }
    cb(false);
  });
}

function coinIsUnspent(coinid, cb) {
  mcmd("coins coinid:" + coinid, function (r) {
    if (!r || r.status !== true || !isArr(r.response)) { cb(true); return; }
    if (!r.response.length) { cb(false); return; }
    cb(!(r.response[0] && r.response[0].spent === true));
  });
}
function vaultLocked(cb) { mcmd("status", function (r) { var resp = (r && r.response) ? r.response : {}; cb(resp.locked === true); }); }
function rowExists(table, col, val, cb) {
  msql("SELECT " + col + " FROM " + table + " WHERE " + col + "=" + q(val) + " LIMIT 1", function (r) { cb(!!(r && r.status && r.rows && r.rows.length)); });
}

function buildAndPost(id, steps, cb) {
  var i = 0;
  function done(err) { mcmd("txndelete id:" + id, function () { cb(err); }); }
  function step() {
    if (i >= steps.length) { done(null); return; }
    var s = steps[i]; i++;
    mcmd(s, function (res) {
      var arr = isArr(res) ? res : [res];
      for (var j = 0; j < arr.length; j++) {
        var r = arr[j];
        if (r && r.pending) { done(new Error("pending — dapp is in READ mode")); return; }
        if (!r || !r.status) { done(new Error((r && r.error) || ("failed: " + s.split(" ")[0]))); return; }
      }
      step();
    });
  }
  step();
}
function markWriteConfirmed(isWrite, cb) { cfgSet("write_confirmed", isWrite ? "1" : "0", cb); }
function handlePostError(e, what, idshort, cb) {
  var msg = errMsg(e);
  if (/pending|READ mode/i.test(msg)) {
    markWriteConfirmed(false, function () {
      logMsg("error", what + " is PENDING — this dapp is in READ mode, so it can't act unattended. Grant WRITE in MiniHub.", function () { if (cb) cb(); });
    });
  } else { logMsg("error", what + " post failed " + idshort + ": " + msg, function () { if (cb) cb(); }); }
}

/* ----- DETECT ----- */
function looksLikeFutureCash(c) {
  var payout = getState(c, 2), s1 = getState(c, 1);
  if (payout == null || payout === "" || s1 == null) return false;
  return /^[0-9]+$/.test(String(s1));   // port 1 must be a plain decimal block number
}

function detectFutureCash(tip, ownObj, fcAddrList, cb) {
  g_fcCoins = {};
  var processed = {};
  function handleCoin(c, idx, next) {
    if (!c || !c.coinid || processed[c.coinid] === true) { next(); return; }
    if (!looksLikeFutureCash(c)) { next(); return; }
    if (c.spent === true) { next(); return; }
    processed[c.coinid] = true;
    var payout = getState(c, 2);
    if (!ownsAddress(ownObj, payout)) { next(); return; }   // only stakes paying out to US
    g_fcCoins[c.coinid] = c;
    var matB = toInt(getState(c, 1));
    var risk = isAtRisk(payout) ? 1 : 0;
    rowExists("fc_collect", "fc_coinid", c.coinid, function (cexists) {
      if (cexists) {
        // Keep mature_block + at_risk fresh (the audit can flip at_risk between passes).
        msql("UPDATE fc_collect SET mature_block=" + matB + ", at_risk=" + risk + ", updated=" + nowMs() + " WHERE fc_coinid=" + q(c.coinid), function () {
          // REORG re-detect: this ORIGINAL FutureCash coin is unspent again (it reached here, and
          // spent coins are filtered out). If we'd recorded it collected, a reorg reversed the collect
          // — re-arm it so it gets collected/swept again instead of being stuck 'done'.
          msql("UPDATE fc_collect SET status='DETECTED', updated=" + nowMs() + " WHERE fc_coinid=" + q(c.coinid) + " AND (status='COLLECTED' OR status='COLLECTED_SAFE')", function () { next(); });
        });
      } else {
        var tok = c.tokenid, outAmt = coinOutAmount(c);
        msql("INSERT INTO fc_collect (fc_coinid,payout_address,tokenid,out_amount,mature_block,at_risk,status,collect_block,attempts,updated) VALUES (" +
          q(c.coinid) + "," + q(payout) + "," + q(tok) + "," + q(outAmt) + "," + matB + "," + risk + ",'DETECTED',0,0," + nowMs() + ")", function () {
          logMsg("info", "Detected FutureCash " + short(c.coinid) + " -> " + short(payout) + " (" + outAmt + " " + tokLabel(tok) + ")" + (risk ? " [AT RISK]" : ""), function () { next(); });
        });
      }
    });
  }
  mcmd("coins relevant:true", function (r1) {
    var arr1 = (r1 && isArr(r1.response)) ? r1.response : [];
    eachSeries(arr1, handleCoin, function () {
      eachSeries(fcAddrList, function (sa, ai, nextAddr) {
        mcmd("coins address:" + sa, function (r2) {
          var arr2 = (r2 && isArr(r2.response)) ? r2.response : [];
          eachSeries(arr2, handleCoin, function () { nextAddr(); });
        });
      }, function () { cb(); });
    });
  });
}

function getFcScanAddresses(cb) {
  ensureScriptRegistered(function (derived) {
    var list = [], seen = {};
    function add(a) { if (a) { var k = String(a).toLowerCase(); if (!seen[k]) { seen[k] = true; list.push(a); } } }
    add(derived);
    for (var i = 0; i < KNOWN_FC_ADDRESSES.length; i++) add(KNOWN_FC_ADDRESSES[i]);
    cb(list);
  });
}

/* ----- COLLECT ----- */
// Collect matured coins, WOTS-safely:
//   - AT-RISK payout (audit says reused): collect only if rescue can immediately follow
//     (rescueEnabled + a usable safe address + unlocked vault) — then the coin is swept. Deferred
//     otherwise so funds never sit on the exposed key with no sweep behind them.
//   - SAFE payout AND a FRESH successful audit: bare-collect (lands safely, no sweep) if opted in.
//   - SAFE-classified but audit STALE/failed (can't trust it): treat as UNKNOWN — never bare-collect;
//     if rescue can follow, sweep it (fail-safe); else leave it for the next fresh audit.
// Collecting never signs (contract-authorised); the sweep is the only signature.
function collectMatured(tip, autoCollectSafe, rescueEnabled, auditFresh, canSweep, cb) {
  msql("SELECT * FROM fc_collect WHERE status='DETECTED'", function (r) {
    var rows = (r && r.rows) || [];
    eachSeries(rows, function (row, idx, next) {
      var coin = g_fcCoins[row.FC_COINID];
      if (!coin) {
        coinIsUnspent(row.FC_COINID, function (unspent) {
          if (!unspent) { msql("UPDATE fc_collect SET status='COLLECTED', updated=" + nowMs() + " WHERE fc_coinid=" + q(row.FC_COINID), function () { next(); }); }
          else next();
        });
        return;
      }
      var s1 = parseNum(getState(coin, 1)), s4 = parseNum(getState(coin, 4)), created = parseNum(coin.created);
      var matured = (s1 != null && tip >= s1) || (s4 != null && created != null && (tip - created) >= s4);
      if (!matured) { next(); return; }
      var atRisk = toInt(row.AT_RISK) === 1;
      // Decide: bare-collect (safe), collect-to-sweep (at-risk / unknown), or defer.
      var bareCollectSafe = (!atRisk && auditFresh && autoCollectSafe);
      var collectToSweep = (atRisk || (!atRisk && !auditFresh)) && rescueEnabled && canSweep;
      if (!bareCollectSafe && !collectToSweep) { next(); return; }   // can't act safely yet — leave DETECTED
      var postedStatus = bareCollectSafe ? "COLLECT_POSTED_SAFE" : "COLLECT_POSTED";
      msql("UPDATE fc_collect SET status='" + postedStatus + "', collect_block=" + toInt(tip) + ", attempts=attempts+1, updated=" + nowMs() + " WHERE fc_coinid=" + q(row.FC_COINID), function () {
        var id = txid("COL");
        buildAndPost(id, [
          "txncreate id:" + id,
          "txninput id:" + id + " coinid:" + coin.coinid,
          "txnoutput id:" + id + " address:" + row.PAYOUT_ADDRESS + " amount:" + row.OUT_AMOUNT + " tokenid:" + row.TOKENID + " storestate:false",
          "txnbasics id:" + id + ";txnpost id:" + id
        ], function (err) {
          if (!err) {
            markWriteConfirmed(true, function () {
              if (notifyOn) { try { MDS.notify("Future Cash: collecting matured " + row.OUT_AMOUNT + " " + tokLabel(row.TOKENID) + (bareCollectSafe ? "" : " — will sweep to safe")); } catch (e) {} }
              logMsg("info", "Collect posted " + short(row.FC_COINID) + (bareCollectSafe ? " [safe]" : " [rescue]"), function () { next(); });
            });
          } else { handlePostError(err, "Collect", short(row.FC_COINID), function () { next(); }); }
        });
      });
    }, function () { cb(); });
  });
}

function reconcileCollects(tip, cb) {
  msql("SELECT * FROM fc_collect WHERE status='COLLECT_POSTED' OR status='COLLECT_POSTED_SAFE'", function (r) {
    var rows = (r && r.rows) || [];
    eachSeries(rows, function (row, idx, next) {
      // Terminal is derived from the LIVE at_risk column, not just the posted status: a coin
      // bare-collected as SAFE that a fresh audit has since flipped to at-risk (at_risk=1) must NOT
      // finish as terminal-safe — route it to COLLECTED so it gets swept off the exposed address.
      var safe = (row.STATUS === "COLLECT_POSTED_SAFE") && (toInt(row.AT_RISK) === 0);
      coinIsUnspent(row.FC_COINID, function (unspent) {
        if (!unspent) {
          var doneStatus = safe ? "COLLECTED_SAFE" : "COLLECTED";
          msql("UPDATE fc_collect SET status='" + doneStatus + "', updated=" + nowMs() + " WHERE fc_coinid=" + q(row.FC_COINID), function () {
            if (safe && notifyOn) { try { MDS.notify("Future Cash: collected " + row.OUT_AMOUNT + " " + tokLabel(row.TOKENID) + " safely"); } catch (e) {} }
            logMsg("info", (safe ? "Collected (safe) " : "Collected [rescue] ") + short(row.FC_COINID), function () { next(); });
          });
          return;
        }
        if (tip - toInt(row.COLLECT_BLOCK) >= RETRY_BLOCKS) {
          msql("UPDATE fc_collect SET status='DETECTED', updated=" + nowMs() + " WHERE fc_coinid=" + q(row.FC_COINID), function () {
            if (toInt(row.ATTEMPTS) === MAX_ATTEMPTS) {
              if (notifyOn) { try { MDS.notify("Future Cash: a collection keeps failing — check this node"); } catch (e) {} }
              logMsg("error", "Collect still failing after " + row.ATTEMPTS + " tries " + short(row.FC_COINID), function () { next(); });
            } else { logMsg("warn", "Collect retry scheduled " + short(row.FC_COINID), function () { next(); }); }
          });
        } else next();
      });
    }, function () { cb(); });
  });
}

/* ----- SWEEP (at-risk collected coins only) ----- */
function detectCollectedForSweep(tip, cb) {
  msql("SELECT coinid FROM fc_sweep", function (sr) {
    var claimed = {}, sweepRows = (sr && sr.rows) || [];
    for (var k = 0; k < sweepRows.length; k++) claimed[String(sweepRows[k].COINID)] = true;
    msql("SELECT * FROM fc_collect WHERE status='COLLECTED'", function (r) {
      var rows = (r && r.rows) || [];
      eachSeries(rows, function (row, idx, next) {
        mcmd("coins relevant:true sendable:true address:" + row.PAYOUT_ADDRESS, function (cr) {
          var arr = (cr && isArr(cr.response)) ? cr.response : [];
          var found = null;
          for (var i = 0; i < arr.length; i++) {
            var c = arr[i];
            if (!c || c.spent === true) continue;
            if (claimed[String(c.coinid)]) continue;
            if (String(c.tokenid) !== String(row.TOKENID)) continue;
            if (String(coinOutAmount(c)) !== String(row.OUT_AMOUNT)) continue;
            var created = parseNum(c.created);
            if (created != null && created < toInt(row.COLLECT_BLOCK)) continue;
            found = c; break;
          }
          if (!found) { next(); return; }
          claimed[String(found.coinid)] = true;
          msql("INSERT INTO fc_sweep (coinid,address,tokenid,amount,status,sweep_block,attempts,updated) VALUES (" +
            q(found.coinid) + "," + q(found.address) + "," + q(found.tokenid) + "," + q(coinOutAmount(found)) + ",'PENDING',0,0," + nowMs() + ")", function () {
            msql("UPDATE fc_collect SET status='SWEEP_QUEUED', updated=" + nowMs() + " WHERE fc_coinid=" + q(row.FC_COINID), function () {
              logMsg("info", "At-risk stake " + short(found.coinid) + " queued for sweep to safe", function () { next(); });
            });
          });
        });
      }, function () { cb(); });
    });
  });
}

function sweepPending(tip, safe, cb) {
  msql("SELECT * FROM fc_sweep WHERE status='PENDING'", function (r) {
    var rows = (r && r.rows) || [];
    eachSeries(rows, function (row, idx, next) {
      msql("UPDATE fc_sweep SET status='SWEEP_POSTED', sweep_block=" + toInt(tip) + ", attempts=attempts+1, updated=" + nowMs() + " WHERE coinid=" + q(row.COINID), function () {
        var id = txid("SWP");
        buildAndPost(id, [
          "txncreate id:" + id,
          "txninput id:" + id + " coinid:" + row.COINID,
          "txnoutput id:" + id + " address:" + safe + " amount:" + row.AMOUNT + " tokenid:" + row.TOKENID + " storestate:false",
          "txnsign id:" + id + " publickey:auto",
          "txnbasics id:" + id + ";txnpost id:" + id
        ], function (err) {
          if (!err) { markWriteConfirmed(true, function () { logMsg("info", "Sweep posted " + short(row.COINID) + " -> safe", function () { next(); }); }); }
          else {
            if (looksLikeVaultLockError(errMsg(err))) { g_vaultLocked = true; }
            handlePostError(err, "Sweep", short(row.COINID), function () { next(); });
          }
        });
      });
    }, function () { cb(); });
  });
}

function outputArrivedAtSafe(safe, row, cb) {
  msql("SELECT note FROM fc_sweep", function (nr) {
    if (!nr || nr.status !== true || !isArr(nr.rows)) { cb({ ok: false, coinid: null }); return; }
    var used = {}, nrows = nr.rows;
    for (var k = 0; k < nrows.length; k++) { var nv = nrows[k].NOTE; if (nv != null && nv !== "") used[String(nv)] = true; }
    mcmd("coins address:" + safe + " tokenid:" + row.TOKENID, function (r) {
      if (!r || r.status !== true || !isArr(r.response)) { cb({ ok: false, coinid: null }); return; }
      var arr = r.response;
      for (var i = 0; i < arr.length; i++) {
        var c = arr[i];
        if (!c || !c.coinid || c.spent === true || used[String(c.coinid)]) continue;
        if (String(c.tokenid) !== String(row.TOKENID)) continue;
        if (String(coinOutAmount(c)) !== String(row.AMOUNT)) continue;
        var created = parseNum(c.created);
        if (created != null && created < toInt(row.SWEEP_BLOCK)) continue;
        cb({ ok: true, coinid: c.coinid }); return;
      }
      cb({ ok: true, coinid: null });
    });
  });
}

function reconcileSweeps(tip, safe, cb) {
  var canVerify = safe && validMx(safe);
  msql("SELECT * FROM fc_sweep WHERE status='SWEEP_POSTED'", function (r) {
    var rows = (r && r.rows) || [];
    eachSeries(rows, function (row, idx, next) {
      coinIsUnspent(row.COINID, function (unspent) {
        if (!unspent) {
          function markSwept(outCoinid) {
            var noteSql = outCoinid ? (", note=" + q(outCoinid)) : "";
            msql("UPDATE fc_sweep SET status='SWEPT'" + noteSql + ", updated=" + nowMs() + " WHERE coinid=" + q(row.COINID), function () {
              cfgSet("last_action", "Secured " + row.AMOUNT + " " + tokLabel(row.TOKENID) + " to safe @block " + tip, function () {
                if (notifyOn) { try { MDS.notify("Future Cash: secured " + row.AMOUNT + " " + tokLabel(row.TOKENID) + " to your safe address"); } catch (e) {} }
                logMsg("info", "SWEPT " + short(row.COINID) + " to safe address", function () { next(); });
              });
            });
          }
          if (!canVerify) { markSwept(null); return; }
          outputArrivedAtSafe(safe, row, function (res) {
            if (res.coinid) { markSwept(res.coinid); return; }
            if (res.ok && (tip - toInt(row.SWEEP_BLOCK) >= VERIFY_GRACE)) {
              msql("UPDATE fc_sweep SET status='TAKEN', updated=" + nowMs() + " WHERE coinid=" + q(row.COINID), function () {
                if (notifyOn) { try { MDS.notify("Future Cash: ⚠️ a collected stake (" + row.AMOUNT + " " + tokLabel(row.TOKENID) + ") was spent but did NOT reach your safe address. Your old key may be compromised — check now."); } catch (e) {} }
                logMsg("error", "⚠️ TAKEN: " + short(row.COINID) + " spent but NOT seen at safe — possible reused-key theft", function () { next(); });
              });
              return;
            }
            if (!res.ok && (tip - toInt(row.SWEEP_BLOCK) >= VERIFY_MAX)) {
              msql("UPDATE fc_sweep SET status='SWEPT', note='unverified', updated=" + nowMs() + " WHERE coinid=" + q(row.COINID), function () {
                if (notifyOn) { try { MDS.notify("Future Cash: a stake was spent but the node couldn't confirm it reached your safe address — please verify it arrived."); } catch (e) {} }
                logMsg("warn", "Sweep " + short(row.COINID) + " spent but UNVERIFIED — please check it arrived", function () { next(); });
              });
              return;
            }
            next();
          });
          return;
        }
        if (tip - toInt(row.SWEEP_BLOCK) >= RETRY_BLOCKS) {
          msql("UPDATE fc_sweep SET status='PENDING', updated=" + nowMs() + " WHERE coinid=" + q(row.COINID), function () {
            if (toInt(row.ATTEMPTS) === MAX_ATTEMPTS) {
              if (notifyOn) { try { MDS.notify("Future Cash: a sweep keeps failing — funds still on an exposed address. Is your vault unlocked?"); } catch (e) {} }
              logMsg("error", "Sweep still failing after " + row.ATTEMPTS + " tries " + short(row.COINID), function () { next(); });
            } else { logMsg("warn", "Sweep retry scheduled " + short(row.COINID), function () { next(); }); }
          });
        } else next();
      });
    }, function () { cb(); });
  });
}

function isSafeUsable(safe, forbiddenObj) {
  if (!validMx(safe)) return false;
  if (forbiddenObj[safe] === true) return false;
  return true;
}

/* ----- Reconcile pass ----- */
function reconcile(tip) {
  if (g_busy && (nowMs() - g_busyAt) < 120000) return;
  g_busy = true; g_busyAt = nowMs(); g_vaultLocked = false;
  function finish() { writeStatus(tip, function () { g_busy = false; }); }

  cfgSet("last_tip", "" + tip, function () {
    ensureTables(function () {
      g_tablesReady = true;
      maybeHandleReset(function () {
        loadAtRisk(function () {
          cfgGet("notify", "1", function (nv) {
            notifyOn = (nv === "1");
            cfgGet("auto_collect_safe", "0", function (acs) {
              var autoCollectSafe = (acs === "1");
              cfgGet("enabled", "0", function (ev) {
                var rescueEnabled = (ev === "1");
                cfgGet("safe_address", null, function (safe) {
                  getFcScanAddresses(function (fcAddrs) {
                    getAddressSets(function (sets) {
                      detectFutureCash(tip, sets.ownDefault, fcAddrs, function () {
                        // A SAFE bare-collect requires a fresh, successful audit (else we can't trust the
                        // payout is safe). Rescue (collect+sweep) requires a usable safe address AND an
                        // unlocked vault, checked BEFORE collecting so an at-risk/unknown coin is only
                        // pulled onto its exposed address when a sweep can immediately follow.
                        cfgGet("audit_ok", "0", function (aok) {
                          cfgGet("audit_at", "0", function (aat) {
                            var auditFresh = (aok === "1") && ((nowMs() - toInt(aat)) < AUDIT_FRESH_MS);
                            var safeUsable = safe && isSafeUsable(safe, sets.allTracked);
                            function proceed(canSweep) {
                              collectMatured(tip, autoCollectSafe, rescueEnabled, auditFresh, canSweep, function () {
                                reconcileCollects(tip, function () {
                                  detectCollectedForSweep(tip, function () {
                                    function afterSweep() { reconcileSweeps(tip, safe, function () { finish(); }); }
                                    if (canSweep) sweepPending(tip, safe, afterSweep);
                                    else afterSweep();
                                  });
                                });
                              });
                            }
                            if (rescueEnabled && safeUsable) {
                              vaultLocked(function (locked) {
                                g_vaultLocked = locked;
                                if (locked && !g_lockNotified) { g_lockNotified = true; logMsg("warn", "Vault locked — rescue paused until you unlock it", function () { proceed(false); }); }
                                else { if (!locked) g_lockNotified = false; proceed(!locked); }
                              });
                            } else { proceed(false); }
                          });
                        });
                      });
                    });
                  });
                });
              });
            });
          });
        });
      });
    });
  });
}

/* ----- UI-facing API ----- */
function setSafeAddress(addr, cb) {
  addr = String(addr || "").trim();
  if (!validMx(addr)) { cb({ ok: false, error: "Not a valid Mx address (must start with Mx)." }); return; }
  var localErr = "That address belongs to THIS node. Use an EXTERNAL wallet (a different node/seed) with fresh keys.";
  getAddressSets(function (sets) {
    if (sets.allTracked[addr] === true) { cb({ ok: false, error: localErr }); return; }
    addressIsLocal(addr, function (local) {
      if (local) { cb({ ok: false, error: localErr }); return; }
      cfgSet("safe_address", addr, function () {
        cfgGet("safe_address", null, function (rb) {
          if (rb !== addr) { cb({ ok: false, error: "Write did NOT persist (keypair storage is failing on this node)." }); return; }
          logMsg("info", "Safe address set to " + short(addr), function () { cb({ ok: true }); });
        });
      });
    });
  });
}
function storageSelfTest(cb) {
  var token = "t" + nowMs();
  cfgSet("kp_selftest", token, function () { cfgGet("kp_selftest", null, function (rb) { cb(rb === token); }); });
}
function setRescueEnabled(on, cb) {
  if (on) {
    cfgGet("safe_address", null, function (safe) {
      if (!safe) { cb({ ok: false, error: "Set a safe address before enabling rescue." }); return; }
      cfgSet("enabled", "1", function () { logMsg("info", "At-risk rescue ENABLED", function () { cb({ ok: true }); }); });
    });
  } else { cfgSet("enabled", "0", function () { logMsg("info", "At-risk rescue DISABLED", function () { cb({ ok: true }); }); }); }
}
function setAutoCollectSafe(on, cb) { cfgSet("auto_collect_safe", on ? "1" : "0", function () { logMsg("info", "Auto-collect safe stakes " + (on ? "ON" : "OFF"), function () { if (cb) cb({ ok: true }); }); }); }
function setNotify(on, cb) { cfgSet("notify", on ? "1" : "0", function () { if (cb) cb({ ok: true }); }); }

// Write the at-risk address set (called by the page after it runs the KeyUses audit).
function setAtRiskAddrs(addrArray, cb) {
  var arr = isArr(addrArray) ? addrArray : [];
  cfgSet("atrisk_addrs", JSON.stringify(arr), function () {
    cfgSet("audit_at", "" + nowMs(), function () { logMsg("info", "Audit updated: " + arr.length + " at-risk address(es)", function () { if (cb) cb({ ok: true }); }); });
  });
}

// Create (lock) a FutureCash payment: lock `amount` of `tokenid` until `blocks` from now, payable
// to `payoutHex` (a 0x address — the caller resolves it, e.g. from getaddress for self, or
// checkaddress for a recipient Mx). cb({ok}|{ok:false,error}).
function createFutureCash(amount, tokenid, blocks, payoutHex, cb) {
  var amt = Number(amount), blk = parseInt(blocks, 10);
  if (!(amt > 0)) { cb({ ok: false, error: "Enter a positive amount." }); return; }
  if (!(blk > 0)) { cb({ ok: false, error: "Enter a positive lock duration (blocks)." }); return; }
  if (!/^0x[0-9a-fA-F]{2,}$/.test(String(payoutHex || ""))) { cb({ ok: false, error: "Payout address unresolved." }); return; }
  var tok = tokenid || "0x00";
  ensureScriptRegistered(function (contract) {
    if (!contract) { cb({ ok: false, error: "Could not register the FutureCash contract." }); return; }
    mcmd("block", function (b) {
      var tip = b && b.response && parseInt(b.response.block, 10);
      if (!tip) { cb({ ok: false, error: "Could not read the chain tip." }); return; }
      var matBlock = tip + blk;
      var state = '{"0":"0xFF","1":"' + matBlock + '","2":"' + payoutHex + '","3":"' + nowMs() + '","4":"' + blk + '"}';
      var cmd = "send amount:" + amount + " address:" + contract + (isMinima(tok) ? "" : " tokenid:" + tok) + " state:" + state;
      mcmd(cmd, function (res) {
        var arr = isArr(res) ? res : [res], r = arr[0];
        if (r && r.pending) { cb({ ok: false, error: "Pending — approve in your node's Pending Actions (READ mode)." }); return; }
        if (r && r.status) { logMsg("info", "Locked " + amount + " " + tokLabel(tok) + " until block " + matBlock, function () { cb({ ok: true, matBlock: matBlock }); }); }
        else { cb({ ok: false, error: (r && r.error) || "Send failed." }); }
      });
    });
  });
}

/* ----- Retire reused addresses -----
 * Minima routes ALL automatic change through Wallet.getDefaultAddress() = a random pick from the
 * node's default addresses (defaultaddress<>0). There is no "avoid" flag and `send` has no change:
 * param, so change keeps landing on reused (forgeable) addresses. We can't heal a reused address in
 * place (the leaf is already exposed), but we CAN stop the node ever funding it again: `newscript`
 * with the address's own script removes the default row and re-adds it as a NON-default, watch-only
 * script (defaultaddress=0, track=1). getDefaultAddress (DB-backed) then never selects it, while the
 * coin stays visible (and the private key stays in the keys table, so a straggler is still
 * sweepable). Moves NO funds. NOTE: survives restarts (DB) but NOT a full reseed-from-seed
 * (derivation is deterministic — the defaults regenerate), so re-run this after any reinstall. */

// Read one scripts row for an address (response is a single object when queried by address).
function scriptRowFor(addr, cb) {
  mcmd("scripts address:" + addr, function (r) {
    var resp = r && r.response;
    var s = (resp && !isArr(resp)) ? resp : (isArr(resp) && resp.length ? resp[0] : null);
    cb((s && s.script) ? s : null);
  });
}

// List the node's OWN reused addresses (from the audit's atrisk_addrs), deduped, each with whether
// it's still an active default (needs retiring) and its current unspent balance. cb([{addr,mx,isDefault,balance,script}]).
function listReusedDefaults(cb) {
  cfgGet("atrisk_addrs", "[]", function (raw) {
    var arr = []; try { arr = JSON.parse(raw); } catch (e) { arr = []; }
    if (!isArr(arr)) arr = [];
    var out = [], seen = {};
    eachSeries(arr, function (a, idx, next) {
      scriptRowFor(a, function (s) {
        if (!s || !s.address) { next(); return; }
        var key = String(s.address).toLowerCase();
        if (seen[key]) { next(); return; }         // dedupe hex+Mx forms of the same address
        seen[key] = true;
        // Only our own addresses (has a publickey / SIGNEDBY script). Others (someone else's reused
        // payout we happen to track) are not ours to retire.
        var mine = s.publickey && s.publickey !== "0x00" || (s.script && /SIGNEDBY/i.test(s.script));
        if (!mine) { next(); return; }
        mcmd("coins address:" + s.address, function (cr) {
          var coins = (cr && isArr(cr.response)) ? cr.response : [];
          var bal = 0;
          for (var i = 0; i < coins.length; i++) { var c = coins[i]; if (c && c.spent !== true && isMinima(c.tokenid)) bal += Number(c.amount) || 0; }
          var anyCoin = 0; for (var j = 0; j < coins.length; j++) { if (coins[j] && coins[j].spent !== true) anyCoin++; }
          out.push({ addr: s.address, mx: s.miniaddress || "", isDefault: (s.default === true), balance: bal, coins: anyCoin, script: s.script });
          next();
        });
      });
    }, function () { cb(out); });
  });
}

// Count the node's live default change addresses (defaultaddress<>0). cb(n) or cb(-1) if unknown.
function countDefaults(cb) {
  mcmd("scripts", function (r) {
    if (!r || r.status !== true || !isArr(r.response)) { cb(-1); return; }
    var n = 0, arr = r.response;
    for (var i = 0; i < arr.length; i++) { if (arr[i] && arr[i].default === true) n++; }
    cb(n);
  });
}

// Retire ONE reused default address: confirm it's an active default, refuse while it still holds
// coins (sweep first), refuse if it would starve the change pool, flip it to watch-only non-default
// via newscript, then verify against the node. cb({ok}|{ok:false,error}).
function retireAddress(addr, cb) {
  scriptRowFor(addr, function (s) {
    if (!s) { cb({ ok: false, error: "Address not found on this node." }); return; }
    if (s.default !== true) { cb({ ok: false, error: "Not an active default change address (already retired, or not one of your defaults)." }); return; }
    var script = s.script;
    if (!/SIGNEDBY/i.test(script) || /"/.test(script)) { cb({ ok: false, error: "Unexpected script for a default address — not retiring." }); return; }
    var addrHex = s.address;
    mcmd("coins address:" + addrHex, function (cr) {
      // Fail SAFE: if the coins query didn't return cleanly, do NOT retire — a still-funded address
      // must be swept first, and a bad/empty response must never be read as "empty".
      if (!cr || cr.status !== true || !isArr(cr.response)) { cb({ ok: false, error: "Couldn't check this address's coins right now — try again in a moment." }); return; }
      var coins = cr.response, unspent = 0;
      for (var i = 0; i < coins.length; i++) { if (coins[i] && coins[i].spent !== true) unspent++; }
      if (unspent > 0) { cb({ ok: false, error: "This address still holds " + unspent + " coin(s). Sweep them to safety first (they're on an exposed key), then retire it." }); return; }
      // Pool-floor guard: never drop the change pool to where getDefaultAddress() has nothing to pick.
      countDefaults(function (nDef) {
        if (nDef < 0) { cb({ ok: false, error: "Couldn't check your change-address pool — try again." }); return; }
        if (nDef <= MIN_DEFAULTS_KEEP) { cb({ ok: false, error: "Keep at least " + MIN_DEFAULTS_KEEP + " change addresses. Restart your node to generate fresh clean ones, then retire more." }); return; }
        // Flip to watch-only non-default. newscript removes the existing (default) row then re-adds
        // the same script with defaultaddress=0, track=true.
        mcmd('newscript trackall:true script:"' + script + '"', function (nr) {
          if (nr && nr.pending) { cb({ ok: false, error: "Pending — this dapp is in READ mode. Grant WRITE in MiniHub, then retry." }); return; }
          if (!nr || !nr.status) { cb({ ok: false, error: (nr && nr.error) || "Retire command failed." }); return; }
          scriptRowFor(addrHex, function (v) {
            if (v && v.default === true) { cb({ ok: false, error: "Retire didn't take effect — the address is still a default." }); return; }
            logMsg("info", "Retired reused default " + short(addrHex) + " — off the change rotation, kept watch-only", function () { cb({ ok: true }); });
          });
        });
      });
    });
  });
}

function clearAllState(cb) {
  var token = "" + nowMs();
  var keys = ["enabled", "auto_collect_safe", "last_tip", "last_action", "write_confirmed", "fc_status", "fc_log", "script_address", "reset_done"];
  var i = 0;
  function nextKey() {
    if (i >= keys.length) {
      g_vaultLocked = false; g_lockNotified = false; g_fcCoins = {};
      cfgSet("reset_request", token, function () { if (cb) cb({ ok: true }); });
      return;
    }
    var k = keys[i]; i++;
    cfgSet(k, "", function () { nextKey(); });
  }
  nextKey();
}

function maybeHandleReset(cb) {
  cfgGet("reset_request", null, function (req) {
    if (!req) { cb(); return; }
    cfgGet("reset_done", null, function (done) {
      if (req === done) { cb(); return; }
      msql("DELETE FROM fc_sweep WHERE status='SWEPT' OR status='TAKEN'", function () {
        msql("DELETE FROM fc_collect WHERE status='DETECTED' OR status='SWEEP_QUEUED' OR status='COLLECTED_SAFE'", function () {
          g_vaultLocked = false; g_lockNotified = false; g_fcCoins = {};
          cfgSet("reset_done", req, function () { logMsg("info", "History reset — in-flight rescues kept", function () { cb(); }); });
        });
      });
    });
  });
}

function countByStatus(table, cb) {
  msql("SELECT status, COUNT(*) AS C FROM " + table + " GROUP BY status", function (r) {
    var o = {}, rows = (r && r.rows) || [];
    for (var i = 0; i < rows.length; i++) o[rows[i].STATUS] = toInt(rows[i].C);
    cb(o);
  });
}

function getSnapshot(cb) {
  var snap = {};
  cfgGet("safe_address", null, function (v1) { snap.safe = v1;
  cfgGet("enabled", "0", function (v2) { snap.rescueEnabled = (v2 === "1");
  cfgGet("auto_collect_safe", "0", function (v2b) { snap.autoCollectSafe = (v2b === "1");
  cfgGet("notify", "1", function (v3) { snap.notify = (v3 === "1");
  cfgGet("script_address", null, function (v4) { snap.scriptAddr = v4;
  cfgGet("last_action", null, function (la) { snap.lastAction = la;
  cfgGet("audit_at", null, function (aa) { snap.auditAt = aa ? Number(aa) : null;
  cfgGet("fc_status", "{}", function (stRaw) {
    var st = {}; try { st = JSON.parse(stRaw) || {}; } catch (e) { st = {}; }
    snap.lastTip = (st.lastTip != null) ? st.lastTip : null;
    snap.counts = st;
    cfgGet("fc_log", "[]", function (lgRaw) {
      var lg = []; try { lg = JSON.parse(lgRaw) || []; } catch (e) { lg = []; }
      snap.log = isArr(lg) ? lg : [];
      cfgGet("write_confirmed", null, function (wc) {
        snap.mode = (wc === "0") ? "READ" : "WRITE";
        cb(snap);
      });
    });
  }); }); }); }); }); }); }); });
}
