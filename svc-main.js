/**
 * Future Cash guardian service entry (PURE ES5 — no async/await/Promise).
 * Concatenated after guardian.js at build time (build.sh) into a self-contained service.js.
 * Runs in the background whenever the node is up: audits (via the at-risk set the page writes),
 * detects matured FutureCash, collects safe ones (if opted in), collects+sweeps at-risk ones.
 */

function init() {
  ensureTables(function () {
    // Re-assert the contract script on every boot. Never gate this on the cached address: the cache
    // can survive a node restore that dropped the script, and without the script a collect builds an
    // invalid transaction that the chain silently rejects. registerFcScript checks the node's script
    // table first and only writes it when genuinely absent.
    registerFcScript(function (addr) {
      // Chain the two logs — logMsg is a read-modify-write on the shared fc_log, so firing both at
      // once would lose one of them.
      function started() {
        logMsg("info", "Future Cash guardian started", function () {
          mcmd("block", function (b) {
            var tip = b && b.response && parseInt(b.response.block, 10);
            if (tip) reconcile(tip);   // startup kick — resume in-flight work promptly
          });
        });
      }
      if (!addr) logMsg("error", "FutureCash contract script MISSING and could not be registered — collects will fail until this is fixed.", started);
      else started();
    });
  });
}

MDS.init(function (msg) {
  if (msg.event === "inited") {
    init();
  } else if (msg.event === "NEWBLOCK") {
    var tip = parseInt(msg.data.txpow.header.block, 10);
    if (tip) reconcile(tip);   // g_busy guards reentrancy
  } else if (msg.event === "NEWBALANCE") {
    cfgGet("last_tip", null, function (t) {
      var tip = parseInt(t, 10);
      if (tip) reconcile(tip);
    });
  }
});
