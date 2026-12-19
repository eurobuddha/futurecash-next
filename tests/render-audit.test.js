// Run: node tests/render-audit.test.js   — loads the MiniDapp's guardian.js + ui.js in a sandbox and checks renderAudit for R1/R2/R5.
const fs = require('fs'), vm = require('vm'), assert = require('assert');
const dir = process.argv[2] || require('path').join(__dirname, '..');
const els = {};
const el = id => els[id] || (els[id] = { id, className: '', textContent: '', innerHTML: '', classList: { add(){}, remove(){} }, style: {} });
const ctx = { console, setTimeout(){}, clearTimeout(){}, setInterval(){}, Date, JSON, Math,
  MDS: { init(){}, cmd(){}, net: { GET(){} }, keypair: { get(){}, set(){} }, log(){} },
  document: { getElementById: el, querySelectorAll: () => [], addEventListener(){}, createElement: () => el('x') },
  window: {}, localStorage: { getItem(){ return null; }, setItem(){} } };
ctx.window = ctx;
vm.createContext(ctx);
for (const f of ['guardian.js', 'ui.js']) vm.runInContext(fs.readFileSync(dir + '/' + f, 'utf8'), ctx, { filename: f });
ctx.renderHarden = () => {}; ctx.refresh = () => {};
const REUSED = 'MxG0805Q5EG9QAAWFRZAD5CQ6RFZTBWVUDB635SH7J0KWBZAJ0TJD7831D1981U';
const TWICE  = 'MxG083RJNU1M0CMF0EGVMBB67GGRA755MV2RZ42W58QYMUF5D6VQMJG5TU2RKEV';
function render(rows, extra) {
  vm.runInContext('LAST_AUDIT = ' + JSON.stringify(Object.assign({ rows, full: true, badDest: null,
    anyRisk: rows.some(r => r.risk), maxReuse: Math.max(0, ...rows.map(r => r.reuseCount)) }, extra || {})) + '; renderAudit();', ctx);
  return { status: el('auditStatus'), table: el('keyTable').innerHTML };
}
// R1: reused once (count 1) and the live pair's count 3 are both red
for (const n of [1, 3]) {
  const r = render([{ i: 1, addr: REUSED, local: 5, sigs: 3, risk: true, reused: true, reuseCount: n }]);
  assert.match(r.status.className, /\berr\b/, 'reuse x' + n + ' must be red');
  assert.match(r.status.textContent, /Key re-use detected — move these funds now/);
  assert.doesNotMatch(r.status.textContent, /pruned|not public|latent|immediate loss/);
  assert.match(r.table, /<tr class="risk">/); assert.match(r.table, new RegExp('RE-USED ×' + n));
  assert.ok(r.table.includes(REUSED), 'full address in table (R5)');
}
// R2 (3.2.3): 2+ signatures is normal use, never amber.
// Older, uncheckable history (row.older): green + a calm note, neutral row.
let r = render([{ i: 1, addr: TWICE, local: 5, sigs: 2, risk: false, reused: false, reuseCount: 0, older: true },
                { i: 2, addr: 'MxONE', local: 5, sigs: 1, risk: false, reused: false, reuseCount: 0, older: false }],
               { witnessKnown: true });
assert.match(r.status.className, /\bok\b/); assert.doesNotMatch(r.status.className, /\bwarn\b/);
assert.match(r.status.textContent, /No key-reuse risk/);
assert.match(r.status.textContent, /1 of your addresses has signed more than once since before the witness archive begins \(block 1,169,000, Nov 2024\)/);
assert.doesNotMatch(r.status.textContent, /not proven safe/);
assert.match(r.table, /<tr class="">.*USED ×2/); assert.doesNotMatch(r.table, /class="warn"/); assert.match(r.table, /USED 1/);
assert.ok(r.table.includes(TWICE));
// coverage not reported by the server: the note says so
r = render([{ i: 1, addr: TWICE, local: 5, sigs: 3, risk: false, reused: false, reuseCount: 0, older: true }], { witnessKnown: false });
assert.match(r.status.className, /\bok\b/); assert.match(r.status.textContent, /did not report where its witness coverage begins/);
// fully checked (or block-mode) key used many times: plain green, no note
r = render([{ i: 1, addr: TWICE, local: 50, sigs: 40, risk: false, reused: false, reuseCount: 0, older: false }], { witnessKnown: true });
assert.match(r.status.className, /\bok\b/); assert.doesNotMatch(r.status.textContent, /Note:/);
// a verdict saved by 3.2.2 (no `older` flag): still green, with the note, never amber
r = render([{ i: 1, addr: TWICE, local: 5, sigs: 2, risk: false, reused: false, reuseCount: 0 }]);
assert.match(r.status.className, /\bok\b/); assert.match(r.status.textContent, /Note: 1 of your addresses/);
// counter risk only: red AT RISK, not the re-use headline
r = render([{ i: 1, addr: TWICE, local: 1, sigs: 2, risk: true, reused: false, reuseCount: 0 }]);
assert.match(r.status.className, /\berr\b/); assert.match(r.table, /<tr class="risk">.*AT RISK/);
assert.doesNotMatch(r.status.textContent, /move these funds now/);
// 0/1 signatures: green
r = render([{ i: 1, addr: 'MxA', local: 0, sigs: 0, risk: false, reused: false, reuseCount: 0 },
            { i: 2, addr: 'MxB', local: 1, sigs: 1, risk: false, reused: false, reuseCount: 0 }]);
assert.match(r.status.className, /\bok\b/); assert.match(r.table, /UNUSED/);
// bad destination shown in full
r = render([], { badDest: { addr: REUSED, count: 3 } });
assert.ok(r.status.textContent.includes(REUSED));
console.log('render-test: all assertions passed');
