// Runs the dashboard's preset logic (extracted from web/dashboard.html) and checks that presets are exclusive:
// applying B after A leaves the same settings as applying B from the defaults, and Restore defaults returns the defaults.
const fs = require('fs');
const html = fs.readFileSync(__dirname + '/../web/dashboard.html', 'utf8');
const block = html.slice(html.indexOf('const DEFAULTS='), html.indexOf('const applyPreset='));
const { DEFAULTS, presets, presetPlan } = new Function(block + '; return {DEFAULTS,presets,presetPlan};')();
const apply = (state, [label, , fields, full]) => { const cur = k => state[k] ?? ''; const next = { ...state };
  for (const [k, v] of presetPlan(fields, full, cur)) next[k] = v; return next; };
let fail = 0; const ok = (c, m) => { console.log((c ? 'PASS ' : 'FAIL ') + m); if (!c) fail++; };
const base = { ...DEFAULTS };
const names = presets.map(p => p[0]);
ok(names.some(n => n.startsWith('HA / Mesh')) && names.some(n => n.startsWith('Standalone')) && names.some(n => n.startsWith('Tor')), 'HA / Mesh, Standalone and Tor presets are all present');
for (const a of presets) for (const b of presets) {
  const viaA = apply(apply(base, a), b), direct = apply(base, b);
  ok(JSON.stringify(viaA) === JSON.stringify(direct), `${a[0]} then ${b[0]} equals ${b[0]} alone`);
}
for (const p of presets) { const r = apply(apply(base, p), presets.at(-1)); ok(JSON.stringify(r) === JSON.stringify(DEFAULTS), `Restore defaults after ${p[0]} returns the defaults`); }
const hand = { ...base, ZH_UPSTREAMS: '9.9.9.9', ZH_CACHE_MIN_TTL: '60', ZH_PRIVACY: '1' };
const after = apply(hand, presets.find(p => p[0].startsWith('Tor')));
ok(after.ZH_UPSTREAMS.startsWith('tls://') , 'Tor preset sets its own upstreams over the defaults');
const handThenStand = apply(hand, presets.find(p => p[0].startsWith('Standalone')));
ok(handThenStand.ZH_UPSTREAMS === '9.9.9.9' && handThenStand.ZH_PRIVACY === '1', 'a hand-typed upstream and privacy level survive a preset that does not own them');
console.log(fail ? 'FAILED' : 'ALL PASS'); process.exit(fail ? 1 : 0);
