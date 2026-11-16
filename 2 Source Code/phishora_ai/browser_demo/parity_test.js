// Checks that the JavaScript port reproduces the Python features, probabilities and TreeSHAP values.
// Usage: python scripts/export_browser_demo.py && node browser_demo/parity_test.js
const fs = require("fs");
const P = require("./phishora-core.js");
const C = JSON.parse(fs.readFileSync(__dirname + "/phishora_data.json"));
const M = JSON.parse(fs.readFileSync(__dirname + "/model.json"));
P.init(C, M);
const ref = JSON.parse(fs.readFileSync(__dirname + "/parity_ref.json"));
let featBad = 0, probBad = 0, shapBad = 0, errBad = 0, maxP = 0, maxS = 0; const ex = [];
for (const r of ref) {
  let out;
  try { out = P.predict(r.url); } catch (e) { if (!r.error) { errBad++; ex.push(["jserr", r.url, e.message]); } continue; }
  if (r.error) { errBad++; ex.push(["pyerr", r.url, r.error]); continue; }
  for (const k of Object.keys(r.f)) if (Math.abs(r.f[k] - out.features[k]) > 1e-9) { featBad++; ex.push(["feat", r.url, k, r.f[k], out.features[k]]); break; }
  const dp = Math.abs(r.p - out.prob); maxP = Math.max(maxP, dp); if (dp > 1e-5) probBad++;
  const ds = Math.max(...r.c.map((v, i) => Math.abs(v - out.contribs[i].contribution))); maxS = Math.max(maxS, ds); if (ds > 1e-3) shapBad++;
}
const res = { n: ref.length, featBad, probBad, shapBad, errBad, maxP, maxS };
console.log(res);
fs.writeFileSync(__dirname + "/parity_result.json", JSON.stringify(res, null, 1));
console.log(ex.slice(0, 12));
