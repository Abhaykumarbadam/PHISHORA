/* Phishora AI - Stage 1 in the browser.
 * A line-by-line port of phishora/url_utils.py, brand.py, features.py and the
 * XGBoost/TreeSHAP inference used by the Python application. Parity with the
 * Python implementation is checked by demo/parity_test.js.
 */
(function (root) {
  "use strict";
  let C = null, MODEL = null, RULES, WILD, EXC, BRANDS, SHORT, SHORTENERS, STLDS;

  function init(constants, model) {
    C = constants; MODEL = model;
    RULES = new Set(C.psl.rules); WILD = new Set(C.psl.wildcards); EXC = new Set(C.psl.exceptions);
    BRANDS = C.brand_order.map((b) => [b, C.brands[b]]);
    SHORT = new Set(C.short_brands); SHORTENERS = new Set(C.shorteners); STLDS = new Set(C.suspicious_tlds);
  }

  class InvalidURLError extends Error {}
  const cps = (s) => Array.from(s);                         // code points, like Python str
  const plen = (s) => cps(s).length;
  const count = (s, sub) => { if (!sub) return 0; let n = 0, i = 0; while ((i = s.indexOf(sub, i)) !== -1) { n++; i += sub.length; } return n; };
  const isDigit = (c) => /\p{Nd}/u.test(c);
  const isAlpha = (c) => /\p{L}/u.test(c);
  const isAlnum = (c) => /[\p{L}\p{N}]/u.test(c);

  // ------------------------------------------------------------------ urlsplit (Python semantics)
  function urlsplit(url) {
    let scheme = "", rest = url;
    const m = /^([a-zA-Z][a-zA-Z0-9+.-]*):/.exec(url);
    if (m) { scheme = m[1].toLowerCase(); rest = url.slice(m[0].length); }
    let netloc = "";
    if (rest.startsWith("//")) {
      rest = rest.slice(2);
      const end = rest.search(/[/?#]/);
      netloc = end === -1 ? rest : rest.slice(0, end);
      rest = end === -1 ? "" : rest.slice(end);
    }
    let fragment = "", query = "";
    let k = rest.indexOf("#"); if (k !== -1) { fragment = rest.slice(k + 1); rest = rest.slice(0, k); }
    k = rest.indexOf("?"); if (k !== -1) { query = rest.slice(k + 1); rest = rest.slice(0, k); }
    return { scheme, netloc, path: rest, query, fragment };
  }
  function netlocParts(netloc) {
    const at = netloc.lastIndexOf("@");
    const userinfo = at === -1 ? "" : netloc.slice(0, at);
    let hostport = at === -1 ? netloc : netloc.slice(at + 1);
    let username = null, password = null;
    if (at !== -1) { const c = userinfo.indexOf(":"); username = c === -1 ? userinfo : userinfo.slice(0, c); password = c === -1 ? null : userinfo.slice(c + 1); }
    let hostname, portStr = null;
    if (hostport.startsWith("[")) {
      const e = hostport.indexOf("]");
      hostname = hostport.slice(1, e === -1 ? undefined : e);
      const after = e === -1 ? "" : hostport.slice(e + 1);
      if (after.startsWith(":")) portStr = after.slice(1);
    } else {
      const c = hostport.indexOf(":");
      hostname = c === -1 ? hostport : hostport.slice(0, c);
      if (c !== -1) portStr = hostport.slice(c + 1);
    }
    hostname = hostname.toLowerCase();
    let port = null;
    if (portStr !== null && portStr !== "") {
      if (!/^\d+$/.test(portStr)) throw new InvalidURLError("Invalid port number");
      port = parseInt(portStr, 10);
      if (port > 65535) throw new InvalidURLError("Invalid port number");
    }
    return { hostname, port, username, password };
  }

  // ------------------------------------------------------------------ IP detection
  function isIPv4(h) {
    const p = h.split(".");
    return p.length === 4 && p.every((x) => /^(0|[1-9]\d{0,2})$/.test(x) && Number(x) <= 255);
  }
  function isIPv6(h) {
    if (!h.includes(":") || !/^[0-9a-fA-F:.]+$/.test(h)) return false;
    if ((h.match(/::/g) || []).length > 1) return false;
    let parts = h.split(":");
    if (parts[parts.length - 1].includes(".")) { if (!isIPv4(parts.pop())) return false; parts.push("0", "0"); }
    const hasDouble = h.includes("::");
    const groups = parts.filter((x) => x !== "");
    if (groups.some((g) => g.length > 4)) return false;
    return hasDouble ? groups.length < 8 : groups.length === 8;
  }
  function isIpAddress(host) {
    host = host.replace(/^\[+|\]+$/g, "");
    if (isIPv4(host) || isIPv6(host)) return true;
    return /^0x[0-9a-fA-F]{8}$/.test(host) || /^\d{8,10}$/.test(host);
  }

  // ------------------------------------------------------------------ Public Suffix List
  function splitHost(host) {
    host = host.replace(/^\.+|\.+$/g, "").toLowerCase();
    if (!host) return ["", "", ""];
    const labels = host.split(".");
    let suffixLen = 1;
    for (let i = 0; i < labels.length; i++) {
      const cand = labels.slice(i).join(".");
      if (EXC.has(cand)) { suffixLen = labels.length - i - 1; break; }
      if (RULES.has(cand)) { suffixLen = labels.length - i; break; }
      const parent = labels.slice(i + 1).join(".");
      if (parent && WILD.has(parent)) { suffixLen = labels.length - i; break; }
    }
    if (suffixLen >= labels.length) return ["", labels.length === 1 ? labels[0] : "", host];
    const n = labels.length;
    return [labels.slice(0, n - suffixLen - 1).join("."), labels[n - suffixLen - 1], labels.slice(n - suffixLen).join(".")];
  }

  function toPunycodeHost(host) {
    try { return new URL("http://" + host).hostname; } catch (e) { throw new InvalidURLError("Host name contains invalid characters"); }
  }

  // ------------------------------------------------------------------ normalisation
  function normalizeUrl(raw) {
    if (raw === null || raw === undefined) throw new InvalidURLError("No URL supplied");
    let url = String(raw).trim().replace(/^['"<>]+|['"<>]+$/g, "").trim();
    if (!url) throw new InvalidURLError("Empty URL");
    if (plen(url) > 4096) throw new InvalidURLError("URL is longer than 4096 characters");
    if (/[ \t\n\r]/.test(url)) url = url.replace(/ /g, "%20").replace(/[\t\n\r]/g, "");
    if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(url)) url = "http://" + url.replace(/^\/+/, "");
    const parts = urlsplit(url);
    const scheme = parts.scheme;
    if (scheme !== "http" && scheme !== "https") throw new InvalidURLError(`Unsupported scheme '${scheme}': only http and https are analysed`);
    const np = netlocParts(parts.netloc);
    let host = np.hostname.replace(/\.+$/, "");
    if (!host || (!host.includes(".") && !isIpAddress(host) && host !== "localhost")) throw new InvalidURLError("URL does not contain a valid host name");
    if (!/^[a-z0-9.\-_\[\]:]+$/.test(host)) host = toPunycodeHost(host);
    let netloc = host;
    if (host.includes(":") && !host.startsWith("[")) netloc = `[${host}]`;
    const port = np.port;
    if (port && !((scheme === "http" && port === 80) || (scheme === "https" && port === 443))) netloc = `${netloc}:${port}`;
    if (np.username || np.password) {
      let ui = np.username || "";
      if (np.password) ui += ":" + np.password;
      netloc = `${ui}@${netloc}`;
    }
    const path = parts.path || "/";
    return `${scheme}://${netloc}${path}${parts.query ? "?" + parts.query : ""}`;
  }

  function parseUrl(raw) {
    const url = normalizeUrl(raw);
    const parts = urlsplit(url);
    let np; try { np = netlocParts(parts.netloc); } catch (e) { np = { hostname: "", port: null }; }
    const host = np.hostname;
    const ip = isIpAddress(host);
    const [sub, dom, suf] = ip ? ["", host, ""] : splitHost(host);
    const registered = ip ? host : (suf ? `${dom}.${suf}` : dom);
    return { url, scheme: parts.scheme, host, port: np.port, path: parts.path || "/", query: parts.query,
             subdomain: sub, domain: dom, suffix: suf, isIp: ip, registeredDomain: registered };
  }

  // ------------------------------------------------------------------ brands
  const HOMO = { "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "9": "g", "@": "a", "$": "s", "!": "i", "|": "l" };
  const deconfuse = (t) => cps(t.toLowerCase()).map((c) => HOMO[c] || c).join("").split("rn").join("m").split("vv").join("w");
  function levenshtein(a, b) {
    a = cps(a); b = cps(b);
    if (a.join("") === b.join("")) return 0;
    if (a.length < b.length) [a, b] = [b, a];
    let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
    for (let i = 1; i <= a.length; i++) {
      const cur = [i];
      for (let j = 1; j <= b.length; j++) cur.push(Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] !== b[j - 1] ? 1 : 0)));
      prev = cur;
    }
    return prev[prev.length - 1];
  }
  const isOfficial = (brand, rd) => { rd = rd.toLowerCase(); return (C.brands[brand] || []).some((d) => rd === d || rd.endsWith("." + d)); };
  function brandsMentioned(text) {
    const low = text.toLowerCase();
    const toks = new Set(low.split(/[^a-z0-9]+/).filter(Boolean));
    const found = new Set();
    for (const [b] of BRANDS) { if (SHORT.has(b) ? toks.has(b) : low.includes(b)) found.add(b); }
    return found;
  }
  function analyseUrlBrands(sub, label, pq, rd) {
    const mentioned = brandsMentioned(`${sub} ${pq} ${label}`);
    const impersonated = [...mentioned].filter((b) => !isOfficial(b, rd)).sort();
    let look = null, dist = null;
    const lab = deconfuse(label);
    for (const [b] of BRANDS) {
      if (b.length < 5 || isOfficial(b, rd)) continue;
      const d = levenshtein(lab, b);
      const thr = b.length <= 6 ? 1 : 2;
      if ((d > 0 && d <= thr) || (lab === b && label.toLowerCase() !== b)) {
        if (dist === null || d < dist) { look = b; dist = d; }
      }
    }
    return { impersonated, lookalikeOf: look };
  }

  // ------------------------------------------------------------------ features
  function entropy(s) {
    const a = cps(s); if (!a.length) return 0;
    const m = new Map(); a.forEach((c) => m.set(c, (m.get(c) || 0) + 1));
    let h = 0; for (const v of m.values()) { const p = v / a.length; h -= p * Math.log2(p); }
    return h;
  }
  const EMAIL_RE = /[\p{L}\p{N}_.+-]+@[\p{L}\p{N}_-]+\.[\p{L}\p{N}_.-]+/u;

  function extractFeatures(raw) {
    const p = parseUrl(raw);
    const host = p.host;
    const hasWww = host.startsWith("www.");
    const hostCore = hasWww ? host.slice(4) : host;
    const pq = p.path + (p.query ? "?" + p.query : "");
    const core = hostCore + pq;
    const coreC = cps(core);
    const n = Math.max(coreC.length, 1);
    const tokens = core.split(/[^a-zA-Z0-9]+/).filter(Boolean);
    const subLabels = p.subdomain ? p.subdomain.split(".").filter((s) => s && s !== "www") : [];
    const segs = p.path.split("/").filter(Boolean);
    const lowCore = core.toLowerCase();
    const brand = p.isIp ? null : analyseUrlBrands(p.subdomain, p.domain, pq, p.registeredDomain);
    const consRuns = p.isIp ? [] : (p.domain.toLowerCase().match(/[bcdfghjklmnpqrstvwxz]+/g) || []);
    const tldLast = p.suffix ? p.suffix.split(".").pop() : "";
    const lowPath = p.path.toLowerCase();
    const f = {
      url_length: coreC.length, host_length: plen(hostCore), path_length: plen(p.path), query_length: plen(p.query),
      domain_label_length: plen(p.domain), tld_length: plen(p.suffix),
      num_dots_host: count(hostCore, "."), num_subdomains: subLabels.length,
      num_hyphens_host: count(host, "-"), num_hyphens_path: count(pq, "-"),
      num_slashes: count(p.path, "/"), path_depth: segs.length,
      num_query_params: p.query ? p.query.split("&").filter((q) => q.includes("=")).length : 0,
      num_at: count(p.url, "@"), num_equals: count(pq, "="), num_ampersand: count(pq, "&"), num_percent: count(pq, "%"),
      num_underscore: count(core, "_"), num_tilde: count(core, "~"),
      num_digits_host: cps(hostCore).filter(isDigit).length, num_digits_path: cps(pq).filter(isDigit).length,
      digit_ratio: coreC.filter(isDigit).length / n, letter_ratio: coreC.filter(isAlpha).length / n,
      special_char_ratio: coreC.filter((c) => !isAlnum(c)).length / n,
      host_entropy: entropy(hostCore), url_entropy: entropy(core),
      longest_token: tokens.reduce((a, t) => Math.max(a, t.length), 0),
      avg_token_length: tokens.length ? tokens.reduce((a, t) => a + t.length, 0) / tokens.length : 0,
      max_consonant_run: consRuns.reduce((a, r) => Math.max(a, r.length), 0),
      has_ip: p.isIp ? 1 : 0, has_port: (p.port !== null && p.port !== 80 && p.port !== 443) ? 1 : 0,
      is_https: p.scheme === "https" ? 1 : 0, has_www: hasWww ? 1 : 0,
      suspicious_tld: STLDS.has(tldLast) ? 1 : 0,
      is_shortener: (SHORTENERS.has(p.registeredDomain) || SHORTENERS.has(host)) ? 1 : 0,
      has_punycode: host.includes("xn--") ? 1 : 0,
      suspicious_keywords: C.suspicious_keywords.reduce((a, k) => a + count(lowCore, k), 0),
      brand_impersonation: brand ? brand.impersonated.length : 0,
      brand_lookalike: brand && brand.lookalikeOf ? 1 : 0,
      double_slash_path: p.path.includes("//") ? 1 : 0,
      suspicious_extension: C.suspicious_extensions.some((e) => lowPath.endsWith(e)) ? 1 : 0,
      email_in_url: (EMAIL_RE.test(pq) || pq.toLowerCase().includes("email=")) ? 1 : 0,
    };
    return { parsed: p, features: f, brand };
  }

  // ------------------------------------------------------------------ XGBoost inference + exact TreeSHAP
  function marginOf(x) {
    let s = MODEL.base_margin;
    for (const t of MODEL.trees) {
      let j = 0;
      while (t.l[j] !== -1) j = (x[t.f[j]] < t.c[j]) ? t.l[j] : t.r[j];
      s += t.c[j];
    }
    return s;
  }
  function treeShap(t, x, phi) {
    const maxd = 64;
    const recurse = (node, ud, pf, pz, po, parentZero, parentOne, parentFeat) => {
      const fi = pf.slice(0, ud + 1).concat(Array(maxd).fill(0)), zf = pz.slice(0, ud + 1).concat(Array(maxd).fill(0)),
        of = po.slice(0, ud + 1).concat(Array(maxd).fill(0)), pw = parentOne.pw.slice(0, ud + 1).concat(Array(maxd).fill(0));
      // extend
      fi[ud] = parentFeat; zf[ud] = parentZero; of[ud] = parentOne.v; pw[ud] = ud === 0 ? 1 : 0;
      for (let i = ud - 1; i >= 0; i--) { pw[i + 1] += parentOne.v * pw[i] * (i + 1) / (ud + 1); pw[i] = parentZero * pw[i] * (ud - i) / (ud + 1); }
      if (t.l[node] === -1) {
        for (let i = 1; i <= ud; i++) {
          const one = of[i], zero = zf[i];
          let next = pw[ud], total = 0;
          for (let k = ud - 1; k >= 0; k--) {
            if (one !== 0) { const tmp = next * (ud + 1) / ((k + 1) * one); total += tmp; next = pw[k] - tmp * zero * ((ud - k) / (ud + 1)); }
            else total += (pw[k] / zero) / ((ud - k) / (ud + 1));
          }
          phi[fi[i]] += total * (one - zero) * t.c[node];
        }
        return;
      }
      const split = t.f[node];
      const hot = x[split] < t.c[node] ? t.l[node] : t.r[node];
      const cold = hot === t.l[node] ? t.r[node] : t.l[node];
      const w = t.h[node];
      let inZero = 1, inOne = 1, d = ud;
      let pi = 0; while (pi <= d && fi[pi] !== split) pi++;
      if (pi !== d + 1) {
        inZero = zf[pi]; inOne = of[pi];
        // unwind
        let next = pw[d];
        for (let i = d - 1; i >= 0; i--) {
          if (inOne !== 0) { const tmp = pw[i]; pw[i] = next * (d + 1) / ((i + 1) * inOne); next = tmp - pw[i] * inZero * (d - i) / (d + 1); }
          else pw[i] = (pw[i] * (d + 1)) / (inZero * (d - i));
        }
        for (let i = pi; i < d; i++) { fi[i] = fi[i + 1]; zf[i] = zf[i + 1]; of[i] = of[i + 1]; }
        d -= 1;
      }
      recurse(hot, d + 1, fi, zf, of, t.h[hot] / w * inZero, { v: inOne, pw }, split);
      recurse(cold, d + 1, fi, zf, of, t.h[cold] / w * inZero, { v: 0, pw }, split);
    };
    recurse(0, 0, [], [], [], 1, { v: 1, pw: [] }, -1);
  }
  function predict(raw) {
    const ex = extractFeatures(raw);
    const names = C.model_features;
    const x = names.map((nm) => Math.fround(ex.features[nm]));
    const margin = marginOf(x);
    const prob = 1 / (1 + Math.exp(-margin));
    const phi = new Array(names.length + 1).fill(0);
    for (const t of MODEL.trees) treeShap(t, x, phi);
    const contribs = names.map((nm, i) => ({ feature: nm, value: ex.features[nm], contribution: phi[i] }));
    return { ...ex, x, margin, prob, contribs };
  }

  function compactModel(xgbJson) {
    const L = xgbJson.learner;
    const bs = parseFloat(L.learner_model_param.base_score);
    return {
      base_margin: Math.log(bs / (1 - bs)),
      trees: L.gradient_booster.model.trees.map((t) => ({
        l: t.left_children, r: t.right_children, f: t.split_indices,
        c: t.split_conditions.map(Math.fround), h: t.sum_hessian })),
    };
  }

  const api = { init, compactModel, normalizeUrl, parseUrl, extractFeatures, predict, InvalidURLError, splitHost };
  if (typeof module !== "undefined" && module.exports) module.exports = api; else root.Phishora = api;
})(typeof window !== "undefined" ? window : globalThis);
