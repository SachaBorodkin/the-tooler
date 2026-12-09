/*
 * the-tooler: IT / infra utilities.
 * Everything runs client-side in the browser. Nothing is sent to any server,
 * no API keys, no third-party libraries.
 */
(function (root) {
  'use strict';

  /* ======================================================================
   * Pure helpers (no DOM). Exported for testing when run under Node.
   * ==================================================================== */

  function bytesToB64(bytes) {
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }

  function b64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function encodeBase64(str, urlSafe) {
    let s = bytesToB64(new TextEncoder().encode(str));
    if (urlSafe) s = s.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    return s;
  }

  // Accepts both standard and URL-safe alphabets, with or without padding.
  function decodeBase64(str) {
    let s = str.trim().replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    return new TextDecoder('utf-8', { fatal: true }).decode(b64ToBytes(s));
  }

  function sortKeys(v) {
    if (Array.isArray(v)) return v.map(sortKeys);
    if (v && typeof v === 'object') {
      const out = {};
      Object.keys(v).sort().forEach((k) => { out[k] = sortKeys(v[k]); });
      return out;
    }
    return v;
  }

  function humanDuration(totalSeconds) {
    let s = Math.abs(Math.round(totalSeconds));
    const units = [['d', 86400], ['h', 3600], ['m', 60], ['s', 1]];
    const parts = [];
    for (const [label, size] of units) {
      const n = Math.floor(s / size);
      if (n > 0) { parts.push(n + label); s -= n * size; }
      if (parts.length === 2) break;
    }
    return parts.length ? parts.join(' ') : '0s';
  }

  function decodeJwt(token) {
    const parts = token.trim().split('.');
    if (parts.length !== 3) throw new Error('A JWT has 3 dot-separated parts (header.payload.signature)');
    let header, payload;
    try { header = JSON.parse(decodeBase64(parts[0])); } catch (e) { throw new Error('Header is not valid base64url JSON'); }
    try { payload = JSON.parse(decodeBase64(parts[1])); } catch (e) { throw new Error('Payload is not valid base64url JSON'); }
    return { header, payload, signature: parts[2] };
  }

  /* ---- IPv4 / CIDR ---- */

  function parseIPv4(s) {
    const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s.trim());
    if (!m) return null;
    const o = m.slice(1).map(Number);
    if (o.some((x) => x > 255)) return null;
    return ((o[0] * 256 + o[1]) * 256 + o[2]) * 256 + o[3];
  }

  function ipToStr(n) {
    return [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
  }

  const SPECIAL_RANGES = [
    ['10.0.0.0', 8, 'Private (RFC 1918)'],
    ['172.16.0.0', 12, 'Private (RFC 1918)'],
    ['192.168.0.0', 16, 'Private (RFC 1918)'],
    ['100.64.0.0', 10, 'Carrier-grade NAT (RFC 6598)'],
    ['127.0.0.0', 8, 'Loopback'],
    ['169.254.0.0', 16, 'Link-local'],
    ['224.0.0.0', 4, 'Multicast'],
    ['240.0.0.0', 4, 'Reserved']
  ];

  function maskFromLen(len) {
    return len === 0 ? 0 : (0xFFFFFFFF << (32 - len)) >>> 0;
  }

  function cidrInfo(input) {
    const [ipPart, lenPart, extra] = input.trim().split('/');
    if (extra !== undefined) throw new Error('Use the form 192.168.1.0/24');
    const ip = parseIPv4(ipPart || '');
    if (ip === null) throw new Error('Invalid IPv4 address');
    let len = 32;
    if (lenPart !== undefined) {
      if (!/^\d{1,2}$/.test(lenPart) || Number(lenPart) > 32) throw new Error('Prefix length must be 0-32');
      len = Number(lenPart);
    }
    const mask = maskFromLen(len);
    const network = (ip & mask) >>> 0;
    const broadcast = (network | (~mask >>> 0)) >>> 0;
    const total = Math.pow(2, 32 - len);
    let first, last, usable;
    if (len <= 30) { first = network + 1; last = broadcast - 1; usable = total - 2; }
    else if (len === 31) { first = network; last = broadcast; usable = 2; }
    else { first = network; last = network; usable = 1; }

    let kind = 'Public';
    for (const [base, bits, label] of SPECIAL_RANGES) {
      const m = maskFromLen(bits);
      if (((network & m) >>> 0) === ((parseIPv4(base) & m) >>> 0)) { kind = label; break; }
    }
    return {
      address: ipToStr(ip),
      cidr: ipToStr(network) + '/' + len,
      network: ipToStr(network),
      broadcast: ipToStr(broadcast),
      netmask: ipToStr(mask),
      wildcard: ipToStr((~mask) >>> 0),
      firstHost: ipToStr(first),
      lastHost: ipToStr(last),
      totalAddresses: total,
      usableHosts: usable,
      kind
    };
  }

  /* ---- chmod ---- */

  function symbolicFromOctal(octal) {
    const bits = ['r', 'w', 'x'];
    let out = '';
    for (const ch of octal) {
      const n = Number(ch);
      for (let i = 0; i < 3; i++) out += (n & (4 >> i)) ? bits[i] : '-';
    }
    return out;
  }

  /* ---- cron ---- */

  const MONTH_NAMES = { JAN: 1, FEB: 2, MAR: 3, APR: 4, MAY: 5, JUN: 6, JUL: 7, AUG: 8, SEP: 9, OCT: 10, NOV: 11, DEC: 12 };
  const DOW_NAMES = { SUN: 0, MON: 1, TUE: 2, WED: 3, THU: 4, FRI: 5, SAT: 6 };
  const MONTH_LIST = ['', 'Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  const DOW_LIST = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
  const CRON_MACROS = {
    '@yearly': '0 0 1 1 *', '@annually': '0 0 1 1 *', '@monthly': '0 0 1 * *',
    '@weekly': '0 0 * * 0', '@daily': '0 0 * * *', '@midnight': '0 0 * * *', '@hourly': '0 * * * *'
  };

  function parseCronField(text, min, max, names, label) {
    const set = new Set();
    const fail = (msg) => { throw new Error(label + ': ' + msg); };
    const val = (tok) => {
      if (names && names[tok.toUpperCase()] !== undefined) return names[tok.toUpperCase()];
      if (!/^\d+$/.test(tok)) fail('"' + tok + '" is not a valid value');
      const n = Number(tok);
      if (n < min || n > max) fail(n + ' is outside ' + min + '-' + max);
      return n;
    };
    for (const part of text.split(',')) {
      if (part === '') fail('empty list item');
      const [rangePart, stepPart, extra] = part.split('/');
      if (extra !== undefined) fail('too many "/" in "' + part + '"');
      let step = 1;
      if (stepPart !== undefined) {
        if (!/^\d+$/.test(stepPart) || Number(stepPart) < 1) fail('invalid step "' + stepPart + '"');
        step = Number(stepPart);
      }
      let lo, hi;
      if (rangePart === '*') { lo = min; hi = max; }
      else if (rangePart.indexOf('-') !== -1) {
        const bounds = rangePart.split('-');
        if (bounds.length !== 2) fail('invalid range "' + rangePart + '"');
        lo = val(bounds[0]); hi = val(bounds[1]);
        if (lo > hi) fail('range "' + rangePart + '" is backwards');
      } else {
        lo = val(rangePart);
        hi = stepPart !== undefined ? max : lo;
      }
      for (let v = lo; v <= hi; v += step) set.add(v);
    }
    return set;
  }

  function parseCron(expr) {
    let e = expr.trim();
    if (CRON_MACROS[e.toLowerCase()]) e = CRON_MACROS[e.toLowerCase()];
    const f = e.split(/\s+/);
    if (f.length !== 5) throw new Error('Expected 5 fields: minute hour day-of-month month day-of-week');
    const dow = parseCronField(f[4], 0, 7, DOW_NAMES, 'Day of week');
    if (dow.has(7)) { dow.delete(7); dow.add(0); }
    return {
      raw: f,
      minute: parseCronField(f[0], 0, 59, null, 'Minute'),
      hour: parseCronField(f[1], 0, 23, null, 'Hour'),
      dom: parseCronField(f[2], 1, 31, null, 'Day of month'),
      month: parseCronField(f[3], 1, 12, MONTH_NAMES, 'Month'),
      dow,
      domStar: f[2].charAt(0) === '*',
      dowStar: f[4].charAt(0) === '*'
    };
  }

  function cronDayMatches(spec, d) {
    const domOk = spec.dom.has(d.getDate());
    const dowOk = spec.dow.has(d.getDay());
    // Vixie cron: if both day fields are restricted, either may match.
    return (spec.domStar || spec.dowStar) ? (domOk && dowOk) : (domOk || dowOk);
  }

  function cronNextRuns(spec, count, from) {
    const runs = [];
    const d = new Date(from.getTime());
    d.setSeconds(0, 0);
    d.setMinutes(d.getMinutes() + 1);
    const limit = from.getTime() + 5 * 366 * 86400000;
    let guard = 0;
    while (runs.length < count && d.getTime() < limit && guard++ < 2000000) {
      if (!spec.month.has(d.getMonth() + 1)) { d.setMonth(d.getMonth() + 1, 1); d.setHours(0, 0, 0, 0); continue; }
      if (!cronDayMatches(spec, d)) { d.setDate(d.getDate() + 1); d.setHours(0, 0, 0, 0); continue; }
      if (!spec.hour.has(d.getHours())) { d.setHours(d.getHours() + 1, 0, 0, 0); continue; }
      if (!spec.minute.has(d.getMinutes())) { d.setMinutes(d.getMinutes() + 1, 0, 0); continue; }
      runs.push(new Date(d.getTime()));
      d.setMinutes(d.getMinutes() + 1);
    }
    return runs;
  }

  function describeCronSet(set, min, max, labels) {
    if (set.size === max - min + 1) return 'every value (' + (labels ? labels[min] : min) + '-' + (labels ? labels[max] : max) + ')';
    return Array.from(set).sort((a, b) => a - b).map((n) => (labels ? labels[n] : n)).join(', ');
  }

  /* ---- epoch ---- */

  function parseEpoch(str) {
    const t = str.trim();
    if (!/^-?\d+(\.\d+)?$/.test(t)) throw new Error('Enter a numeric Unix timestamp');
    const n = Number(t);
    const unit = Math.abs(n) >= 1e11 ? 'milliseconds' : 'seconds';
    const date = new Date(unit === 'seconds' ? n * 1000 : n);
    if (isNaN(date.getTime())) throw new Error('Timestamp is out of range');
    return { unit, date };
  }

  /* ---- randomness ---- */

  function randomInt(max) {
    const limit = Math.floor(0x100000000 / max) * max;
    const buf = new Uint32Array(1);
    do { crypto.getRandomValues(buf); } while (buf[0] >= limit);
    return buf[0] % max;
  }

  function uuidv4() {
    const b = new Uint8Array(16);
    crypto.getRandomValues(b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    const hex = Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
    return hex.slice(0, 8) + '-' + hex.slice(8, 12) + '-' + hex.slice(12, 16) + '-' + hex.slice(16, 20) + '-' + hex.slice(20);
  }

  function generatePassword(length, classes) {
    const pool = classes.join('');
    const chars = classes.map((c) => c[randomInt(c.length)]);
    while (chars.length < length) chars.push(pool[randomInt(pool.length)]);
    for (let i = chars.length - 1; i > 0; i--) {
      const j = randomInt(i + 1);
      const tmp = chars[i]; chars[i] = chars[j]; chars[j] = tmp;
    }
    return chars.slice(0, length).join('');
  }

  const api = {
    encodeBase64, decodeBase64, sortKeys, humanDuration, decodeJwt, parseIPv4, ipToStr, cidrInfo,
    symbolicFromOctal, parseCron, cronNextRuns, cronDayMatches, describeCronSet, parseEpoch,
    randomInt, uuidv4, generatePassword
  };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  if (typeof document === 'undefined') return;

  /* ======================================================================
   * DOM helpers
   * ==================================================================== */

  function h(tag, props) {
    const node = document.createElement(tag);
    for (const k of Object.keys(props || {})) {
      const v = props[k];
      if (v === false || v == null) continue;
      if (k === 'class') node.className = v;
      else if (k === 'value' || k === 'checked' || k === 'disabled') node[k] = v;
      else if (k.indexOf('on') === 0) node.addEventListener(k.slice(2), v);
      else node.setAttribute(k, v === true ? '' : v);
    }
    for (let i = 2; i < arguments.length; i++) {
      const c = arguments[i];
      if (c == null || c === false) continue;
      node.append(c.nodeType ? c : document.createTextNode(String(c)));
    }
    return node;
  }

  const area = (props) => h('textarea', Object.assign({ rows: 8, spellcheck: 'false', autocomplete: 'off' }, props));
  const textInput = (props) => h('input', Object.assign({ type: 'text', spellcheck: 'false', autocomplete: 'off' }, props));
  const field = (label, control) => h('label', { class: 'field' }, h('span', {}, label), control);
  const row = function () { return h.apply(null, ['div', { class: 'row' }].concat(Array.from(arguments))); };
  const btn = (text, onclick, secondary) => h('button', { type: 'button', class: 'btn' + (secondary ? ' secondary' : ''), onclick }, text);
  const check = (label, checked, onchange) => {
    const input = h('input', { type: 'checkbox', checked: !!checked, onchange });
    return { input, label: h('label', { class: 'check' }, input, label) };
  };

  function copyButton(get) {
    const b = h('button', { type: 'button', class: 'btn secondary' }, 'Copy');
    b.addEventListener('click', async () => {
      try { await navigator.clipboard.writeText(get()); b.textContent = 'Copied'; }
      catch (e) { b.textContent = 'Copy failed'; }
      setTimeout(() => { b.textContent = 'Copy'; }, 1200);
    });
    return b;
  }

  function statusEl() { return h('div', { class: 'status', role: 'status' }); }
  function setStatus(el, msg, ok) {
    el.textContent = msg || '';
    el.className = 'status' + (msg ? (ok ? ' ok' : ' err') : '');
  }

  function renderKV(container, rows) {
    container.replaceChildren();
    if (!rows.length) return;
    const table = h('table', { class: 'kv' });
    rows.forEach((r) => table.append(h('tr', {}, h('th', {}, r[0]), h('td', {}, r[1]))));
    container.append(table);
  }

  function mount(id, build) {
    const panel = document.getElementById(id);
    if (!panel) return;
    panel.classList.add('tool-panel');
    panel.append(h('button', {
      type: 'button', class: 'panel-close', 'aria-label': 'Close',
      onclick: () => { panel.style.display = 'none'; }
    }, '×'));
    build(panel);
  }

  /* ======================================================================
   * Dev utilities
   * ==================================================================== */

  mount('JsonFormatter', (p) => {
    const input = area({ rows: 10, placeholder: 'Paste JSON here...' });
    const output = area({ rows: 10, readonly: true });
    const status = statusEl();
    const run = (fn) => {
      try {
        output.value = fn(JSON.parse(input.value));
        setStatus(status, 'Valid JSON', true);
      } catch (e) {
        output.value = '';
        setStatus(status, e.message, false);
      }
    };
    p.append(
      field('Input', input),
      row(
        btn('Format', () => run((v) => JSON.stringify(v, null, 2))),
        btn('Minify', () => run((v) => JSON.stringify(v))),
        btn('Sort keys', () => run((v) => JSON.stringify(sortKeys(v), null, 2)), true),
        btn('Validate', () => run(() => ''), true),
        status
      ),
      field('Output', output),
      row(copyButton(() => output.value))
    );
  });

  mount('Base64Tool', (p) => {
    const input = area({ rows: 6, placeholder: 'Text or Base64...' });
    const output = area({ rows: 6, readonly: true });
    const status = statusEl();
    const urlSafe = check('URL-safe alphabet, no padding (encode)', false);
    const go = (fn) => {
      try { output.value = fn(); setStatus(status, 'OK', true); }
      catch (e) { output.value = ''; setStatus(status, 'Not valid Base64 / UTF-8 data', false); }
    };
    p.append(
      field('Input', input),
      row(
        btn('Encode', () => go(() => encodeBase64(input.value, urlSafe.input.checked))),
        btn('Decode', () => go(() => decodeBase64(input.value)), true),
        urlSafe.label, status
      ),
      field('Output', output),
      row(copyButton(() => output.value))
    );
  });

  mount('UrlEncoder', (p) => {
    const input = area({ rows: 5, placeholder: 'Text or URL-encoded string...' });
    const output = area({ rows: 5, readonly: true });
    const status = statusEl();
    const go = (fn) => {
      try { output.value = fn(input.value); setStatus(status, 'OK', true); }
      catch (e) { output.value = ''; setStatus(status, 'Malformed percent-encoding', false); }
    };
    p.append(
      field('Input', input),
      row(
        btn('Encode component', () => go(encodeURIComponent)),
        btn('Encode full URL', () => go(encodeURI), true),
        btn('Decode', () => go(decodeURIComponent), true),
        status
      ),
      field('Output', output),
      row(copyButton(() => output.value))
    );
  });

  mount('JwtDecoder', (p) => {
    const input = area({ rows: 5, placeholder: 'eyJhbGciOi...' });
    const header = area({ rows: 6, readonly: true });
    const payload = area({ rows: 8, readonly: true });
    const claims = h('div');
    const status = statusEl();
    const render = () => {
      claims.replaceChildren();
      if (!input.value.trim()) { header.value = payload.value = ''; setStatus(status, '', true); return; }
      try {
        const jwt = decodeJwt(input.value);
        header.value = JSON.stringify(jwt.header, null, 2);
        payload.value = JSON.stringify(jwt.payload, null, 2);
        setStatus(status, 'Decoded. The signature is NOT verified.', true);
        const rows = [];
        [['iat', 'Issued at'], ['nbf', 'Not before'], ['exp', 'Expires']].forEach(([k, label]) => {
          const v = jwt.payload[k];
          if (typeof v !== 'number') return;
          let text = new Date(v * 1000).toISOString();
          if (k === 'exp') {
            const delta = v - Date.now() / 1000;
            text += delta < 0 ? ' (expired ' + humanDuration(delta) + ' ago)' : ' (expires in ' + humanDuration(delta) + ')';
          }
          rows.push([label, text]);
        });
        renderKV(claims, rows);
      } catch (e) {
        header.value = payload.value = '';
        setStatus(status, e.message, false);
      }
    };
    input.addEventListener('input', render);
    p.append(
      h('p', { class: 'hint' }, 'Decoded locally in your browser. Never paste production tokens into tools you do not trust.'),
      field('Token', input), status,
      field('Header', header), field('Payload', payload), claims
    );
  });

  mount('RegexTester', (p) => {
    const pattern = textInput({ placeholder: '(\\d+)-(?<word>\\w+)' });
    const flags = textInput({ value: 'g', style: 'max-width:8em' });
    const text = area({ rows: 6, placeholder: 'Test string...' });
    const status = statusEl();
    const preview = h('pre', { class: 'preview' });
    const details = h('div');
    const render = () => {
      preview.replaceChildren(); details.replaceChildren();
      if (!pattern.value) { setStatus(status, '', true); return; }
      let re;
      try { re = new RegExp(pattern.value, flags.value); }
      catch (e) { setStatus(status, e.message, false); return; }
      let matches = [];
      if (re.global) {
        for (const m of text.value.matchAll(re)) { matches.push(m); if (matches.length >= 1000) break; }
      } else {
        const m = re.exec(text.value);
        if (m) matches = [m];
      }
      setStatus(status, matches.length + ' match' + (matches.length === 1 ? '' : 'es') + (matches.length >= 1000 ? ' (capped at 1000)' : ''), true);
      let pos = 0;
      matches.forEach((m) => {
        if (m[0].length === 0 || m.index < pos) return;
        preview.append(text.value.slice(pos, m.index), h('mark', {}, m[0]));
        pos = m.index + m[0].length;
      });
      preview.append(text.value.slice(pos));
      if (matches.length) {
        const table = h('table', { class: 'kv' }, h('tr', {}, h('th', {}, '#'), h('th', {}, 'Index'), h('th', {}, 'Match'), h('th', {}, 'Groups')));
        matches.slice(0, 100).forEach((m, i) => {
          const groups = m.slice(1).map((g, gi) => '$' + (gi + 1) + '=' + (g === undefined ? '-' : g));
          if (m.groups) Object.keys(m.groups).forEach((k) => groups.push(k + '=' + (m.groups[k] === undefined ? '-' : m.groups[k])));
          table.append(h('tr', {}, h('td', {}, i + 1), h('td', {}, m.index), h('td', {}, m[0]), h('td', {}, groups.join('  '))));
        });
        details.append(table);
      }
    };
    [pattern, flags, text].forEach((el) => el.addEventListener('input', render));
    p.append(
      row(h('div', { style: 'flex:1;min-width:12em' }, field('Pattern (JavaScript flavor)', pattern)), field('Flags', flags)),
      field('Test string', text), status, preview, details
    );
  });

  mount('EpochConverter', (p) => {
    const ts = textInput({ placeholder: '1765121820 or 1765121820000' });
    const tsOut = h('div');
    const dateIn = textInput({ placeholder: '2026-12-07T15:37:00Z' });
    const dateOut = h('div');
    const status1 = statusEl();
    const status2 = statusEl();
    const fromTs = () => {
      if (!ts.value.trim()) { tsOut.replaceChildren(); setStatus(status1, '', true); return; }
      try {
        const r = parseEpoch(ts.value);
        setStatus(status1, '', true);
        renderKV(tsOut, [
          ['Detected unit', r.unit],
          ['UTC (ISO 8601)', r.date.toISOString()],
          ['Local time', r.date.toLocaleString([], { dateStyle: 'full', timeStyle: 'long' })]
        ]);
      } catch (e) { tsOut.replaceChildren(); setStatus(status1, e.message, false); }
    };
    const fromDate = () => {
      if (!dateIn.value.trim()) { dateOut.replaceChildren(); setStatus(status2, '', true); return; }
      const ms = Date.parse(dateIn.value);
      if (isNaN(ms)) { dateOut.replaceChildren(); setStatus(status2, 'Could not parse that date', false); return; }
      setStatus(status2, '', true);
      renderKV(dateOut, [
        ['Unix seconds', Math.floor(ms / 1000)],
        ['Unix milliseconds', ms],
        ['UTC (ISO 8601)', new Date(ms).toISOString()]
      ]);
    };
    ts.addEventListener('input', fromTs);
    dateIn.addEventListener('input', fromDate);
    p.append(
      h('h2', {}, 'Timestamp to date'),
      row(h('div', { style: 'flex:1;min-width:12em' }, ts), btn('Now', () => { ts.value = String(Math.floor(Date.now() / 1000)); fromTs(); }, true)),
      status1, tsOut,
      h('h2', {}, 'Date to timestamp'),
      row(h('div', { style: 'flex:1;min-width:12em' }, dateIn), btn('Now', () => { dateIn.value = new Date().toISOString(); fromDate(); }, true)),
      h('p', { class: 'hint' }, 'Dates without a timezone are read as your local time.'),
      status2, dateOut
    );
  });

  mount('UuidGenerator', (p) => {
    const count = h('input', { type: 'number', min: 1, max: 100, value: 5, style: 'max-width:6em' });
    const upper = check('Uppercase', false, () => gen());
    const dashes = check('Hyphens', true, () => gen());
    const output = area({ rows: 8, readonly: true });
    function gen() {
      const n = Math.min(100, Math.max(1, parseInt(count.value, 10) || 1));
      const list = [];
      for (let i = 0; i < n; i++) {
        let u = uuidv4();
        if (!dashes.input.checked) u = u.replace(/-/g, '');
        if (upper.input.checked) u = u.toUpperCase();
        list.push(u);
      }
      output.value = list.join('\n');
    }
    p.append(
      h('p', { class: 'hint' }, 'Random (version 4) UUIDs from the browser’s cryptographic RNG.'),
      row(field('How many', count), upper.label, dashes.label),
      row(btn('Generate', gen), copyButton(() => output.value)),
      output
    );
    gen();
  });

  /* ======================================================================
   * Infra & security
   * ==================================================================== */

  mount('CidrCalculator', (p) => {
    const input = textInput({ value: '192.168.1.0/24', placeholder: '10.0.0.0/16' });
    const status = statusEl();
    const out = h('div');
    const render = () => {
      try {
        const i = cidrInfo(input.value);
        setStatus(status, '', true);
        renderKV(out, [
          ['CIDR (normalized)', i.cidr],
          ['Network address', i.network],
          ['Broadcast address', i.broadcast],
          ['Subnet mask', i.netmask],
          ['Wildcard mask', i.wildcard],
          ['First usable host', i.firstHost],
          ['Last usable host', i.lastHost],
          ['Total addresses', i.totalAddresses.toLocaleString()],
          ['Usable hosts', i.usableHosts.toLocaleString()],
          ['Range type', i.kind]
        ]);
      } catch (e) { out.replaceChildren(); setStatus(status, e.message, false); }
    };
    input.addEventListener('input', render);
    p.append(h('p', { class: 'hint' }, 'IPv4 only. /31 is treated as a point-to-point link (RFC 3021).'), field('IPv4 address / prefix', input), status, out);
    render();
  });

  mount('ChmodCalculator', (p) => {
    const who = ['Owner', 'Group', 'Other'];
    const what = ['Read', 'Write', 'Execute'];
    const boxes = who.map(() => what.map(() => h('input', { type: 'checkbox' })));
    const octal = textInput({ value: '644', maxlength: 3, style: 'max-width:6em' });
    const out = h('div');
    const fromBoxes = () => {
      octal.value = boxes.map((r) => r.reduce((s, b, i) => s + (b.checked ? (4 >> i) : 0), 0)).join('');
      show();
    };
    const fromOctal = () => {
      if (!/^[0-7]{3}$/.test(octal.value)) { out.replaceChildren(); return; }
      octal.value.split('').forEach((d, r) => what.forEach((_, i) => { boxes[r][i].checked = !!(Number(d) & (4 >> i)); }));
      show();
    };
    const show = () => {
      renderKV(out, [
        ['Symbolic', '-' + symbolicFromOctal(octal.value)],
        ['Command', 'chmod ' + octal.value + ' file'],
        ['Explicit', 'chmod u=' + symbolicFromOctal(octal.value).slice(0, 3).replace(/-/g, '') +
          ',g=' + symbolicFromOctal(octal.value).slice(3, 6).replace(/-/g, '') +
          ',o=' + symbolicFromOctal(octal.value).slice(6).replace(/-/g, '') + ' file']
      ]);
    };
    const table = h('table', { class: 'kv' }, h('tr', {}, h('th', {}, ''), ...what.map((w) => h('th', {}, w))));
    who.forEach((w, r) => table.append(h('tr', {}, h('th', {}, w), ...what.map((_, i) => {
      boxes[r][i].addEventListener('change', fromBoxes);
      return h('td', {}, boxes[r][i]);
    }))));
    octal.addEventListener('input', fromOctal);
    p.append(table, row(field('Octal', octal)), out);
    fromOctal();
  });

  mount('CronParser', (p) => {
    const input = textInput({ value: '*/15 9-17 * * mon-fri', placeholder: '*/5 * * * *' });
    const status = statusEl();
    const fields = h('div');
    const runs = h('div');
    const render = () => {
      fields.replaceChildren(); runs.replaceChildren();
      try {
        const spec = parseCron(input.value);
        setStatus(status, '', true);
        renderKV(fields, [
          ['Minute (' + spec.raw[0] + ')', describeCronSet(spec.minute, 0, 59)],
          ['Hour (' + spec.raw[1] + ')', describeCronSet(spec.hour, 0, 23)],
          ['Day of month (' + spec.raw[2] + ')', describeCronSet(spec.dom, 1, 31)],
          ['Month (' + spec.raw[3] + ')', describeCronSet(spec.month, 1, 12, MONTH_LIST)],
          ['Day of week (' + spec.raw[4] + ')', describeCronSet(spec.dow, 0, 6, DOW_LIST)]
        ]);
        const next = cronNextRuns(spec, 8, new Date());
        if (!next.length) { setStatus(status, 'Valid, but it never runs in the next 5 years', false); return; }
        renderKV(runs, next.map((d) => [d.toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' }), d.toISOString().replace('.000Z', 'Z') + ' (UTC)']));
        runs.prepend(h('h2', {}, 'Next runs'));
      } catch (e) { setStatus(status, e.message, false); }
    };
    input.addEventListener('input', render);
    p.append(
      h('p', { class: 'hint' }, 'Standard 5-field cron, plus @hourly, @daily, @weekly, @monthly, @yearly. Times shown in your local timezone.'),
      field('Cron expression', input), status, fields, runs
    );
    render();
  });

  mount('HashGenerator', (p) => {
    const input = area({ rows: 6, placeholder: 'Text to hash...' });
    const algos = ['SHA-1', 'SHA-256', 'SHA-384', 'SHA-512'];
    const outputs = {};
    const status = statusEl();
    const render = async () => {
      if (!(window.crypto && crypto.subtle)) { setStatus(status, 'Hashing needs a secure context (HTTPS or localhost).', false); return; }
      const data = new TextEncoder().encode(input.value);
      for (const a of algos) {
        const buf = await crypto.subtle.digest(a, data);
        outputs[a].value = Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, '0')).join('');
      }
    };
    input.addEventListener('input', render);
    p.append(
      h('p', { class: 'hint' }, 'Do not use plain SHA hashes to store passwords; use bcrypt, scrypt or Argon2.'),
      field('Input (UTF-8)', input), status
    );
    algos.forEach((a) => {
      outputs[a] = h('input', { type: 'text', readonly: true });
      p.append(field(a, h('div', { class: 'inline-copy' }, outputs[a], copyButton(() => outputs[a].value))));
    });
    render();
  });

  mount('PasswordGenerator', (p) => {
    const length = h('input', { type: 'range', min: 8, max: 128, value: 24 });
    const lengthLabel = h('span', {}, '24');
    const lower = check('a-z', true, () => gen());
    const upper = check('A-Z', true, () => gen());
    const digits = check('0-9', true, () => gen());
    const symbols = check('Symbols', true, () => gen());
    const noAmbiguous = check('Avoid look-alikes (Il1O0)', false, () => gen());
    const output = textInput({ readonly: true });
    const info = h('div', { class: 'hint' });
    function gen() {
      const strip = (s) => (noAmbiguous.input.checked ? s.replace(/[Il1O0]/g, '') : s);
      const sets = [];
      if (lower.input.checked) sets.push(strip('abcdefghijklmnopqrstuvwxyz'));
      if (upper.input.checked) sets.push(strip('ABCDEFGHIJKLMNOPQRSTUVWXYZ'));
      if (digits.input.checked) sets.push(strip('0123456789'));
      if (symbols.input.checked) sets.push('!@#$%^&*()-_=+[]{};:,.?/');
      lengthLabel.textContent = length.value;
      if (!sets.length) { output.value = ''; info.textContent = 'Select at least one character set.'; return; }
      const len = Number(length.value);
      output.value = generatePassword(len, sets);
      const bits = len * Math.log2(sets.join('').length);
      info.textContent = 'About ' + Math.round(bits) + ' bits of entropy.';
    }
    length.addEventListener('input', gen);
    p.append(
      row(h('label', { class: 'check' }, 'Length ', length, lengthLabel)),
      row(lower.label, upper.label, digits.label, symbols.label, noAmbiguous.label),
      row(h('div', { style: 'flex:1;min-width:12em' }, output), btn('Generate', gen), copyButton(() => output.value)),
      info
    );
    gen();
  });

  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape') return;
    document.querySelectorAll('.modal-panel').forEach((m) => { m.style.display = 'none'; });
  });
})(typeof window !== 'undefined' ? window : globalThis);
