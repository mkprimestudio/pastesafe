/* pastesafe: scrub the secrets out of a log before you paste it somewhere public. Runs in the browser and in Node. */
(function (root) {
  'use strict';

  const DETECTORS = [
    { id: 'private-key', label: 'Private key blocks',
      pattern: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g },
    { id: 'jwt', label: 'JWTs',
      pattern: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g },
    { id: 'provider-token', label: 'API tokens (Stripe, GitHub, AWS, Slack, Google)',
      pattern: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{10,}\b|\bgh[pousr]_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b|\bAKIA[0-9A-Z]{16}\b|\bxox[baprs]-[A-Za-z0-9-]{10,}\b|\bAIza[0-9A-Za-z_-]{30,}\b/g },
    { id: 'bearer', label: 'Bearer and Basic auth values', scheme: true,
      pattern: /\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{12,}/g },
    { id: 'url-credentials', label: 'Passwords inside URLs',
      pattern: /\b[a-z][a-z0-9+.-]*:\/\/[^\s/:@]+:[^\s/@]+@[^\s/]+/gi },
    { id: 'email', label: 'Email addresses',
      pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g },
    { id: 'ipv4', label: 'IPv4 addresses',
      pattern: /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g },
    { id: 'hex', label: 'Long hex strings (keys, hashes, session ids)',
      pattern: /\b[0-9a-f]{32,}\b/gi },
    { id: 'card', label: 'Card numbers (Luhn-checked)', trim: /[ -]+$/,
      pattern: /\b(?:\d[ -]?){13,19}\b/g,
      validate: (value) => {
        const digits = value.replace(/[ -]/g, '');
        if (digits.length < 13 || digits.length > 19) return false;
        let sum = 0;
        let double = false;
        for (let i = digits.length - 1; i >= 0; i--) {
          let digit = Number(digits[i]);
          if (double) { digit *= 2; if (digit > 9) digit -= 9; }
          sum += digit;
          double = !double;
        }
        return sum % 10 === 0;
      } }
  ];

  function activeDetectors(enabled) {
    if (!enabled) return DETECTORS;
    return DETECTORS.filter((d) => enabled.includes(d.id));
  }

  function scan(text, options) {
    const source = String(text || '');
    const detectors = activeDetectors(options && options.types);
    const found = [];
    for (const detector of detectors) {
      detector.pattern.lastIndex = 0;
      let match;
      while ((match = detector.pattern.exec(source)) !== null) {
        let value = match[0];
        if (detector.trim) value = value.replace(detector.trim, '');
        let prefix = '';
        if (detector.scheme) {
          const scheme = value.match(/^([A-Za-z]+)\s+/);
          if (scheme) { prefix = scheme[1] + ' '; value = value.slice(scheme[0].length); }
        }
        if (detector.validate && !detector.validate(value)) continue;
        const start = match.index;
        found.push({ start, end: start + prefix.length + value.length, value, prefix, id: detector.id, label: detector.label });
      }
    }
    found.sort((a, b) => a.start - b.start || (b.end - b.start) - (a.end - a.start));
    const chosen = [];
    let cursor = -1;
    for (const item of found) {
      if (item.start < cursor) continue;
      chosen.push(item);
      cursor = item.end;
    }

    const counters = new Map();
    const placeholders = new Map();
    const findings = new Map();
    let output = '';
    let last = 0;
    for (const item of chosen) {
      output += source.slice(last, item.start) + (item.prefix || '');
      let placeholder = placeholders.get(item.id + '\u0000' + item.value);
      if (!placeholder) {
        const next = (counters.get(item.id) || 0) + 1;
        counters.set(item.id, next);
        placeholder = '<' + item.id.toUpperCase() + '_' + next + '>';
        placeholders.set(item.id + '\u0000' + item.value, placeholder);
        const entry = findings.get(item.id) || { id: item.id, label: item.label, count: 0, placeholders: [] };
        entry.count += 1;
        entry.placeholders.push(placeholder);
        findings.set(item.id, entry);
      }
      output += placeholder;
      last = item.end;
    }
    output += source.slice(last);

    const map = {};
    for (const [key, placeholder] of placeholders) map[placeholder] = key.split('\u0000')[1];
    const list = [...findings.values()].sort((a, b) => a.id.localeCompare(b.id));
    return { output, findings: list, total: list.reduce((sum, item) => sum + item.count, 0), map, clean: list.length === 0 };
  }

  function restore(text, map) {
    let result = String(text || '');
    for (const [placeholder, value] of Object.entries(map || {})) result = result.split(placeholder).join(value);
    return result;
  }

  const api = { scan, restore, DETECTORS };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.PasteSafe = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
