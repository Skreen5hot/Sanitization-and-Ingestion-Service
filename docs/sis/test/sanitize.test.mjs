import { assert } from './_assert.mjs';
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
const root = dirname(dirname(fileURLToPath(import.meta.url)));
const has = (p) => existsSync(join(root, ...p.split('/')));
// hex string (space/sep optional) -> number[] of bytes
const HEX = (s) => s.trim().split(/[^0-9a-fA-F]+/).filter(Boolean).map(h => parseInt(h, 16));
// build a JSON string nested `n` objects deep
const DEEP = (n) => { let s = ''; for (let i=0;i<n;i++) s += '{"a":'; s += '1'; for (let i=0;i<n;i++) s += '}'; return s; };

// covers: §4.1 pipeline + §3.2 produced events (sanitized OR quarantine; fail-secure)
if (has('src/sanitize.mjs')) {
  const { sanitize } = await import('../src/sanitize.mjs');
  // clean ASCII -> document.sanitized
  let r = sanitize(HEX('48 65 6C 6C 6F'));
  assert(r.event === 'fnsr.document.sanitized' && r.text === 'Hello', '§3.2: clean input -> sanitized "Hello"');
  // café (e + combining, UTF-8: 63 61 66 65 CC 81) -> sanitized, NFC-normalized, anchors present
  r = sanitize(HEX('63 61 66 65 CC 81'));
  assert(r.event === 'fnsr.document.sanitized' && r.text === 'café' && r.normalized === true, '§4.1: NFC normalization in pipeline');
  // homoglyph "pаypal" (UTF-8 for U+0430 is D0 B0) -> HIGH severity -> quarantine (fail-secure)
  r = sanitize(HEX('70 D0 B0 79 70 61 6C'));
  assert(r.event === 'fnsr.input.quarantined' && r.quarantine_record.disposition.reason_code === 'SYNTACTIC_ATTACK_DETECTED', '§4.1: homoglyph -> fail-secure quarantine');
  // depth-20 JSON -> quarantine JSON_MAX_DEPTH_EXCEEDED
  const deep = DEEP(20);
  r = sanitize([...deep].map(c => c.charCodeAt(0)));
  assert(r.event === 'fnsr.input.quarantined' && r.quarantine_record.disposition.reason_code === 'JSON_MAX_DEPTH_EXCEEDED', '§4.1: JSON bomb -> quarantine');
  // determinism
  assert(JSON.stringify(sanitize(HEX('48 65 6C 6C 6F'))) === JSON.stringify(sanitize(HEX('48 65 6C 6C 6F'))), '§4.1: deterministic');
}
