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

// covers: §2.2 (NFC, not NFKC) + §3.4 position anchors, Appendix A normalization
if (has('src/normalize.mjs')) {
  const { toNFC } = await import('../src/normalize.mjs');
  // "cafe" + combining acute (U+0301) -> NFC "café", changed, length 5 -> 4
  const r = toNFC('café');
  assert(r.nfc === 'café' && r.changed === true, 'Appendix A: NFC composes e+0301 -> e-acute');
  assert([...r.nfc].length === 4, '§2.2: 5 codepoints -> 4 after NFC');
  assert(Array.isArray(r.anchors) && r.anchors.length >= 2, '§3.4: anchors recorded (>= start+end)');
  // unchanged text -> identity anchors, changed false
  const u = toNFC('hello');
  assert(u.changed === false && u.nfc === 'hello', '§2.2: already-NFC text unchanged');
  // NFC not NFKC: the fi ligature U+FB01 is preserved by NFC (NFKC would expand to "fi")
  assert(toNFC('ﬁ').nfc === 'ﬁ', '§2.2: NFC preserves the fi ligature (not NFKC)');
}
