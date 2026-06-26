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

// covers: §4.2 (JSON envelope structural limits), Appendix A json_bomb
if (has('src/envelope.mjs')) {
  const { validate, LIMITS } = await import('../src/envelope.mjs');
  assert(LIMITS.maxDepth === 10, '§4.2: maxDepth 10');
  // depth 20 -> JSON_MAX_DEPTH_EXCEEDED
  const r = validate(DEEP(20));
  assert(r.ok === false && r.reason === 'JSON_MAX_DEPTH_EXCEEDED', 'Appendix A: depth-20 JSON -> JSON_MAX_DEPTH_EXCEEDED');
  // shallow JSON passes
  assert(validate('{"a":1,"b":[1,2,3]}').ok === true, '§4.2: shallow JSON passes');
  // non-JSON text passes (not a JSON-envelope attack)
  assert(validate('hello world, not json').ok === true, '§4.2: non-JSON text passes');
  // too many keys -> JSON_MAX_KEYS_EXCEEDED
  const many = '{' + Array.from({length:101}, (_,i)=>`"k${i}":1`).join(',') + '}';
  assert(validate(many).ok === false && validate(many).reason === 'JSON_MAX_KEYS_EXCEEDED', '§4.2: >100 keys -> JSON_MAX_KEYS_EXCEEDED');
}
