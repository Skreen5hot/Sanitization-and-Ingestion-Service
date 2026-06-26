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

// covers: §3.5/§4.3 (BOM detect+strip, declared-charset transcode to UTF-8), Appendix A charset_detection
if (has('src/charset.mjs')) {
  const { decode } = await import('../src/charset.mjs');
  // BOM: EF BB BF 48 65 6C 6C 6F -> utf-8, hadBom, "Hello"
  let r = decode(HEX('EF BB BF 48 65 6C 6C 6F'));
  assert(r.ok && r.charset === 'utf-8' && r.hadBom === true && r.text === 'Hello', 'Appendix A: UTF-8 BOM stripped -> "Hello"');
  assert(r.bomLength === 3, '§4.3: bomLength 3');
  // ISO-8859-1: 48 E9 6C 6C 6F + declared iso-8859-1 -> "Héllo", transcoded
  r = decode(HEX('48 E9 6C 6C 6F'), 'iso-8859-1');
  assert(r.ok && r.text === 'Héllo' && r.transcoded === true, 'Appendix A: ISO-8859-1 0xE9 -> U+00E9, transcoded');
  // plain ASCII UTF-8, no BOM
  r = decode(HEX('48 65 6C 6C 6F'));
  assert(r.ok && r.charset === 'utf-8' && r.hadBom === false && r.text === 'Hello', '§4.3: plain UTF-8, no BOM');
  // invalid UTF-8 (lone continuation byte 0x80) -> CHARSET_TRANSCODING_FAILED
  r = decode(HEX('80'));
  assert(r.ok === false && r.reason === 'CHARSET_TRANSCODING_FAILED', '§4.3: invalid UTF-8 -> CHARSET_TRANSCODING_FAILED');
}
