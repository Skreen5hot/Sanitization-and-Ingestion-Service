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

// covers: §4.4 (linear codepoint scan, NO backtracking regex), Appendix A homoglyph_detection
if (has('src/patterns.mjs')) {
  const M = await import('../src/patterns.mjs');
  // FIDELITY: the source must NOT use JavaScript RegExp (§4.4 prohibits backtracking regex)
  const src = (await import('node:fs')).readFileSync(join(root, 'src', 'patterns.mjs'), 'utf8');
  assert(!/new RegExp|\/[^\/\n]+\/[gimsuy]*\.test|\.match\(|\.replace\(\s*\//.test(src), '§4.4: no JS RegExp in detection (linear scan only)');
  // Appendix A: "pаypal" with Cyrillic 'а' (U+0430) at index 1 -> one HGL detection at position 1
  const det = M.detect('pаypal');
  const hgl = det.filter(d => d.category === 'HGL');
  assert(hgl.length === 1 && hgl[0].position === 1, 'Appendix A: Cyrillic homoglyph -> HGL at position 1');
  assert(hgl[0].mimics === 'a', '§4.4: U+0430 mimics ASCII a');
  // invisible zero-width
  const inv = M.detect('ab​cd');
  assert(inv.some(d => d.category === 'INV' && d.position === 2), '§4.4: zero-width -> INV at position 2');
  // clean text -> no detections
  assert(M.detect('hello world').length === 0, '§4.4: clean ASCII -> no detections');
  // severity
  assert(M.severityOf('HGL') === 'HIGH', '§4.4: HGL is HIGH severity');
}
