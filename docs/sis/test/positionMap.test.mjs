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

// covers: §3.4 (sparse anchor map + anchor interpolation; deterministic, reversible, total)
if (has('src/positionMap.mjs')) {
  const M = await import('../src/positionMap.mjs');
  const id = M.identity(5);
  assert(M.mapOffset(3, id, 'original_to_normalized') === 3, '§3.4: identity maps 3->3');
  // a 5->4 composition: orig 5 codepoints become 4; anchor at the change point (orig3/norm3) then end orig5/norm4
  const anchors = M.build([{orig:0,norm:0},{orig:3,norm:3},{orig:5,norm:4}]);
  assert(M.mapOffset(3, anchors, 'original_to_normalized') === 3, '§3.4: exact anchor returns its dst');
  assert(M.mapOffset(5, anchors, 'original_to_normalized') === 4, '§3.4: end anchor orig5->norm4');
  // reversible: norm 4 -> orig 5
  assert(M.mapOffset(4, anchors, 'normalized_to_original') === 5, '§3.4: reversible (norm->orig)');
  // total: clamp out-of-range, never throw
  assert(typeof M.mapOffset(999, anchors, 'original_to_normalized') === 'number', '§3.4: total (clamps, no throw)');
  // deterministic
  assert(M.mapOffset(3, anchors, 'original_to_normalized') === M.mapOffset(3, anchors, 'original_to_normalized'), '§3.4: deterministic');
}
