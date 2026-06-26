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

// covers: §3.3 (quarantine_record; content_hash computed, crypto fields omitted)
if (has('src/quarantine.mjs')) {
  const M = await import('../src/quarantine.mjs');
  // SHA-256 known vector: "" -> e3b0c442...
  assert(M.sha256Hex('') === 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', '§3.3: SHA-256 empty-string vector');
  assert(/^[a-f0-9]{64}$/.test(M.sha256Hex('abc')), '§3.3: content_hash is 64-hex');
  const det = [{category:'HGL', position:1}, {category:'INV', position:2}];
  const rec = M.record('SYNTACTIC_ATTACK_DETECTED', det, 'paypal', {});
  assert(rec.disposition.action === 'quarantine_full' && rec.disposition.reason_code === 'SYNTACTIC_ATTACK_DETECTED', '§3.3: disposition');
  assert(rec.severity === 'HIGH', '§3.3: severity = max (HGL HIGH)');
  assert(rec.detection_summary.total_detections === 2 && rec.detection_summary.categories.length === 2, '§3.3: detection_summary');
  assert(rec.detection_summary.confidence_weighted_score >= 0 && rec.detection_summary.confidence_weighted_score <= 1, '§3.3: score in [0,1]');
  assert(/^[a-f0-9]{64}$/.test(rec.forensic_reference.content_hash), '§3.3: forensic content_hash 64-hex');
  assert(!('encryption_key_id' in rec.forensic_reference), '§3.3 ceiling: crypto key field omitted');
}
