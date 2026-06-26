// SIS output-fidelity gate + RED-first acceptance (Auditor instance 3). Runs the live sanitize() on the
// conformance samples, audits each emitted artifact against the SIS ledger, sizes it via CAP-B, and proves
// every claim non-vacuous on its own failure mode. Joins the deploy gate alongside the conformance suite.
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { audit, completeness } from './auditor.mjs';
import { SIS_LEDGER } from './sis-ledger.mjs';
import { sanitize } from '../../sis/src/sanitize.mjs';

let pass = 0, fail = 0;
const ok = (c, m) => { if (c) pass++; else { fail++; console.log('FAIL:', m); } };
const here = dirname(fileURLToPath(import.meta.url));
const patternsSource = readFileSync(join(here, '..', '..', 'sis', 'src', 'patterns.mjs'), 'utf8');
const ctx = { patternsSource };
const HEX = (s) => s.trim().split(/\s+/).map((h) => parseInt(h, 16));
const fired = (artifact, id, c = ctx) => audit(artifact, c, SIS_LEDGER).rulings.find((r) => r.id === id && !r.ok);

// --- the LIVE sanitize() outputs on the conformance samples must all pass + be fully covered ---
const SAMPLES = {
  clean: sanitize(HEX('48 65 6C 6C 6F')),
  cafe: sanitize(HEX('63 61 66 65 CC 81')),
  homoglyph: sanitize(HEX('70 D0 B0 79 70 61 6C')),
  jsonbomb: sanitize([...'{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":1}}}}}}}}}}}'].map((c) => c.charCodeAt(0))),
};
for (const [name, out] of Object.entries(SAMPLES)) {
  const a = audit(out, ctx, SIS_LEDGER);
  ok(a.ok, `live sanitize(${name}) output passes the SIS ledger` + (a.ok ? '' : ' -- ' + JSON.stringify(a.violations || a.errors)));
}
// CAP-B: the ledger fully covers BOTH output shapes (the generalization tell -- this sized automatically)
const cs = completeness(SAMPLES.clean, SIS_LEDGER);
const cq = completeness(SAMPLES.homoglyph, SIS_LEDGER);
ok(cs.ok && cs.uncovered.length === 0, 'CAP-B: sanitized shape fully covered' + (cs.ok ? '' : ' -- ' + JSON.stringify(cs.uncovered || cs.errors)));
ok(cq.ok && cq.uncovered.length === 0, 'CAP-B: quarantine shape fully covered' + (cq.ok ? '' : ' -- ' + JSON.stringify(cq.uncovered || cq.errors)));

// --- RED-first: each claim caught on its own failure mode ---
// SIS-1: unrecognized event
ok(fired({ event: 'something.else' }, 'SIS-1-event-recognized'), 'SIS-1: unrecognized event caught');
// SIS-2 (load-bearing): a "sanitized" output whose text is NOT NFC (café with combining accent)
ok(fired({ event: 'fnsr.document.sanitized', text: 'café', anchors: [{ orig: 0, norm: 0 }, { orig: 5, norm: 5 }], detections: [] }, 'SIS-2-sanitized-is-nfc'),
  'SIS-2 (load-bearing): a non-NFC "sanitized" text is caught (re-normalize disagrees)');
// SIS-3: non-monotonic anchors
ok(fired({ event: 'fnsr.document.sanitized', text: 'ok', anchors: [{ orig: 0, norm: 0 }, { orig: 5, norm: 2 }, { orig: 3, norm: 5 }], detections: [] }, 'SIS-3-anchors-total-monotonic'),
  'SIS-3: non-monotonic anchors caught');
// SIS-4: unrecognized detection category
ok(fired({ event: 'fnsr.document.sanitized', text: 'ok', anchors: [{ orig: 0, norm: 0 }, { orig: 2, norm: 2 }], detections: [{ category: 'ZZZ', position: 0 }] }, 'SIS-4-detections-wellformed'),
  'SIS-4: unrecognized detection category caught');
// SIS-5: a quarantine claiming LOW severity with a HIGH (HGL) detection
const qBad = { event: 'fnsr.input.quarantined', quarantine_record: { severity: 'LOW', detections: [{ category: 'HGL', position: 1 }], detection_summary: { total_detections: 1, categories: ['HGL'], confidence_weighted_score: 0.6 }, disposition: { action: 'quarantine_full', reason_code: 'SYNTACTIC_ATTACK_DETECTED' }, forensic_reference: { content_hash: 'a'.repeat(64) } } };
ok(fired(qBad, 'SIS-5-quarantine-self-consistent'), 'SIS-5: quarantine severity not matching its detections caught');
// SIS-5: a malformed content_hash
const qHash = JSON.parse(JSON.stringify(qBad)); qHash.quarantine_record.severity = 'HIGH'; qHash.quarantine_record.forensic_reference.content_hash = 'not-a-hash';
ok(fired(qHash, 'SIS-5-quarantine-self-consistent'), 'SIS-5: malformed content_hash caught');
// SIS-6 (load-bearing, the ICE-11 analog): a detector source that reintroduced JS RegExp
ok(audit(SAMPLES.clean, { patternsSource: 'const re = /[a-z]+/; if (re.test(text)) {}' }, SIS_LEDGER).rulings.find((r) => r.id === 'SIS-6-detector-no-regex' && !r.ok),
  'SIS-6 (load-bearing): a RegExp reintroduced into the detector source is caught at output/deploy time');
// and the DEPLOYED detector source passes SIS-6 (no regex)
ok(!fired(SAMPLES.clean, 'SIS-6-detector-no-regex'), 'SIS-6: the deployed detector source carries no RegExp (passes)');

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
