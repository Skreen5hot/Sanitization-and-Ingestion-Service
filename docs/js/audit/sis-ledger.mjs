// THE SIS LEDGER -- instance 3 of the Auditor capability, and a CROSS-DOMAIN test of the generalization: a
// THIRD domain (security/syntax), a RUNTIME-output artifact (the sanitize() result, not a build manifest),
// gated by the SAME structural engine. The claim under test is whether this ledger INHERITS CAP-A/CAP-B from
// auditor.mjs WITHOUT restating them -- the author declares only the artifact-specific witnesses; CAP-B sizes
// it; the witnessed-exception rule comes free (SIS needs no exception). If anything must be restated, that is
// the more interesting finding (a domain-assumption baked into the engine).
//
// Witness model: a sanitized output's TEXT is NFC, witnessed by RE-NORMALIZING (self-checkable, like HASH-7);
// a quarantine record is self-consistent (severity = max of its detections; summary totals = its detections;
// content_hash well-formed 64-hex; reason/action recognized); and -- the SIS load-bearing claim, the ICE-11
// analog -- the DEPLOYED pattern detector carries NO JavaScript RegExp (the build-time fidelity (§4.4) now
// witnessed at OUTPUT/deploy time, catching a regression between build and deploy).
//
// Shape: { claims, exempt:[{path,reason}], deferred:[] }. Audit context: { patternsSource: string }.

const SEV = (c) => (c === 'HGL' || c === 'CTL') ? 'HIGH' : (c === 'INV' ? 'MEDIUM' : 'LOW');
const RANK = { LOW: 0, MEDIUM: 1, HIGH: 2, CRITICAL: 3 };
const EVENTS = ['fnsr.document.sanitized', 'fnsr.input.quarantined'];
const CATEGORIES = ['HGL', 'INV', 'CTL'];
const REASONS = ['CHARSET_TRANSCODING_FAILED', 'CHARSET_CORRUPTION', 'JSON_MAX_DEPTH_EXCEEDED',
  'JSON_MAX_KEYS_EXCEEDED', 'JSON_MAX_KEY_LENGTH_EXCEEDED', 'JSON_MAX_ARRAY_LENGTH_EXCEEDED',
  'JSON_MAX_STRING_LENGTH_EXCEEDED', 'SYNTACTIC_ATTACK_DETECTED', 'SIS_INTERNAL_ERROR'];
const ACTIONS = ['quarantine_full', 'quarantine_partial', 'flag_for_review'];

const CLAIMS = [
  {
    id: 'SIS-1-event-recognized',
    desc: 'event is a recognized SIS output type (sanitized or quarantined).',
    covers: ['event'],
    applies: () => true,
    check: (a) => EVENTS.includes(a.event) ? [] : [`unrecognized event ${JSON.stringify(a.event)}`],
  },
  {
    id: 'SIS-2-sanitized-is-nfc',
    // LOAD-BEARING (self-checkable, like HASH-7): the sanitized text must already be NFC -- re-normalize and
    // compare. A non-NFC "sanitized" output is the exact unwitnessed claim the Auditor exists to catch.
    desc: 'A sanitized output\'s text is NFC -- witnessed by re-normalizing (text === text.normalize("NFC")).',
    covers: ['text'],
    applies: () => true,
    check: (a) => (a.event !== 'fnsr.document.sanitized') ? []
      : ((typeof a.text === 'string' && a.text === a.text.normalize('NFC'))
        ? [] : ['sanitized text is not NFC (re-normalizing changes it) -- unwitnessed normalization claim']),
  },
  {
    id: 'SIS-3-anchors-total-monotonic',
    desc: 'Position anchors are well-formed: present, start at orig 0, and non-decreasing in both axes (a total, deterministic map).',
    covers: ['anchors', 'anchors[].orig', 'anchors[].norm'],
    applies: () => true,
    check: (a) => {
      if (a.event !== 'fnsr.document.sanitized') return [];
      const an = a.anchors || [];
      const out = [];
      if (!Array.isArray(an) || an.length < 2) out.push('sanitized output lacks position anchors (>= start+end)');
      else {
        if (an[0].orig !== 0 || an[0].norm !== 0) out.push('anchors do not start at {orig:0, norm:0}');
        for (let i = 1; i < an.length; i++) if (an[i].orig < an[i - 1].orig || an[i].norm < an[i - 1].norm) out.push(`anchors not monotonic at index ${i}`);
      }
      return out;
    },
  },
  {
    id: 'SIS-4-detections-wellformed',
    desc: 'Each detection has a recognized category and an integer position; a homoglyph (HGL) carries its mimicked character.',
    covers: ['detections', 'detections[].category', 'detections[].position', 'detections[].codepoint', 'detections[].mimics'],
    applies: () => true,
    check: (a) => {
      const dets = (a.detections) || (a.quarantine_record && a.quarantine_record.detections) || [];
      return dets.flatMap((d, i) => {
        const errs = [];
        if (!CATEGORIES.includes(d.category)) errs.push(`detection ${i} category ${JSON.stringify(d.category)} unrecognized`);
        if (!Number.isInteger(d.position)) errs.push(`detection ${i} position not an integer`);
        if (d.category === 'HGL' && typeof d.mimics !== 'string') errs.push(`detection ${i} (HGL) carries no mimicked character`);
        return errs;
      });
    },
  },
  {
    id: 'SIS-5-quarantine-self-consistent',
    desc: 'A quarantine record is self-consistent: severity = max severity of its detections; summary totals/categories match its detections; content_hash is a 64-hex SHA-256; reason_code and action are recognized.',
    covers: ['quarantine_record'],
    applies: () => true,
    check: (a) => {
      if (a.event !== 'fnsr.input.quarantined') return [];
      const r = a.quarantine_record || {};
      const out = [];
      const dets = r.detections || [];
      const expSev = dets.length ? dets.map((d) => SEV(d.category)).reduce((m, s) => (RANK[s] > RANK[m] ? s : m), 'LOW') : 'LOW';
      if (r.severity !== expSev) out.push(`severity ${r.severity} != max of detections ${expSev} -- unwitnessed severity`);
      const s = r.detection_summary || {};
      if (s.total_detections !== dets.length) out.push(`detection_summary.total ${s.total_detections} != detections.length ${dets.length}`);
      const cats = [...new Set(dets.map((d) => d.category))].sort();
      if (JSON.stringify((s.categories || []).slice().sort()) !== JSON.stringify(cats)) out.push('detection_summary.categories != unique detection categories');
      if (!/^[a-f0-9]{64}$/.test((r.forensic_reference || {}).content_hash || '')) out.push('content_hash is not a well-formed 64-hex SHA-256');
      if (!REASONS.includes((r.disposition || {}).reason_code)) out.push(`reason_code ${JSON.stringify((r.disposition || {}).reason_code)} unrecognized`);
      if (!ACTIONS.includes((r.disposition || {}).action)) out.push(`disposition.action ${JSON.stringify((r.disposition || {}).action)} unrecognized`);
      return out;
    },
  },
  {
    id: 'SIS-6-detector-no-regex',
    // The ICE-11 analog: §4.4 prohibits backtracking regex incl. JS RegExp. Held at BUILD (the conformance
    // test); witnessed again at OUTPUT/deploy time against the DEPLOYED source -- a regression between build
    // and deploy (or a hand-edit) that reintroduced RegExp into the sanitizer's detector is a finding. ctx-
    // sourced invariant: it witnesses an external property, not an artifact assertion, so it covers nothing.
    // HEURISTIC TRIPWIRE (named): detecting regex via regex is undecidable in general, so this catches the
    // common reintroductions -- `new RegExp`, a regex literal, or a regex method call -- and FAILS-SECURE
    // (flags rather than misses) on ambiguity. The deployed detector is regex-free, so it passes cleanly.
    desc: 'The deployed pattern detector source carries NO JavaScript RegExp (§4.4 -- no backtracking regex reaches the sanitizer; heuristic, fail-secure).',
    covers: [],
    applies: (ctx) => typeof ctx.patternsSource === 'string',
    check: (a, ctx) => (/\bnew RegExp\b|\/(?![/*])(?:\\.|[^/\n\\])+\/[gimsuy]*|\.(test|exec|match|matchAll|replace|replaceAll|split|search)\s*\(/.test(ctx.patternsSource))
      ? ['the deployed pattern detector uses JavaScript RegExp -- §4.4 prohibits backtracking regex (ReDoS)'] : [],
  },
];

const EXEMPT = [
  { path: 'charset', reason: 'echo' },      // the detected charset (a processing descriptor; witnessing needs the original bytes, absent from the output)
  { path: 'hadBom', reason: 'echo' },
  { path: 'normalized', reason: 'echo' },
];

export const SIS_LEDGER = { claims: CLAIMS, exempt: EXEMPT, deferred: [] };
