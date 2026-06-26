// SIS demo (client-side, data in = the live built core). Encodes input to bytes, runs the §4.1 pipeline
// via the built sanitize(), and renders the sanitized document or the fail-secure quarantine record.
import { sanitize } from '../sis/src/sanitize.mjs';

const $ = (id) => document.getElementById(id);
const HEX = (s) => s.trim().split(/\s+/).map((h) => parseInt(h, 16));
const DEEP = (n) => { let s = ''; for (let i = 0; i < n; i++) s += '{"a":'; s += '1'; for (let i = 0; i < n; i++) s += '}'; return s; };

const SAMPLES = {
  clean: { bytes: HEX('48 65 6C 6C 6F') },
  bom: { bytes: HEX('EF BB BF 48 65 6C 6C 6F') },
  latin1: { bytes: HEX('48 E9 6C 6C 6F'), opts: { declaredCharset: 'iso-8859-1' } },
  cafe: { bytes: HEX('63 61 66 65 CC 81') },
  homoglyph: { bytes: HEX('70 D0 B0 79 70 61 6C') },
  invisible: { bytes: HEX('61 62 E2 80 8B 63 64') },
  jsonbomb: { bytes: [...DEEP(20)].map((c) => c.charCodeAt(0)) },
};

function setStages(result) {
  for (const s of ['charset', 'envelope', 'normalize', 'patterns', 'aggregate']) {
    const el = $('st-' + s); el.className = 'stage';
  }
  const q = result.event === 'fnsr.input.quarantined';
  const reason = q ? result.quarantine_record.disposition.reason_code : null;
  const fail = { CHARSET_TRANSCODING_FAILED: 'charset', CHARSET_CORRUPTION: 'charset' };
  if (reason && /^JSON_/.test(reason)) fail[reason] = 'envelope';
  if (reason === 'SYNTACTIC_ATTACK_DETECTED') fail[reason] = 'patterns';
  const failedStage = reason ? (fail[reason] || 'aggregate') : null;
  for (const s of ['charset', 'envelope', 'normalize', 'patterns', 'aggregate']) {
    const el = $('st-' + s);
    if (failedStage === s) el.classList.add('bad');
    else if (!failedStage || ['charset', 'envelope', 'normalize', 'patterns', 'aggregate'].indexOf(s) < ['charset', 'envelope', 'normalize', 'patterns', 'aggregate'].indexOf(failedStage)) el.classList.add('ok');
  }
}

function detTable(dets) {
  if (!dets || !dets.length) return '<p class="kv">No detections.</p>';
  return '<table><tr><th>Category</th><th>Position</th><th>Codepoint</th><th>Severity</th></tr>'
    + dets.map((d) => `<tr><td>${d.category}</td><td>${d.position}</td><td>U+${(d.codepoint || 0).toString(16).toUpperCase().padStart(4, '0')}${d.mimics ? ' (mimics "' + d.mimics + '")' : ''}</td><td class="sev-${sev(d.category)}">${sev(d.category)}</td></tr>`).join('')
    + '</table>';
}
const sev = (c) => (c === 'HGL' || c === 'CTL') ? 'HIGH' : (c === 'INV' ? 'MEDIUM' : 'LOW');

function render(result) {
  setStages(result);
  const el = $('result'); el.style.display = '';
  if (result.event === 'fnsr.document.sanitized') {
    el.className = 'panel sanitized';
    el.innerHTML = `<div class="verdict">&#10003; document.sanitized</div>`
      + `<p class="kv"><b>Sanitized text (UTF-8 / NFC):</b> <span class="mono">${escapeHtml(result.text)}</span></p>`
      + `<p class="kv"><b>charset:</b> ${result.charset} &middot; <b>BOM stripped:</b> ${!!result.hadBom} &middot; <b>NFC-normalized:</b> ${!!result.normalized} &middot; <b>position anchors:</b> ${(result.anchors || []).length}</p>`
      + detTable(result.detections);
  } else {
    const r = result.quarantine_record;
    el.className = 'panel quarantined';
    el.innerHTML = `<div class="verdict">&#9888; input.quarantined</div>`
      + `<p class="kv"><b>reason_code:</b> <span class="mono">${r.disposition.reason_code}</span> &middot; <b>action:</b> ${r.disposition.action}</p>`
      + `<p class="kv"><b>severity:</b> <span class="sev-${r.severity}">${r.severity}</span> &middot; <b>detections:</b> ${r.detection_summary.total_detections} &middot; <b>score:</b> ${(+r.detection_summary.confidence_weighted_score).toFixed(3)}</p>`
      + `<p class="kv"><b>content_hash (SHA-256):</b> <span class="mono">${r.forensic_reference.content_hash}</span></p>`
      + detTable(r.detections);
  }
}
function escapeHtml(s) { return String(s).replace(/[&<>]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' }[c])); }

function runBytes(bytes, opts) { try { render(sanitize(bytes, opts || {})); } catch (e) { const el = $('result'); el.style.display = ''; el.className = 'panel quarantined'; el.innerHTML = '<div class="verdict">demo error</div><p class="kv">' + escapeHtml(String(e && e.message || e)) + '</p>'; } }

$('run').addEventListener('click', () => runBytes([...new TextEncoder().encode($('in').value)]));
for (const b of document.querySelectorAll('button[data-s]')) {
  b.addEventListener('click', () => { const s = SAMPLES[b.dataset.s]; runBytes(s.bytes, s.opts); });
}
