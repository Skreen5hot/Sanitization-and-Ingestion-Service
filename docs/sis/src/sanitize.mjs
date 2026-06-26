import { decode } from './charset.mjs';
import { validate } from './envelope.mjs';
import { toNFC } from './normalize.mjs';
import { detect, severityOf } from './patterns.mjs';
import { record } from './quarantine.mjs';

export function sanitize(bytes, opts = {}) {
  try {
    const bytesArr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);

    // Stage 1: Charset decode
    let cs;
    try {
      cs = decode(bytesArr, opts.declaredCharset);
    } catch (e) {
      const qr = record('SIS_INTERNAL_ERROR', [], '', { internalError: String(e) });
      return { event: 'fnsr.input.quarantined', quarantine_record: qr };
    }
    if (!cs.ok) {
      const qr = record(cs.reason, [], '', {});
      return { event: 'fnsr.input.quarantined', quarantine_record: qr };
    }

    // Stage 0: Envelope validation
    let env;
    try {
      env = validate(cs.text);
    } catch (e) {
      const qr = record('SIS_INTERNAL_ERROR', [], cs.text, { internalError: String(e) });
      return { event: 'fnsr.input.quarantined', quarantine_record: qr };
    }
    if (!env.ok) {
      const qr = record(env.reason, [], cs.text, {});
      return { event: 'fnsr.input.quarantined', quarantine_record: qr };
    }

    // Stage 3: NFC normalization
    let nfc, anchors, changed;
    try {
      ({ nfc, anchors, changed } = toNFC(cs.text));
    } catch (e) {
      const qr = record('SIS_INTERNAL_ERROR', [], cs.text, { internalError: String(e) });
      return { event: 'fnsr.input.quarantined', quarantine_record: qr };
    }

    // Stage 4: Pattern detection
    let detections;
    try {
      detections = detect(nfc);
    } catch (e) {
      const qr = record('SIS_INTERNAL_ERROR', [], cs.text, { internalError: String(e) });
      return { event: 'fnsr.input.quarantined', quarantine_record: qr };
    }

    // Stage 7: Aggregate
    const HIGH_CRITICAL = new Set(['HIGH', 'CRITICAL']);
    const hasAttack = detections.some(d => HIGH_CRITICAL.has(severityOf(d.category)));
    if (hasAttack) {
      const qr = record('SYNTACTIC_ATTACK_DETECTED', detections, cs.text, {});
      return { event: 'fnsr.input.quarantined', quarantine_record: qr };
    }

    return {
      event: 'fnsr.document.sanitized',
      text: nfc,
      charset: cs.charset,
      hadBom: cs.hadBom,
      normalized: changed,
      anchors,
      detections
    };
  } catch (e) {
    const qr = record('SIS_INTERNAL_ERROR', [], '', { internalError: String(e) });
    return { event: 'fnsr.input.quarantined', quarantine_record: qr };
  }
}
