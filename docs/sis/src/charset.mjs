// §3.5 / §4.3 — Charset detection & transcoding to UTF-8

/**
 * @param {Uint8Array|number[]} bytes
 * @param {string} [declaredCharset]
 * @returns {{ok:true,charset:string,hadBom:boolean,bomLength:number,text:string,transcoded:boolean}|{ok:false,reason:string}}
 */
export function decode(bytes, declaredCharset) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);

  // (1) DETECT + STRIP BOM
  let hadBom = false;
  let bomLength = 0;
  let bomCharset = null;

  if (b.length >= 3 && b[0] === 0xEF && b[1] === 0xBB && b[2] === 0xBF) {
    hadBom = true;
    bomLength = 3;
    bomCharset = 'utf-8';
  } else if (b.length >= 2 && b[0] === 0xFF && b[1] === 0xFE) {
    hadBom = true;
    bomLength = 2;
    bomCharset = 'utf-16le';
  } else if (b.length >= 2 && b[0] === 0xFE && b[1] === 0xFF) {
    hadBom = true;
    bomLength = 2;
    bomCharset = 'utf-16be';
  }

  // (2) Choose charset
  let charset;
  if (bomCharset) {
    charset = bomCharset;
  } else if (declaredCharset) {
    charset = declaredCharset.toLowerCase();
  } else {
    charset = 'utf-8';
  }

  const payload = b.subarray(bomLength);

  // (3) TRANSCODE
  let text;
  let replacements = 0;
  let totalCodepoints = 0;

  if (charset === 'utf-8') {
    const result = decodeUtf8(payload);
    if (result.error) {
      return { ok: false, reason: 'CHARSET_TRANSCODING_FAILED' };
    }
    text = result.text;
    replacements = result.replacements;
    totalCodepoints = result.totalCodepoints;
  } else if (charset === 'iso-8859-1' || charset === 'latin1') {
    text = decodeLatin1(payload);
    totalCodepoints = payload.length;
    replacements = 0;
  } else if (charset === 'utf-16le') {
    const result = decodeUtf16(payload, true);
    if (result.error) {
      return { ok: false, reason: 'CHARSET_TRANSCODING_FAILED' };
    }
    text = result.text;
    replacements = result.replacements;
    totalCodepoints = result.totalCodepoints;
  } else if (charset === 'utf-16be') {
    const result = decodeUtf16(payload, false);
    if (result.error) {
      return { ok: false, reason: 'CHARSET_TRANSCODING_FAILED' };
    }
    text = result.text;
    replacements = result.replacements;
    totalCodepoints = result.totalCodepoints;
  } else {
    // Unknown charset — attempt UTF-8
    const result = decodeUtf8(payload);
    if (result.error) {
      return { ok: false, reason: 'CHARSET_TRANSCODING_FAILED' };
    }
    text = result.text;
    replacements = result.replacements;
    totalCodepoints = result.totalCodepoints;
  }

  // (4) VALIDATE replacement-char ratio
  if (totalCodepoints > 0 && replacements / totalCodepoints > 0.05) {
    return { ok: false, reason: 'CHARSET_CORRUPTION' };
  }

  const transcoded = (charset !== 'utf-8') || hadBom;

  return { ok: true, charset, hadBom, bomLength, text, transcoded };
}

/** Decode UTF-8 bytes directly (no TextDecoder). Returns error=true on invalid sequence. */
function decodeUtf8(bytes) {
  let text = '';
  let replacements = 0;
  let totalCodepoints = 0;
  let i = 0;
  const len = bytes.length;

  while (i < len) {
    const b0 = bytes[i];

    if (b0 < 0x80) {
      // ASCII
      text += String.fromCodePoint(b0);
      totalCodepoints++;
      i++;
    } else if (b0 < 0xC0) {
      // Lone continuation byte — invalid
      return { error: true };
    } else if (b0 < 0xE0) {
      // 2-byte sequence
      if (i + 1 >= len) return { error: true };
      const b1 = bytes[i + 1];
      if ((b1 & 0xC0) !== 0x80) return { error: true };
      const cp = ((b0 & 0x1F) << 6) | (b1 & 0x3F);
      if (cp < 0x80) return { error: true }; // overlong
      text += String.fromCodePoint(cp);
      totalCodepoints++;
      i += 2;
    } else if (b0 < 0xF0) {
      // 3-byte sequence
      if (i + 2 >= len) return { error: true };
      const b1 = bytes[i + 1];
      const b2 = bytes[i + 2];
      if ((b1 & 0xC0) !== 0x80 || (b2 & 0xC0) !== 0x80) return { error: true };
      const cp = ((b0 & 0x0F) << 12) | ((b1 & 0x3F) << 6) | (b2 & 0x3F);
      if (cp < 0x800) return { error: true }; // overlong
      if (cp >= 0xD800 && cp <= 0xDFFF) return { error: true }; // surrogate
      text += String.fromCodePoint(cp);
      totalCodepoints++;
      i += 3;
    } else if (b0 < 0xF8) {
      // 4-byte sequence
      if (i + 3 >= len) return { error: true };
      const b1 = bytes[i + 1];
      const b2 = bytes[i + 2];
      const b3 = bytes[i + 3];
      if ((b1 & 0xC0) !== 0x80 || (b2 & 0xC0) !== 0x80 || (b3 & 0xC0) !== 0x80) return { error: true };
      const cp = ((b0 & 0x07) << 18) | ((b1 & 0x3F) << 12) | ((b2 & 0x3F) << 6) | (b3 & 0x3F);
      if (cp < 0x10000) return { error: true }; // overlong
      if (cp > 0x10FFFF) return { error: true }; // out of Unicode range
      text += String.fromCodePoint(cp);
      totalCodepoints++;
      i += 4;
    } else {
      // Invalid leading byte
      return { error: true };
    }
  }

  return { error: false, text, replacements, totalCodepoints };
}

/** ISO-8859-1 / Latin-1: each byte is its codepoint directly. */
function decodeLatin1(bytes) {
  let text = '';
  for (let i = 0; i < bytes.length; i++) {
    text += String.fromCodePoint(bytes[i]);
  }
  return text;
}

/** Decode UTF-16 (LE or BE). Returns error=true on odd byte count. */
function decodeUtf16(bytes, littleEndian) {
  if (bytes.length % 2 !== 0) return { error: true };
  let text = '';
  let replacements = 0;
  let totalCodepoints = 0;
  const units = bytes.length / 2;

  for (let i = 0; i < units; i++) {
    const off = i * 2;
    const hi = bytes[off];
    const lo = bytes[off + 1];
    const unit = littleEndian ? (lo << 8) | hi : (hi << 8) | lo;

    if (unit >= 0xD800 && unit <= 0xDBFF) {
      // High surrogate — expect low surrogate
      if (i + 1 >= units) return { error: true };
      i++;
      const off2 = i * 2;
      const hi2 = bytes[off2];
      const lo2 = bytes[off2 + 1];
      const low = littleEndian ? (lo2 << 8) | hi2 : (hi2 << 8) | lo2;
      if (low < 0xDC00 || low > 0xDFFF) return { error: true };
      const cp = 0x10000 + ((unit - 0xD800) << 10) + (low - 0xDC00);
      text += String.fromCodePoint(cp);
      totalCodepoints++;
    } else if (unit >= 0xDC00 && unit <= 0xDFFF) {
      // Lone low surrogate — invalid
      return { error: true };
    } else {
      text += String.fromCodePoint(unit);
      totalCodepoints++;
    }
  }

  return { error: false, text, replacements, totalCodepoints };
}
