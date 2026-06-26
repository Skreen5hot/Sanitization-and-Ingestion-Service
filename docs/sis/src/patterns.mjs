export const HOMOGLYPHS = Object.freeze({
  0x0430: 'a',
  0x0435: 'e',
  0x043E: 'o',
  0x0440: 'p',
  0x0441: 'c',
  0x0445: 'x',
  0x0455: 's',
  0x0456: 'i',
  0x03BF: 'o',
  0x0391: 'A',
});

export const INVISIBLE = new Set([
  0x200B,
  0x200C,
  0x200D,
  0xFEFF,
  0x2060,
  0x00AD,
]);

export function detect(text) {
  const codepoints = [...text];
  const detections = [];
  for (let i = 0; i < codepoints.length; i++) {
    const cp = codepoints[i].codePointAt(0);
    if (Object.prototype.hasOwnProperty.call(HOMOGLYPHS, cp)) {
      detections.push({ category: 'HGL', position: i, codepoint: cp, mimics: HOMOGLYPHS[cp] });
    } else if (INVISIBLE.has(cp)) {
      detections.push({ category: 'INV', position: i, codepoint: cp });
    } else if ((cp < 0x20 && cp !== 0x09 && cp !== 0x0A && cp !== 0x0D) || (cp >= 0x80 && cp <= 0x9F)) {
      detections.push({ category: 'CTL', position: i, codepoint: cp });
    }
  }
  return detections;
}

export function severityOf(category) {
  if (category === 'HGL' || category === 'CTL') return 'HIGH';
  if (category === 'INV') return 'MEDIUM';
  return 'LOW';
}
