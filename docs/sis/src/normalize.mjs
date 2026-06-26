import { build, identity } from './positionMap.mjs';

export function toNFC(text) {
  const nfc = text.normalize('NFC');
  const changed = nfc !== text;

  if (!changed) {
    return { nfc, anchors: identity([...text].length), changed: false };
  }

  const origCPs = [...text];
  const nfcCPs = [...nfc];
  const anchors = [];

  let oi = 0;
  let ni = 0;

  anchors.push({ orig: 0, norm: 0 });

  while (oi < origCPs.length && ni < nfcCPs.length) {
    // Try to find the smallest run [oi..oi+rLen) that normalizes to [ni..ni+sLen)
    let matched = false;
    for (let rLen = 1; rLen <= origCPs.length - oi; rLen++) {
      const origSlice = origCPs.slice(oi, oi + rLen).join('');
      for (let sLen = 1; sLen <= nfcCPs.length - ni; sLen++) {
        const nfcSlice = nfcCPs.slice(ni, ni + sLen).join('');
        if (origSlice.normalize('NFC') === nfcSlice) {
          if (rLen !== sLen) {
            anchors.push({ orig: oi, norm: ni });
          }
          oi += rLen;
          ni += sLen;
          matched = true;
          break;
        }
      }
      if (matched) break;
    }
    if (!matched) {
      oi++;
      ni++;
    }
  }

  anchors.push({ orig: origCPs.length, norm: nfcCPs.length });

  return { nfc, anchors: build(anchors), changed: true };
}
