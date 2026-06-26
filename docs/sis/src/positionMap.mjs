export function identity(len) {
  return [{ orig: 0, norm: 0 }, { orig: len, norm: len }];
}

export function build(anchors) {
  const seen = new Map();
  for (const a of anchors) {
    if (!seen.has(a.orig)) seen.set(a.orig, a);
  }
  const sorted = [...seen.values()].sort((a, b) => a.orig - b.orig);
  const first = sorted[0];
  const last = sorted[sorted.length - 1];
  const result = [];
  if (!first || first.orig !== 0) result.push({ orig: 0, norm: 0 });
  for (const a of sorted) result.push({ orig: a.orig, norm: a.norm });
  if (result[result.length - 1].orig !== last.orig) result.push({ orig: last.orig, norm: last.norm });
  return result;
}

export function mapOffset(target, anchors, direction = 'original_to_normalized') {
  if (!anchors || anchors.length === 0) return target;
  const fwd = direction === 'original_to_normalized';
  const getSrc = fwd ? (a) => a.orig : (a) => a.norm;
  const getDst = fwd ? (a) => a.norm : (a) => a.orig;
  const sorted = [...anchors].sort((a, b) => getSrc(a) - getSrc(b));
  const first = sorted[0];
  const last = sorted[sorted.length - 1];
  const clamped = Math.max(getSrc(first), Math.min(getSrc(last), target));
  if (sorted.length === 1) return getDst(sorted[0]);
  let left = sorted[0];
  let right = sorted[sorted.length - 1];
  for (let i = 0; i < sorted.length; i++) {
    if (getSrc(sorted[i]) <= clamped) left = sorted[i];
  }
  for (let i = sorted.length - 1; i >= 0; i--) {
    if (getSrc(sorted[i]) >= clamped) right = sorted[i];
  }
  if (getSrc(left) === clamped) return getDst(left);
  const srcSpan = getSrc(right) - getSrc(left);
  if (srcSpan === 0) return getDst(left);
  return getDst(left) + Math.round((clamped - getSrc(left)) * (getDst(right) - getDst(left)) / srcSpan);
}
