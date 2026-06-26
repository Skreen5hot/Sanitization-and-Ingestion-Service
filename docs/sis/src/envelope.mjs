export const LIMITS = {
  maxDepth: 10,
  maxKeyLength: 256,
  maxStringLength: 1572864,
  maxArrayLength: 1000,
  maxObjectKeys: 100,
};

export function validate(text) {
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch (_) {
    return { ok: true };
  }

  const stack = [{ value: parsed, depth: 1 }];

  while (stack.length > 0) {
    const { value, depth } = stack.pop();

    if (Array.isArray(value)) {
      if (depth > LIMITS.maxDepth) return { ok: false, reason: 'JSON_MAX_DEPTH_EXCEEDED' };
      if (value.length > LIMITS.maxArrayLength) return { ok: false, reason: 'JSON_MAX_ARRAY_LENGTH_EXCEEDED' };
      for (let i = 0; i < value.length; i++) {
        const child = value[i];
        if (child !== null && typeof child === 'object') {
          stack.push({ value: child, depth: depth + 1 });
        } else if (typeof child === 'string') {
          if (child.length > LIMITS.maxStringLength) return { ok: false, reason: 'JSON_MAX_STRING_LENGTH_EXCEEDED' };
        }
      }
    } else if (value !== null && typeof value === 'object') {
      if (depth > LIMITS.maxDepth) return { ok: false, reason: 'JSON_MAX_DEPTH_EXCEEDED' };
      const keys = Object.keys(value);
      if (keys.length > LIMITS.maxObjectKeys) return { ok: false, reason: 'JSON_MAX_KEYS_EXCEEDED' };
      for (const key of keys) {
        if (key.length > LIMITS.maxKeyLength) return { ok: false, reason: 'JSON_MAX_KEY_LENGTH_EXCEEDED' };
        const child = value[key];
        if (child !== null && typeof child === 'object') {
          stack.push({ value: child, depth: depth + 1 });
        } else if (typeof child === 'string') {
          if (child.length > LIMITS.maxStringLength) return { ok: false, reason: 'JSON_MAX_STRING_LENGTH_EXCEEDED' };
        }
      }
    }
  }

  return { ok: true };
}
