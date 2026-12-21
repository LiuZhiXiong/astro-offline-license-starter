const BASE64URL_ALPHABET =
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

const BASE64URL_LOOKUP = new Int16Array(128).fill(-1);
for (let i = 0; i < BASE64URL_ALPHABET.length; i += 1) {
  BASE64URL_LOOKUP[BASE64URL_ALPHABET.charCodeAt(i)] = i;
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: true });

export function utf8ToBytes(value: string): Uint8Array<ArrayBuffer> {
  return textEncoder.encode(value);
}

export function bytesToUtf8(bytes: Uint8Array): string {
  return textDecoder.decode(bytes);
}

/**
 * Pure-JS RFC 4648 Base64URL encoder (no padding, zero Node Buffer dependency).
 */
export function encodeBase64Url(bytes: Uint8Array): string {
  let output = '';
  const len = bytes.length;
  let i = 0;

  while (i + 2 < len) {
    const n = (bytes[i]! << 16) | (bytes[i + 1]! << 8) | bytes[i + 2]!;
    output +=
      BASE64URL_ALPHABET[(n >>> 18) & 63]! +
      BASE64URL_ALPHABET[(n >>> 12) & 63]! +
      BASE64URL_ALPHABET[(n >>> 6) & 63]! +
      BASE64URL_ALPHABET[n & 63]!;
    i += 3;
  }

  const remaining = len - i;
  if (remaining === 1) {
    const n = bytes[i]! << 16;
    output +=
      BASE64URL_ALPHABET[(n >>> 18) & 63]! +
      BASE64URL_ALPHABET[(n >>> 12) & 63]!;
  } else if (remaining === 2) {
    const n = (bytes[i]! << 16) | (bytes[i + 1]! << 8);
    output +=
      BASE64URL_ALPHABET[(n >>> 18) & 63]! +
      BASE64URL_ALPHABET[(n >>> 12) & 63]! +
      BASE64URL_ALPHABET[(n >>> 6) & 63]!;
  }

  return output;
}

/**
 * Strict RFC 4648 Base64URL decoder.
 * Rejects padding (`=`), whitespace, invalid characters, invalid lengths,
 * and non-zero trailing bits to prevent token malleability.
 */
export function decodeBase64Url(input: string): Uint8Array<ArrayBuffer> {
  if (typeof input !== 'string' || input.length === 0) {
    throw new Error('Base64URL input must be a non-empty string.');
  }

  const len = input.length;
  const mod = len % 4;
  if (mod === 1) {
    throw new Error('Invalid Base64URL length.');
  }

  const outLen = Math.floor((len * 3) / 4);
  const out = new Uint8Array(outLen);
  let outIdx = 0;

  const decodeChar = (index: number): number => {
    const code = input.charCodeAt(index);
    if (code >= 128) {
      throw new Error('Invalid character in Base64URL string.');
    }
    const val = BASE64URL_LOOKUP[code]!;
    if (val === -1) {
      throw new Error('Invalid character in Base64URL string.');
    }
    return val;
  };

  let i = 0;
  const fullQuadLimit = len - mod;
  while (i < fullQuadLimit) {
    const c0 = decodeChar(i);
    const c1 = decodeChar(i + 1);
    const c2 = decodeChar(i + 2);
    const c3 = decodeChar(i + 3);
    const n = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;
    out[outIdx++] = (n >>> 16) & 0xff;
    out[outIdx++] = (n >>> 8) & 0xff;
    out[outIdx++] = n & 0xff;
    i += 4;
  }

  if (mod === 2) {
    const c0 = decodeChar(i);
    const c1 = decodeChar(i + 1);
    // Lower 4 bits of c1 must be 0 in canonical base64url.
    if ((c1 & 0x0f) !== 0) {
      throw new Error('Non-canonical trailing bits in Base64URL string.');
    }
    out[outIdx++] = ((c0 << 2) | (c1 >>> 4)) & 0xff;
  } else if (mod === 3) {
    const c0 = decodeChar(i);
    const c1 = decodeChar(i + 1);
    const c2 = decodeChar(i + 2);
    // Lower 2 bits of c2 must be 0 in canonical base64url.
    if ((c2 & 0x03) !== 0) {
      throw new Error('Non-canonical trailing bits in Base64URL string.');
    }
    out[outIdx++] = ((c0 << 2) | (c1 >>> 4)) & 0xff;
    out[outIdx++] = (((c1 & 0x0f) << 4) | (c2 >>> 2)) & 0xff;
  }

  return out;
}

/**
 * Deterministic canonical JSON serialization with recursive lexicographical
 * key sorting. Ensures identical payloads always produce identical signing bytes.
 */
export function canonicalJsonStringify(value: unknown): string {
  if (value === null) {
    return 'null';
  }

  const valueType = typeof value;
  if (valueType === 'boolean' || valueType === 'string') {
    return JSON.stringify(value);
  }

  if (valueType === 'number') {
    if (!Number.isFinite(value)) {
      throw new Error('Canonical JSON does not allow NaN or Infinity.');
    }
    return Object.is(value, -0) ? '0' : JSON.stringify(value);
  }

  if (Array.isArray(value)) {
    const items = value.map((item) =>
      item === undefined ? 'null' : canonicalJsonStringify(item),
    );
    return `[${items.join(',')}]`;
  }

  if (valueType === 'object') {
    const record = value as Record<string, unknown>;
    const keys = Object.keys(record).sort();
    const entries: string[] = [];
    for (const key of keys) {
      const prop = record[key];
      if (prop === undefined) {
        continue;
      }
      entries.push(`${JSON.stringify(key)}:${canonicalJsonStringify(prop)}`);
    }
    return `{${entries.join(',')}}`;
  }

  throw new Error(`Unsupported value type in canonical JSON: ${valueType}`);
}
