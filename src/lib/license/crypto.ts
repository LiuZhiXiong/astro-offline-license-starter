import {
  bytesToUtf8,
  canonicalJsonStringify,
  decodeBase64Url,
  encodeBase64Url,
  utf8ToBytes,
} from './encoding';
import type {
  GeneratedKeyPair,
  LicenseHeader,
  LicensePayload,
  LicensePrivateJwk,
  LicensePublicJwk,
  ParsedLicenseToken,
  VerifyLicenseOptions,
  VerifyLicenseResult,
} from './types';

const ECDSA_KEY_PARAMS: EcKeyImportParams = {
  name: 'ECDSA',
  namedCurve: 'P-256',
};

const ECDSA_SIGN_PARAMS: EcdsaParams = {
  name: 'ECDSA',
  hash: 'SHA-256',
};

const P256_COORDINATE_BYTES = 32;
const P256_SIGNATURE_BYTES = 64;
const DEFAULT_CLOCK_SKEW_SECONDS = 60;

function getSubtleCrypto(): SubtleCrypto {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error(
      'WebCrypto SubtleCrypto is unavailable in this runtime (requires HTTPS, localhost, or Node 20+).',
    );
  }
  return subtle;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function assertBase64UrlByteLength(
  value: unknown,
  field: string,
  expectedLength: number,
): string {
  if (typeof value !== 'string' || value.length === 0) {
    throw new Error(`JWK field "${field}" must be a non-empty Base64URL string.`);
  }
  const decoded = decodeBase64Url(value);
  if (decoded.byteLength !== expectedLength) {
    throw new Error(
      `JWK field "${field}" must decode to ${expectedLength} bytes (got ${decoded.byteLength}).`,
    );
  }
  return value;
}

function assertValidPublicJwk(jwk: unknown): LicensePublicJwk {
  if (!isPlainObject(jwk)) {
    throw new Error('Public JWK must be a JSON object.');
  }
  if ('d' in jwk && jwk.d !== undefined) {
    throw new Error(
      'Refusing to import a private JWK (contains "d") as a public verification key.',
    );
  }
  if (jwk.kty !== 'EC') {
    throw new Error(`Unsupported JWK key type "${String(jwk.kty)}" (expected "EC").`);
  }
  if (jwk.crv !== 'P-256') {
    throw new Error(`Unsupported JWK curve "${String(jwk.crv)}" (expected "P-256").`);
  }
  if (jwk.alg !== undefined && jwk.alg !== 'ES256') {
    throw new Error(`Unsupported JWK algorithm "${String(jwk.alg)}" (expected "ES256").`);
  }

  const x = assertBase64UrlByteLength(jwk.x, 'x', P256_COORDINATE_BYTES);
  const y = assertBase64UrlByteLength(jwk.y, 'y', P256_COORDINATE_BYTES);

  if (jwk.kid !== undefined && (typeof jwk.kid !== 'string' || jwk.kid.trim() === '')) {
    throw new Error('JWK field "kid", if present, must be a non-empty string.');
  }

  return {
    kty: 'EC',
    crv: 'P-256',
    x,
    y,
    ...(typeof jwk.kid === 'string' ? { kid: jwk.kid } : {}),
  };
}

function assertValidPrivateJwk(jwk: unknown): LicensePrivateJwk {
  if (!isPlainObject(jwk)) {
    throw new Error('Private JWK must be a JSON object.');
  }
  if (jwk.kty !== 'EC') {
    throw new Error(`Unsupported JWK key type "${String(jwk.kty)}" (expected "EC").`);
  }
  if (jwk.crv !== 'P-256') {
    throw new Error(`Unsupported JWK curve "${String(jwk.crv)}" (expected "P-256").`);
  }
  if (jwk.alg !== undefined && jwk.alg !== 'ES256') {
    throw new Error(`Unsupported JWK algorithm "${String(jwk.alg)}" (expected "ES256").`);
  }

  const x = assertBase64UrlByteLength(jwk.x, 'x', P256_COORDINATE_BYTES);
  const y = assertBase64UrlByteLength(jwk.y, 'y', P256_COORDINATE_BYTES);
  const d = assertBase64UrlByteLength(jwk.d, 'd', P256_COORDINATE_BYTES);

  if (jwk.kid !== undefined && (typeof jwk.kid !== 'string' || jwk.kid.trim() === '')) {
    throw new Error('JWK field "kid", if present, must be a non-empty string.');
  }

  return {
    kty: 'EC',
    crv: 'P-256',
    x,
    y,
    d,
    ...(typeof jwk.kid === 'string' ? { kid: jwk.kid } : {}),
  };
}

function isCryptoKey(value: unknown): value is CryptoKey {
  if (typeof CryptoKey !== 'undefined' && value instanceof CryptoKey) {
    return true;
  }
  if (!isPlainObject(value)) {
    return false;
  }
  return (
    typeof value.type === 'string' &&
    typeof value.algorithm === 'object' &&
    value.algorithm !== null &&
    Array.isArray(value.usages)
  );
}

function assertValidHeader(raw: unknown): LicenseHeader {
  if (!isPlainObject(raw)) {
    throw new TokenParseError('MALFORMED_TOKEN', 'Token header must be a JSON object.');
  }
  if (raw.alg !== 'ES256') {
    throw new TokenParseError(
      'UNSUPPORTED_ALGORITHM',
      `Unsupported header algorithm "${String(raw.alg)}" (expected "ES256").`,
    );
  }
  if (raw.typ !== 'AOL1') {
    throw new TokenParseError(
      'UNSUPPORTED_ALGORITHM',
      `Unsupported token type "${String(raw.typ)}" (expected "AOL1").`,
    );
  }
  if (typeof raw.kid !== 'string' || raw.kid.trim().length === 0) {
    throw new TokenParseError('MALFORMED_TOKEN', 'Token header "kid" must be a non-empty string.');
  }

  return {
    alg: 'ES256',
    typ: 'AOL1',
    kid: raw.kid,
  };
}

function assertValidPayload(raw: unknown): LicensePayload {
  if (!isPlainObject(raw)) {
    throw new TokenParseError('INVALID_PAYLOAD', 'License payload must be a JSON object.');
  }
  if (raw.v !== 1) {
    throw new TokenParseError(
      'INVALID_PAYLOAD',
      `Unsupported license payload version "${String(raw.v)}" (expected 1).`,
    );
  }

  const requireNonEmptyString = (field: string): string => {
    const val = raw[field];
    if (typeof val !== 'string' || val.trim().length === 0) {
      throw new TokenParseError(
        'INVALID_PAYLOAD',
        `License payload field "${field}" must be a non-empty string.`,
      );
    }
    return val;
  };

  const iss = requireNonEmptyString('iss');
  const sub = requireNonEmptyString('sub');
  const plan = requireNonEmptyString('plan');
  const licenseId = requireNonEmptyString('licenseId');
  const kid = requireNonEmptyString('kid');

  if (typeof raw.iat !== 'number' || !Number.isInteger(raw.iat) || raw.iat <= 0) {
    throw new TokenParseError(
      'INVALID_PAYLOAD',
      'License payload field "iat" must be a positive integer Unix timestamp (seconds).',
    );
  }

  let exp: number | undefined;
  if (raw.exp !== undefined) {
    if (typeof raw.exp !== 'number' || !Number.isInteger(raw.exp) || raw.exp <= 0) {
      throw new TokenParseError(
        'INVALID_PAYLOAD',
        'License payload field "exp", if present, must be a positive integer Unix timestamp (seconds).',
      );
    }
    if (raw.exp < raw.iat) {
      throw new TokenParseError(
        'INVALID_PAYLOAD',
        'License payload "exp" cannot be earlier than "iat".',
      );
    }
    exp = raw.exp;
  }

  if (
    !Array.isArray(raw.features) ||
    !raw.features.every((item) => typeof item === 'string' && item.trim().length > 0)
  ) {
    throw new TokenParseError(
      'INVALID_PAYLOAD',
      'License payload field "features" must be an array of non-empty strings.',
    );
  }

  return {
    v: 1,
    iss,
    sub,
    plan,
    licenseId,
    iat: raw.iat,
    ...(exp !== undefined ? { exp } : {}),
    features: [...raw.features],
    kid,
  };
}

class TokenParseError extends Error {
  readonly code: 'MALFORMED_TOKEN' | 'UNSUPPORTED_ALGORITHM' | 'INVALID_PAYLOAD';

  constructor(
    code: 'MALFORMED_TOKEN' | 'UNSUPPORTED_ALGORITHM' | 'INVALID_PAYLOAD',
    message: string,
  ) {
    super(message);
    this.name = 'TokenParseError';
    this.code = code;
  }
}

/**
 * Generates an extractable ECDSA P-256 key pair using WebCrypto.
 */
export async function generateKeyPair(
  kid = `key-${new Date().toISOString().slice(0, 10)}`,
): Promise<GeneratedKeyPair> {
  const subtle = getSubtleCrypto();
  const keyPair = await subtle.generateKey(ECDSA_KEY_PARAMS, true, ['sign', 'verify']);

  const rawPublic = await subtle.exportKey('jwk', keyPair.publicKey);
  const rawPrivate = await subtle.exportKey('jwk', keyPair.privateKey);

  const publicJwk: LicensePublicJwk = {
    kty: 'EC',
    crv: 'P-256',
    x: assertBase64UrlByteLength(rawPublic.x, 'x', P256_COORDINATE_BYTES),
    y: assertBase64UrlByteLength(rawPublic.y, 'y', P256_COORDINATE_BYTES),
    kid,
  };

  const privateJwk: LicensePrivateJwk = {
    ...publicJwk,
    d: assertBase64UrlByteLength(rawPrivate.d, 'd', P256_COORDINATE_BYTES),
  };

  return {
    kid,
    publicKey: keyPair.publicKey,
    privateKey: keyPair.privateKey,
    publicJwk,
    privateJwk,
  };
}

/**
 * Imports and strictly validates an ECDSA P-256 public JWK for signature verification.
 */
export async function importPublicKeyJwk(jwk: LicensePublicJwk): Promise<CryptoKey> {
  const subtle = getSubtleCrypto();
  const normalized = assertValidPublicJwk(jwk);
  return subtle.importKey(
    'jwk',
    {
      kty: normalized.kty,
      crv: normalized.crv,
      x: normalized.x,
      y: normalized.y,
      ext: true,
    },
    ECDSA_KEY_PARAMS,
    true,
    ['verify'],
  );
}

/**
 * Imports and strictly validates an ECDSA P-256 private JWK for signing.
 */
export async function importPrivateKeyJwk(jwk: LicensePrivateJwk): Promise<CryptoKey> {
  const subtle = getSubtleCrypto();
  const normalized = assertValidPrivateJwk(jwk);
  return subtle.importKey(
    'jwk',
    {
      kty: normalized.kty,
      crv: normalized.crv,
      x: normalized.x,
      y: normalized.y,
      d: normalized.d,
      ext: true,
    },
    ECDSA_KEY_PARAMS,
    true,
    ['sign'],
  );
}

/**
 * Parses and structurally validates a compact offline license token WITHOUT verifying its signature.
 * Always use `verifyLicenseToken` to trust a token.
 */
export function parseLicenseToken(token: string): ParsedLicenseToken {
  if (typeof token !== 'string' || token.length === 0) {
    throw new TokenParseError('MALFORMED_TOKEN', 'License token must be a non-empty string.');
  }
  if (token !== token.trim()) {
    throw new TokenParseError(
      'MALFORMED_TOKEN',
      'License token must not contain leading or trailing whitespace.',
    );
  }

  const parts = token.split('.');
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
    throw new TokenParseError(
      'MALFORMED_TOKEN',
      'License token must consist of exactly 3 dot-separated Base64URL segments.',
    );
  }

  const [headerB64, payloadB64, signatureB64] = parts;

  let headerJson: unknown;
  let payloadJson: unknown;
  let signatureBytes: Uint8Array;

  try {
    headerJson = JSON.parse(bytesToUtf8(decodeBase64Url(headerB64)));
  } catch {
    throw new TokenParseError('MALFORMED_TOKEN', 'Failed to decode license token header.');
  }

  const header = assertValidHeader(headerJson);

  try {
    payloadJson = JSON.parse(bytesToUtf8(decodeBase64Url(payloadB64)));
  } catch {
    throw new TokenParseError('MALFORMED_TOKEN', 'Failed to decode license token payload.');
  }

  const payload = assertValidPayload(payloadJson);

  if (header.kid !== payload.kid) {
    throw new TokenParseError(
      'INVALID_PAYLOAD',
      `Header kid "${header.kid}" does not match payload kid "${payload.kid}".`,
    );
  }

  try {
    signatureBytes = decodeBase64Url(signatureB64);
  } catch {
    throw new TokenParseError('MALFORMED_TOKEN', 'Failed to decode license token signature.');
  }

  if (signatureBytes.byteLength !== P256_SIGNATURE_BYTES) {
    throw new TokenParseError(
      'MALFORMED_TOKEN',
      `Invalid ECDSA P-256 signature length (${signatureBytes.byteLength} bytes, expected 64).`,
    );
  }

  return {
    header,
    payload,
    signingInput: `${headerB64}.${payloadB64}`,
    signatureBytes,
    raw: {
      headerB64,
      payloadB64,
      signatureB64,
    },
  };
}

/**
 * Signs a canonical LicensePayload using ECDSA P-256 + SHA-256 and returns a compact 3-part token.
 */
export async function signLicenseToken(
  payload: LicensePayload,
  privateKeyOrJwk: CryptoKey | LicensePrivateJwk,
): Promise<string> {
  const subtle = getSubtleCrypto();
  const validatedPayload = assertValidPayload(payload);

  const privateKey = isCryptoKey(privateKeyOrJwk)
    ? privateKeyOrJwk
    : await importPrivateKeyJwk(privateKeyOrJwk);

  if (privateKey.type !== 'private') {
    throw new Error('Signing requires a private ECDSA P-256 CryptoKey.');
  }
  const privAlg = privateKey.algorithm as Partial<EcKeyAlgorithm>;
  if (privAlg.name !== 'ECDSA' || privAlg.namedCurve !== 'P-256') {
    throw new Error('Signing requires an ECDSA P-256 CryptoKey.');
  }

  const header: LicenseHeader = {
    alg: 'ES256',
    kid: validatedPayload.kid,
    typ: 'AOL1',
  };

  const headerB64 = encodeBase64Url(utf8ToBytes(canonicalJsonStringify(header)));
  const payloadB64 = encodeBase64Url(utf8ToBytes(canonicalJsonStringify(validatedPayload)));
  const signingInput = `${headerB64}.${payloadB64}`;

  const signatureBuffer = await subtle.sign(
    ECDSA_SIGN_PARAMS,
    privateKey,
    new Uint8Array(utf8ToBytes(signingInput)),
  );

  const signatureBytes = new Uint8Array(signatureBuffer);
  if (signatureBytes.byteLength !== P256_SIGNATURE_BYTES) {
    throw new Error(`Unexpected signature byte length: ${signatureBytes.byteLength}`);
  }

  return `${signingInput}.${encodeBase64Url(signatureBytes)}`;
}

/**
 * Verifies an offline ECDSA P-256 license token completely locally via WebCrypto.
 * Never throws for invalid, malformed, tampered, or expired tokens.
 */
export async function verifyLicenseToken(
  token: string,
  publicKeyOrJwk: CryptoKey | LicensePublicJwk,
  options: VerifyLicenseOptions = {},
): Promise<VerifyLicenseResult> {
  let publicKey: CryptoKey;
  try {
    publicKey = isCryptoKey(publicKeyOrJwk)
      ? publicKeyOrJwk
      : await importPublicKeyJwk(publicKeyOrJwk);

    if (publicKey.type !== 'public') {
      return {
        valid: false,
        code: 'INVALID_KEY',
        reason: 'Verification requires a public ECDSA P-256 CryptoKey.',
      };
    }
    const pubAlg = publicKey.algorithm as Partial<EcKeyAlgorithm>;
    if (pubAlg.name !== 'ECDSA' || pubAlg.namedCurve !== 'P-256') {
      return {
        valid: false,
        code: 'INVALID_KEY',
        reason: 'Verification requires an ECDSA P-256 CryptoKey.',
      };
    }
  } catch (error) {
    return {
      valid: false,
      code: 'INVALID_KEY',
      reason: error instanceof Error ? error.message : 'Invalid public JWK.',
    };
  }

  let parsed: ParsedLicenseToken;
  try {
    parsed = parseLicenseToken(token);
  } catch (error) {
    if (error instanceof TokenParseError) {
      return {
        valid: false,
        code: error.code,
        reason: error.message,
      };
    }
    return {
      valid: false,
      code: 'MALFORMED_TOKEN',
      reason: error instanceof Error ? error.message : 'Malformed license token.',
    };
  }

  let signatureValid = false;
  try {
    const subtle = getSubtleCrypto();
    // Copy into a fresh ArrayBuffer-backed Uint8Array for strict BufferSource compatibility.
    const sigCopy = new Uint8Array(parsed.signatureBytes);
    const dataCopy = new Uint8Array(utf8ToBytes(parsed.signingInput));
    signatureValid = await subtle.verify(ECDSA_SIGN_PARAMS, publicKey, sigCopy, dataCopy);
  } catch (error) {
    return {
      valid: false,
      code: 'INVALID_KEY',
      reason: error instanceof Error ? error.message : 'WebCrypto verification failed.',
    };
  }

  if (!signatureValid) {
    return {
      valid: false,
      code: 'INVALID_SIGNATURE',
      reason: 'ECDSA P-256 signature verification failed (token tampered or wrong public key).',
    };
  }

  if (options.expectedIssuer && parsed.payload.iss !== options.expectedIssuer) {
    return {
      valid: false,
      code: 'INVALID_ISSUER',
      reason: `Unexpected issuer "${parsed.payload.iss}" (expected "${options.expectedIssuer}").`,
    };
  }

  if (options.expectedKid && parsed.payload.kid !== options.expectedKid) {
    return {
      valid: false,
      code: 'INVALID_KEY_ID',
      reason: `Unexpected key ID "${parsed.payload.kid}" (expected "${options.expectedKid}").`,
    };
  }

  const nowSeconds = options.nowSeconds ?? Math.floor(Date.now() / 1000);
  const clockSkew = options.clockSkewSeconds ?? DEFAULT_CLOCK_SKEW_SECONDS;

  if (parsed.payload.iat > nowSeconds + clockSkew) {
    return {
      valid: false,
      code: 'TOKEN_NOT_YET_VALID',
      reason: `License issued-at time (${parsed.payload.iat}) is in the future.`,
    };
  }

  if (parsed.payload.exp !== undefined && nowSeconds - clockSkew > parsed.payload.exp) {
    return {
      valid: false,
      code: 'TOKEN_EXPIRED',
      reason: `License expired at Unix timestamp ${parsed.payload.exp}.`,
    };
  }

  return {
    valid: true,
    header: parsed.header,
    payload: parsed.payload,
    token,
  };
}
