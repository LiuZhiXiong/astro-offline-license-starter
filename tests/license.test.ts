import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  bytesToUtf8,
  canonicalJsonStringify,
  decodeBase64Url,
  DEFAULT_LICENSE_ISSUER,
  DEV_DEMO_PUBLIC_JWK,
  encodeBase64Url,
  generateKeyPair,
  importPrivateKeyJwk,
  importPublicKeyJwk,
  loadLicensePublicKeyFromEnv,
  parseLicenseToken,
  parsePublicKeyJwkString,
  signLicenseToken,
  utf8ToBytes,
  verifyLicenseToken,
  type LicensePayload,
  type LicensePublicJwk,
} from '../src/lib/license';

function makePayload(overrides: Partial<LicensePayload> = {}): LicensePayload {
  const now = 1_760_000_000;
  return {
    v: 1,
    iss: DEFAULT_LICENSE_ISSUER,
    sub: 'founder@example.com',
    plan: 'pro',
    licenseId: 'lic_test_0001',
    iat: now,
    exp: now + 365 * 86400,
    features: ['offline-export', 'unlimited-notes'],
    kid: 'test-key-v1',
    ...overrides,
  };
}

describe('canonicalJsonStringify & Base64URL', () => {
  it('produces identical canonical JSON regardless of object key insertion order', () => {
    const a = { z: 1, a: { d: true, b: [3, 2, 1] }, m: 'hello' };
    const b = { m: 'hello', a: { b: [3, 2, 1], d: true }, z: 1 };
    expect(canonicalJsonStringify(a)).toBe(canonicalJsonStringify(b));
    expect(canonicalJsonStringify(a)).toBe('{"a":{"b":[3,2,1],"d":true},"m":"hello","z":1}');
  });

  it('round-trips arbitrary bytes via Base64URL without padding', () => {
    const sample = new Uint8Array([0, 1, 2, 253, 254, 255, 42, 128]);
    const encoded = encodeBase64Url(sample);
    expect(encoded).not.toContain('=');
    expect(encoded).not.toContain('+');
    expect(encoded).not.toContain('/');
    expect(decodeBase64Url(encoded)).toEqual(sample);
  });

  it('rejects padded or non-canonical Base64URL inputs', () => {
    expect(() => decodeBase64Url('abc=')).toThrow();
    expect(() => decodeBase64Url('a+b/')).toThrow();
    expect(() => decodeBase64Url('A')).toThrow();
    // 2 chars with non-zero lower 4 bits ('AB' -> c1=1 -> non-zero trailing bits)
    expect(() => decodeBase64Url('AB')).toThrow();
  });
});

describe('WebCrypto ECDSA P-256 Offline License Verifier', () => {
  it('generates a P-256 keypair, signs a payload, and verifies it offline', async () => {
    const kp = await generateKeyPair('test-key-v1');
    expect(kp.publicJwk.kty).toBe('EC');
    expect(kp.publicJwk.crv).toBe('P-256');
    expect('d' in kp.publicJwk).toBe(false);
    expect(kp.privateJwk.d).toBeTruthy();

    const payload = makePayload({ kid: kp.kid });
    const token = await signLicenseToken(payload, kp.privateJwk);

    const parsed = parseLicenseToken(token);
    expect(parsed.header).toEqual({ alg: 'ES256', typ: 'AOL1', kid: kp.kid });
    expect(parsed.payload).toEqual(payload);
    expect(parsed.signatureBytes.byteLength).toBe(64);

    const verifiedFromJwk = await verifyLicenseToken(token, kp.publicJwk, {
      expectedIssuer: DEFAULT_LICENSE_ISSUER,
      expectedKid: kp.kid,
      nowSeconds: payload.iat + 100,
    });
    expect(verifiedFromJwk.valid).toBe(true);
    if (verifiedFromJwk.valid) {
      expect(verifiedFromJwk.payload).toEqual(payload);
    }

    const importedPub = await importPublicKeyJwk(kp.publicJwk);
    const verifiedFromKey = await verifyLicenseToken(token, importedPub, {
      nowSeconds: payload.iat + 100,
    });
    expect(verifiedFromKey.valid).toBe(true);
  });

  it('supports lifetime licenses (omitted exp)', async () => {
    const kp = await generateKeyPair('lifetime-v1');
    const payload = makePayload({ kid: kp.kid, exp: undefined, plan: 'founder-lifetime' });
    const token = await signLicenseToken(payload, kp.privateKey);

    // Even 50 years later, a lifetime license remains valid.
    const result = await verifyLicenseToken(token, kp.publicKey, {
      nowSeconds: payload.iat + 50 * 365 * 86400,
    });
    expect(result.valid).toBe(true);
    if (result.valid) {
      expect(result.payload.exp).toBeUndefined();
      expect(result.payload.plan).toBe('founder-lifetime');
    }
  });

  it('rejects a 1-byte payload tamper (valid JSON modification)', async () => {
    const kp = await generateKeyPair('tamper-payload-v1');
    const payload = makePayload({ kid: kp.kid, licenseId: 'lic_test_0001' });
    const token = await signLicenseToken(payload, kp.privateKey);

    const [headerB64, payloadB64, sigB64] = token.split('.');
    const decodedJson = bytesToUtf8(decodeBase64Url(payloadB64!));
    // Change exactly 1 byte: 'lic_test_0001' -> 'lic_test_0002'
    const tamperedJson = decodedJson.replace('lic_test_0001', 'lic_test_0002');
    expect(tamperedJson).not.toBe(decodedJson);
    const tamperedToken = `${headerB64}.${encodeBase64Url(utf8ToBytes(tamperedJson))}.${sigB64}`;

    const result = await verifyLicenseToken(tamperedToken, kp.publicJwk, {
      nowSeconds: payload.iat + 10,
    });
    expect(result.valid).toBe(false);
    if (!result.valid) {
      expect(result.code).toBe('INVALID_SIGNATURE');
    }
  });

  it('rejects a 1-byte signature tamper', async () => {
    const kp = await generateKeyPair('tamper-sig-v1');
    const payload = makePayload({ kid: kp.kid });
    const token = await signLicenseToken(payload, kp.privateKey);

    const [headerB64, payloadB64, sigB64] = token.split('.');
    const sigBytes = decodeBase64Url(sigB64!);
    sigBytes[0] = (sigBytes[0] ?? 0) ^ 0x01;
    const tamperedToken = `${headerB64}.${payloadB64}.${encodeBase64Url(sigBytes)}`;

    const result = await verifyLicenseToken(tamperedToken, kp.publicJwk, {
      nowSeconds: payload.iat + 10,
    });
    expect(result.valid).toBe(false);
    if (!result.valid) {
      expect(result.code).toBe('INVALID_SIGNATURE');
    }
  });

  it('rejects tokens signed with a different keypair', async () => {
    const kpA = await generateKeyPair('key-a');
    const kpB = await generateKeyPair('key-a');
    const payload = makePayload({ kid: 'key-a' });
    const token = await signLicenseToken(payload, kpA.privateKey);

    const result = await verifyLicenseToken(token, kpB.publicJwk, {
      nowSeconds: payload.iat + 10,
    });
    expect(result.valid).toBe(false);
    if (!result.valid) {
      expect(result.code).toBe('INVALID_SIGNATURE');
    }
  });

  it('rejects expired tokens beyond clock skew', async () => {
    const kp = await generateKeyPair('expiry-v1');
    const payload = makePayload({ kid: kp.kid, iat: 1_760_000_000, exp: 1_760_003_600 });
    const token = await signLicenseToken(payload, kp.privateKey);

    // Within 60s skew -> still valid
    const withinSkew = await verifyLicenseToken(token, kp.publicJwk, {
      nowSeconds: 1_760_003_630,
      clockSkewSeconds: 60,
    });
    expect(withinSkew.valid).toBe(true);

    // Past skew -> rejected
    const expired = await verifyLicenseToken(token, kp.publicJwk, {
      nowSeconds: 1_760_003_661,
      clockSkewSeconds: 60,
    });
    expect(expired.valid).toBe(false);
    if (!expired.valid) {
      expect(expired.code).toBe('TOKEN_EXPIRED');
    }
  });

  it('rejects tokens with future iat, wrong issuer, or wrong kid', async () => {
    const kp = await generateKeyPair('claims-v1');
    const payload = makePayload({ kid: kp.kid, iss: 'other-app' });
    const token = await signLicenseToken(payload, kp.privateKey);

    const badIss = await verifyLicenseToken(token, kp.publicJwk, {
      expectedIssuer: DEFAULT_LICENSE_ISSUER,
      nowSeconds: payload.iat + 10,
    });
    expect(badIss.valid).toBe(false);
    if (!badIss.valid) {
      expect(badIss.code).toBe('INVALID_ISSUER');
    }

    const badKid = await verifyLicenseToken(token, kp.publicJwk, {
      expectedKid: 'different-kid',
      nowSeconds: payload.iat + 10,
    });
    expect(badKid.valid).toBe(false);
    if (!badKid.valid) {
      expect(badKid.code).toBe('INVALID_KEY_ID');
    }

    const futureIat = await verifyLicenseToken(token, kp.publicJwk, {
      nowSeconds: payload.iat - 500,
      clockSkewSeconds: 60,
    });
    expect(futureIat.valid).toBe(false);
    if (!futureIat.valid) {
      expect(futureIat.code).toBe('TOKEN_NOT_YET_VALID');
    }
  });

  it('rejects malformed tokens, alg:none downgrade, and truncated signatures', async () => {
    const kp = await generateKeyPair('malformed-v1');
    const payload = makePayload({ kid: kp.kid });

    const cases = [
      '',
      'not-a-token',
      'a.b',
      'a.b.c.d',
      ' leading.space.token',
      `${encodeBase64Url(utf8ToBytes(JSON.stringify({ alg: 'none', typ: 'AOL1', kid: kp.kid })))}.${encodeBase64Url(utf8ToBytes(canonicalJsonStringify(payload)))}.${encodeBase64Url(new Uint8Array(64))}`,
      `${encodeBase64Url(utf8ToBytes(JSON.stringify({ alg: 'ES256', typ: 'AOL1', kid: kp.kid })))}.${encodeBase64Url(utf8ToBytes(canonicalJsonStringify(payload)))}.${encodeBase64Url(new Uint8Array(63))}`,
    ];

    for (const badToken of cases) {
      const res = await verifyLicenseToken(badToken, kp.publicJwk, {
        nowSeconds: payload.iat + 10,
      });
      expect(res.valid).toBe(false);
    }

    const algNoneResult = await verifyLicenseToken(cases[5]!, kp.publicJwk);
    expect(algNoneResult.valid).toBe(false);
    if (!algNoneResult.valid) {
      expect(algNoneResult.code).toBe('UNSUPPORTED_ALGORITHM');
    }
  });

  it('refuses invalid JWKs and refuses private JWK passed to public key verifier', async () => {
    const kp = await generateKeyPair('jwk-guard-v1');
    const payload = makePayload({ kid: kp.kid });
    const token = await signLicenseToken(payload, kp.privateKey);

    await expect(
      importPublicKeyJwk(kp.privateJwk as unknown as LicensePublicJwk),
    ).rejects.toThrow(/private JWK/i);

    const resWithPrivKey = await verifyLicenseToken(
      token,
      kp.privateJwk as unknown as LicensePublicJwk,
    );
    expect(resWithPrivKey.valid).toBe(false);
    if (!resWithPrivKey.valid) {
      expect(resWithPrivKey.code).toBe('INVALID_KEY');
    }

    await expect(
      importPrivateKeyJwk({
        ...kp.privateJwk,
        crv: 'P-384' as 'P-256',
      }),
    ).rejects.toThrow(/P-256/);
  });

  it('loads PUBLIC_LICENSE_PUBLIC_KEY from env (JSON or Base64URL) and guards against private keys', async () => {
    const kp = await generateKeyPair('env-v1');
    const rawJson = JSON.stringify(kp.publicJwk);
    const b64Json = encodeBase64Url(utf8ToBytes(rawJson));

    const fromRaw = loadLicensePublicKeyFromEnv({
      env: { PUBLIC_LICENSE_PUBLIC_KEY: rawJson, PUBLIC_LICENSE_ISSUER: 'my-app' },
    });
    expect(fromRaw.source).toBe('env');
    expect(fromRaw.issuer).toBe('my-app');
    expect(fromRaw.publicJwk.x).toBe(kp.publicJwk.x);

    const fromB64 = loadLicensePublicKeyFromEnv({
      env: { PUBLIC_LICENSE_PUBLIC_KEY: b64Json },
    });
    expect(fromB64.source).toBe('env');
    expect(fromB64.publicJwk.y).toBe(kp.publicJwk.y);

    const fallback = loadLicensePublicKeyFromEnv({ env: {} });
    expect(fallback.source).toBe('dev-demo');
    expect(fallback.publicJwk).toEqual(DEV_DEMO_PUBLIC_JWK);

    expect(() =>
      loadLicensePublicKeyFromEnv({ env: {}, allowDevFallback: false }),
    ).toThrow(/required/i);

    expect(() => parsePublicKeyJwkString(JSON.stringify(kp.privateJwk))).toThrow(
      /SECURITY ERROR/i,
    );
  });

  it('verifies tokens issued by scripts/keygen-dev.mjs end-to-end', async () => {
    const scriptPath = path.resolve(process.cwd(), 'scripts/keygen-dev.mjs');
    const rawOut = execFileSync(
      process.execPath,
      [scriptPath, '--issue', '--email', 'cli@example.com', '--plan', 'pro', '--days', '90', '--json'],
      { encoding: 'utf8' },
    );

    const parsed = JSON.parse(rawOut) as {
      publicJwk: LicensePublicJwk;
      issued: { token: string; payload: LicensePayload };
    };

    const verified = await verifyLicenseToken(parsed.issued.token, parsed.publicJwk, {
      expectedIssuer: DEFAULT_LICENSE_ISSUER,
    });
    expect(verified.valid).toBe(true);
    if (verified.valid) {
      expect(verified.payload.sub).toBe('cli@example.com');
      expect(verified.payload.plan).toBe('pro');
    }
  });
});
