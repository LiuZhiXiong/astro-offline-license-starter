import { bytesToUtf8, decodeBase64Url } from './encoding';
import type { LicensePublicJwk } from './types';

/**
 * ============================================================================
 * DEV-ONLY DEMO PUBLIC KEY — NEVER USE IN PRODUCTION
 * ============================================================================
 * Placeholder ECDSA P-256 public key included solely so local builds and
 * documentation examples have a structurally valid JWK out of the box.
 * Its corresponding private key was discarded at generation time and does not
 * exist anywhere in this repository.
 *
 * Replace this by running `npm run keygen:dev` (for local testing) or
 * generating your production keypair in a secure secrets vault and setting
 * `PUBLIC_LICENSE_PUBLIC_KEY` in your environment.
 */
export const DEV_DEMO_PUBLIC_JWK: LicensePublicJwk = Object.freeze({
  kty: 'EC',
  crv: 'P-256',
  x: 'DjkOfd-3hAsvNEWVrDN--nO4CmTTBAjg71IzJfl2J2E',
  y: 'li-4z5eGsyIz0wwhjgt5FcszVA5SOnUXRfrgwOajKqg',
  kid: 'dev-demo-p256-v1',
});

export const DEFAULT_LICENSE_ISSUER = 'astro-offline-license-starter';

export interface LoadPublicKeyOptions {
  /**
   * Optional env object override (defaults to `import.meta.env` when available,
   * or `process.env` in Node).
   */
  readonly env?: Record<string, string | undefined>;
  /**
   * When true (default), falls back to `DEV_DEMO_PUBLIC_JWK` if
   * `PUBLIC_LICENSE_PUBLIC_KEY` is unset. Set to `false` in production builds
   * to fail closed when the env var is missing.
   */
  readonly allowDevFallback?: boolean;
}

export interface LoadedLicenseConfig {
  readonly publicJwk: LicensePublicJwk;
  readonly issuer: string;
  readonly source: 'env' | 'dev-demo';
}

function readRuntimeEnv(
  override?: Record<string, string | undefined>,
): Record<string, string | undefined> {
  if (override) {
    return override;
  }
  const metaEnv = (import.meta as unknown as { env?: Record<string, string | undefined> }).env;
  if (metaEnv && (metaEnv.PUBLIC_LICENSE_PUBLIC_KEY || metaEnv.PUBLIC_LICENSE_ISSUER)) {
    return metaEnv;
  }
  const maybeProcess = (globalThis as { process?: { env?: Record<string, string | undefined> } })
    .process;
  if (maybeProcess?.env) {
    return maybeProcess.env;
  }
  return metaEnv ?? {};
}

/**
 * Parses a public ECDSA P-256 JWK from either a raw JSON string or a Base64URL-encoded JSON string.
 * Explicitly refuses any JWK containing private key field `"d"`.
 */
export function parsePublicKeyJwkString(rawValue: string): LicensePublicJwk {
  const trimmed = rawValue.trim();
  if (!trimmed) {
    throw new Error('PUBLIC_LICENSE_PUBLIC_KEY is empty.');
  }

  let jsonText = trimmed;
  if (!trimmed.startsWith('{')) {
    try {
      jsonText = bytesToUtf8(decodeBase64Url(trimmed));
    } catch {
      throw new Error(
        'PUBLIC_LICENSE_PUBLIC_KEY must be a valid JSON JWK or Base64URL-encoded JSON JWK.',
      );
    }
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(jsonText);
  } catch {
    throw new Error('PUBLIC_LICENSE_PUBLIC_KEY contains invalid JSON.');
  }

  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new Error('PUBLIC_LICENSE_PUBLIC_KEY must parse to a JSON object.');
  }

  const obj = parsed as Record<string, unknown>;
  if ('d' in obj && obj.d !== undefined) {
    throw new Error(
      'SECURITY ERROR: PUBLIC_LICENSE_PUBLIC_KEY must NEVER contain a private key ("d").',
    );
  }

  if (
    obj.kty !== 'EC' ||
    obj.crv !== 'P-256' ||
    typeof obj.x !== 'string' ||
    typeof obj.y !== 'string'
  ) {
    throw new Error(
      'PUBLIC_LICENSE_PUBLIC_KEY must be an ECDSA P-256 public JWK with kty="EC", crv="P-256", x, and y.',
    );
  }

  return {
    kty: 'EC',
    crv: 'P-256',
    x: obj.x,
    y: obj.y,
    ...(typeof obj.kid === 'string' && obj.kid.trim() ? { kid: obj.kid.trim() } : {}),
  };
}

/**
 * Loads `PUBLIC_LICENSE_PUBLIC_KEY` and `PUBLIC_LICENSE_ISSUER` from environment variables.
 */
export function loadLicensePublicKeyFromEnv(
  options: LoadPublicKeyOptions = {},
): LoadedLicenseConfig {
  const env = readRuntimeEnv(options.env);
  const rawKey = env.PUBLIC_LICENSE_PUBLIC_KEY;
  const issuer = env.PUBLIC_LICENSE_ISSUER?.trim() || DEFAULT_LICENSE_ISSUER;

  if (rawKey && rawKey.trim().length > 0) {
    return {
      publicJwk: parsePublicKeyJwkString(rawKey),
      issuer,
      source: 'env',
    };
  }

  if (options.allowDevFallback === false) {
    throw new Error(
      'PUBLIC_LICENSE_PUBLIC_KEY is required when allowDevFallback is disabled.',
    );
  }

  return {
    publicJwk: DEV_DEMO_PUBLIC_JWK,
    issuer,
    source: 'dev-demo',
  };
}
