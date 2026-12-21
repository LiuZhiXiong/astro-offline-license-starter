/**
 * Public ECDSA P-256 JSON Web Key (JWK).
 * Must NEVER contain the private key parameter `d`.
 */
export interface LicensePublicJwk {
  readonly kty: 'EC';
  readonly crv: 'P-256';
  readonly x: string;
  readonly y: string;
  readonly kid?: string;
  readonly alg?: 'ES256';
  readonly use?: 'sig';
  readonly ext?: boolean;
  readonly key_ops?: readonly string[];
}

/**
 * Private ECDSA P-256 JSON Web Key (JWK).
 * For local dev/testing or server-side signing ONLY — never bundle into client code.
 */
export interface LicensePrivateJwk extends LicensePublicJwk {
  readonly d: string;
}

/**
 * Compact token header for Astro Offline License v1 (AOL1).
 */
export interface LicenseHeader {
  readonly alg: 'ES256';
  readonly typ: 'AOL1';
  readonly kid: string;
}

/**
 * Canonical signed payload for an offline license token.
 */
export interface LicensePayload {
  /** Schema version. Currently fixed at 1. */
  readonly v: 1;
  /** Issuer identifier (e.g. your app slug or domain). */
  readonly iss: string;
  /** Subject identifier (typically the licensee's email address). */
  readonly sub: string;
  /** Plan tier (e.g. 'pro', 'founder', 'team'). */
  readonly plan: string;
  /** Unique license identifier (UUID or order-linked ID). */
  readonly licenseId: string;
  /** Issued-at timestamp in Unix seconds. */
  readonly iat: number;
  /**
   * Optional expiration timestamp in Unix seconds.
   * Omit for lifetime one-time purchase licenses.
   */
  readonly exp?: number;
  /** Enabled feature flags unlocked offline. */
  readonly features: readonly string[];
  /** Key ID matching the public JWK used for verification. */
  readonly kid: string;
}

export interface ParsedLicenseToken {
  readonly header: LicenseHeader;
  readonly payload: LicensePayload;
  readonly signingInput: string;
  readonly signatureBytes: Uint8Array;
  readonly raw: {
    readonly headerB64: string;
    readonly payloadB64: string;
    readonly signatureB64: string;
  };
}

export type LicenseErrorCode =
  | 'MALFORMED_TOKEN'
  | 'UNSUPPORTED_ALGORITHM'
  | 'INVALID_PAYLOAD'
  | 'INVALID_KEY'
  | 'INVALID_SIGNATURE'
  | 'INVALID_ISSUER'
  | 'INVALID_KEY_ID'
  | 'TOKEN_EXPIRED'
  | 'TOKEN_NOT_YET_VALID';

export interface VerifyLicenseOptions {
  /** Reject tokens whose `payload.iss` does not match this value. */
  readonly expectedIssuer?: string;
  /** Reject tokens whose `kid` does not match this value. */
  readonly expectedKid?: string;
  /** Override current time in Unix seconds (useful for deterministic tests). */
  readonly nowSeconds?: number;
  /** Allowed clock skew in seconds for `exp` / `iat` checks (default: 60). */
  readonly clockSkewSeconds?: number;
}

export type VerifyLicenseResult =
  | {
      readonly valid: true;
      readonly header: LicenseHeader;
      readonly payload: LicensePayload;
      readonly token: string;
    }
  | {
      readonly valid: false;
      readonly code: LicenseErrorCode;
      readonly reason: string;
    };

export interface GeneratedKeyPair {
  readonly kid: string;
  readonly publicKey: CryptoKey;
  readonly privateKey: CryptoKey;
  readonly publicJwk: LicensePublicJwk;
  readonly privateJwk: LicensePrivateJwk;
}
