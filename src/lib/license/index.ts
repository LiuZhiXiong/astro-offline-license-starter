export type {
  GeneratedKeyPair,
  LicenseErrorCode,
  LicenseHeader,
  LicensePayload,
  LicensePrivateJwk,
  LicensePublicJwk,
  ParsedLicenseToken,
  VerifyLicenseOptions,
  VerifyLicenseResult,
} from './types';

export {
  bytesToUtf8,
  canonicalJsonStringify,
  decodeBase64Url,
  encodeBase64Url,
  utf8ToBytes,
} from './encoding';

export {
  generateKeyPair,
  importPrivateKeyJwk,
  importPublicKeyJwk,
  parseLicenseToken,
  signLicenseToken,
  verifyLicenseToken,
} from './crypto';

export {
  DEFAULT_LICENSE_ISSUER,
  DEV_DEMO_PUBLIC_JWK,
  loadLicensePublicKeyFromEnv,
  parsePublicKeyJwkString,
  type LoadedLicenseConfig,
  type LoadPublicKeyOptions,
} from './config';
