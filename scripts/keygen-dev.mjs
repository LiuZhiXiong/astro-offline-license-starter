#!/usr/bin/env node
/**
 * Local DEV-ONLY ECDSA P-256 keypair generator & sample offline license issuer.
 * Zero external dependencies — uses Node's built-in `node:crypto` WebCrypto API.
 *
 * Usage:
 *   node scripts/keygen-dev.mjs
 *   node scripts/keygen-dev.mjs --issue --email dev@example.com --plan pro --days 365
 *   node scripts/keygen-dev.mjs --issue --email founder@example.com --plan founder --lifetime
 *
 * WARNING: Ephemeral DEV-ONLY tool. Never commit private keys to Git or reuse
 * dev keys in production.
 */

import { randomUUID, webcrypto } from 'node:crypto';

const subtle = webcrypto.subtle;
const textEncoder = new TextEncoder();

function encodeBase64Url(bytes) {
  return Buffer.from(bytes)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

function canonicalJsonStringify(value) {
  if (value === null) return 'null';
  const t = typeof value;
  if (t === 'boolean' || t === 'string') return JSON.stringify(value);
  if (t === 'number') {
    if (!Number.isFinite(value)) {
      throw new Error('Canonical JSON does not allow NaN or Infinity.');
    }
    return Object.is(value, -0) ? '0' : JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => (v === undefined ? 'null' : canonicalJsonStringify(v))).join(',')}]`;
  }
  if (t === 'object') {
    const keys = Object.keys(value).sort();
    const entries = [];
    for (const key of keys) {
      const prop = value[key];
      if (prop === undefined) continue;
      entries.push(`${JSON.stringify(key)}:${canonicalJsonStringify(prop)}`);
    }
    return `{${entries.join(',')}}`;
  }
  throw new Error(`Unsupported value type: ${t}`);
}

function parseArgs(argv) {
  const args = {
    help: false,
    issue: false,
    json: false,
    lifetime: false,
    email: 'dev@example.com',
    plan: 'pro',
    days: 365,
    iss: 'astro-offline-license-starter',
    kid: `dev-p256-${new Date().toISOString().slice(0, 10)}`,
    features: ['offline-export', 'unlimited-notes', 'priority-templates'],
  };

  for (let i = 0; i < argv.length; i += 1) {
    const flag = argv[i];
    if (flag === '--help' || flag === '-h') {
      args.help = true;
    } else if (flag === '--issue') {
      args.issue = true;
    } else if (flag === '--json') {
      args.json = true;
    } else if (flag === '--lifetime') {
      args.lifetime = true;
    } else if (flag === '--email' && argv[i + 1]) {
      args.email = argv[++i];
    } else if (flag === '--plan' && argv[i + 1]) {
      args.plan = argv[++i];
    } else if (flag === '--days' && argv[i + 1]) {
      const parsed = Number.parseInt(argv[++i], 10);
      if (!Number.isFinite(parsed) || parsed <= 0) {
        throw new Error('--days must be a positive integer.');
      }
      args.days = parsed;
    } else if (flag === '--iss' && argv[i + 1]) {
      args.iss = argv[++i];
    } else if (flag === '--kid' && argv[i + 1]) {
      args.kid = argv[++i];
    } else if (flag === '--features' && argv[i + 1]) {
      args.features = argv[++i]
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
    } else {
      throw new Error(`Unknown or incomplete flag: ${flag}`);
    }
  }

  return args;
}

function printHelp() {
  console.log(`
astro-offline-license-starter — Local Dev Keygen CLI (ECDSA P-256 / ES256)

Usage:
  node scripts/keygen-dev.mjs [options]

Options:
  --issue                 Also sign and self-verify a sample offline license token
  --email <email>         Licensee email / subject (default: dev@example.com)
  --plan <plan>           Plan identifier (default: pro)
  --days <n>              Expiry in days from now (default: 365)
  --lifetime              Omit "exp" claim to issue a lifetime one-time license
  --iss <issuer>          Issuer claim (default: astro-offline-license-starter)
  --kid <key-id>          Key ID (default: dev-p256-YYYY-MM-DD)
  --features <a,b,c>      Comma-separated feature flags
  --json                  Output machine-readable JSON only
  -h, --help              Show this help message
`.trim());
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help) {
    printHelp();
    return;
  }

  const keyPair = await subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify'],
  );

  const rawPub = await subtle.exportKey('jwk', keyPair.publicKey);
  const rawPriv = await subtle.exportKey('jwk', keyPair.privateKey);

  const publicJwk = {
    kty: 'EC',
    crv: 'P-256',
    x: rawPub.x,
    y: rawPub.y,
    kid: args.kid,
  };

  const privateJwk = {
    ...publicJwk,
    d: rawPriv.d,
  };

  let issued = null;
  if (args.issue) {
    const now = Math.floor(Date.now() / 1000);
    const payload = {
      v: 1,
      iss: args.iss,
      sub: args.email,
      plan: args.plan,
      licenseId: `lic_${randomUUID().replace(/-/g, '').slice(0, 16)}`,
      iat: now,
      ...(args.lifetime ? {} : { exp: now + args.days * 86400 }),
      features: args.features,
      kid: args.kid,
    };

    const header = {
      alg: 'ES256',
      kid: args.kid,
      typ: 'AOL1',
    };

    const headerB64 = encodeBase64Url(textEncoder.encode(canonicalJsonStringify(header)));
    const payloadB64 = encodeBase64Url(textEncoder.encode(canonicalJsonStringify(payload)));
    const signingInput = `${headerB64}.${payloadB64}`;
    const signingBytes = textEncoder.encode(signingInput);

    const sigBuffer = await subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      keyPair.privateKey,
      signingBytes,
    );
    const sigBytes = new Uint8Array(sigBuffer);

    const selfVerified = await subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      keyPair.publicKey,
      sigBytes,
      signingBytes,
    );

    if (!selfVerified) {
      throw new Error('Self-verification of newly signed token failed.');
    }

    issued = {
      header,
      payload,
      token: `${signingInput}.${encodeBase64Url(sigBytes)}`,
      selfVerified,
    };
  }

  if (args.json) {
    console.log(
      JSON.stringify(
        {
          warning: 'DEV-ONLY — DO NOT USE IN PRODUCTION',
          publicJwk,
          privateJwk,
          envSnippet: `PUBLIC_LICENSE_PUBLIC_KEY=${JSON.stringify(publicJwk)}`,
          ...(issued ? { issued } : {}),
        },
        null,
        2,
      ),
    );
    return;
  }

  const banner = '='.repeat(76);
  console.log(banner);
  console.log('  WARNING: DEV-ONLY — DO NOT USE IN PRODUCTION');
  console.log('  Ephemeral ECDSA P-256 keypair generated in memory (no files written).');
  console.log('  NEVER commit a private JWK ("d") to Git or expose it to the client.');
  console.log(banner);
  console.log('');
  console.log('# 1) Paste into your local .env (PUBLIC key only — safe for client bundles):');
  console.log(`PUBLIC_LICENSE_ISSUER=${args.iss}`);
  console.log(`PUBLIC_LICENSE_PUBLIC_KEY=${JSON.stringify(publicJwk)}`);
  console.log('');
  console.log('# 2) Public JWK (paste into /app verifier):');
  console.log(JSON.stringify(publicJwk, null, 2));
  console.log('');
  console.log('# 3) Private JWK (LOCAL DEV SIGNING ONLY — keep in server secrets vault in prod):');
  console.log(JSON.stringify(privateJwk, null, 2));

  if (issued) {
    console.log('');
    console.log('# 4) Sample Signed Offline License Token (self-verified via WebCrypto: PASS):');
    console.log(issued.token);
    console.log('');
    console.log('# Decoded Payload:');
    console.log(JSON.stringify(issued.payload, null, 2));
  } else {
    console.log('');
    console.log('Tip: Issue a sample dev token immediately with:');
    console.log('  node scripts/keygen-dev.mjs --issue --email dev@example.com --plan pro --days 365');
  }
}

main().catch((error) => {
  console.error(`[keygen-dev] Error: ${error instanceof Error ? error.message : String(error)}`);
  process.exitCode = 1;
});
