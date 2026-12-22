# astro-offline-license-starter

[![License: MIT](https://img.shields.io/badge/License-MIT-34d399.svg)](./LICENSE)
[![Astro 5](https://img.shields.io/badge/Astro-5-ff5d01.svg)](https://astro.build)
[![WebCrypto ECDSA P-256](https://img.shields.io/badge/Crypto-WebCrypto%20ECDSA%20P--256-38bdf8.svg)](https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto)
[![Zero Crypto Dependencies](https://img.shields.io/badge/Crypto%20Deps-0-10b981.svg)](#why-zero-dependency-webcrypto)

A clean, production-grade **Astro 5 offline-first PWA starter** with **zero-dependency WebCrypto ECDSA P-256 cryptographic license verification** and **IndexedDB persistence** — built for indie hackers shipping one-time purchase web apps on Cloudflare Pages.

> **Live Interactive Sandbox:** Try ECDSA P-256 offline signing, 1-byte tamper rejection, and verification directly in your browser at **[kit.xiaomidi.fun/#sandbox](https://kit.xiaomidi.fun/#sandbox)**

---

## Why This Architecture?

Subscription fatigue is real. Many developer tools, PDF utilities, and local-first apps work better as **one-time purchase, zero-backend, offline-capable web apps** — without maintaining an auth database or forcing users to phone home on every launch.

This starter gives you the complete open-source client core:

- **Zero-Dependency WebCrypto ECDSA P-256 (`src/lib/license/`)**: Pure `crypto.subtle` signing & verification with canonical JSON serialization and strict Base64URL decoding. Runs identically in browsers and Node 20+.
- **Tamper-Proof Offline Verification**: Rejects malformed tokens, 1-byte payload mutations, 1-byte signature mutations, `alg: "none"` downgrades, expired tokens, wrong issuers, and accidental private-key exposure.
- **SEO-Safe Offline PWA (`public/sw.js` + `src/pages/app.astro`)**: Configured for Astro `build.format: 'file'` with `navigateFallback: '/app'` (never `'/app.html'`). The Service Worker registers **only** on `/app`, keeping marketing/SEO pages (`/`) fast and zero-overhead, while excluding `.wasm` binaries from precache in favor of same-origin `CacheFirst` runtime caching.
- **IndexedDB Storage With SSR/Test Fallback (`src/lib/storage/idb.ts`)**: Persists verified licenses and offline user data locally in IndexedDB, with automatic in-memory fallback when `indexedDB` is unavailable.
- **Zero-Dependency Local Dev Keygen CLI (`scripts/keygen-dev.mjs`)**: Generate ephemeral ECDSA P-256 dev keys and signed sample tokens in 1 command using Node's built-in `node:crypto`.

---

## Offline Verification Architecture

```mermaid
flowchart LR
    A["Checkout / License Issuer<br/>(Holds ECDSA P-256 Private JWK)"] -->|"Canonical JSON + ES256 Sign"| B["Compact License Token<br/>header.payload.signature"]
    B -->|"Customer pastes once in /app"| C["Browser WebCrypto<br/>crypto.subtle.verify(P-256, SHA-256)"]
    D["Embedded Public JWK<br/>PUBLIC_LICENSE_PUBLIC_KEY"] --> C
    C -->|"Valid (< 1 ms, 0 network calls)"| E["IndexedDB Local Vault<br/>Persists Token + Offline App Data"]
    C -->|"Tampered / Expired / Wrong Issuer"| F["Rejected Immediately<br/>Typed Error Code"]
    E -->|"Offline Reload via /sw.js (/app)"| C
```

---

## 60-Second Quick Start

Requires **Node.js 20+**.

```bash
git clone https://github.com/LiuZhiXiong/astro-offline-license-starter.git
cd astro-offline-license-starter

npm install
npm run keygen:dev
npm test
npm run build
```

Start the local dev server and open `/app` to test browser keypair generation, 1-byte tamper detection, and IndexedDB persistence:

```bash
npm run dev
```

Issue a sample local dev token from your terminal (zero files written to disk):

```bash
node scripts/keygen-dev.mjs --issue --email dev@example.com --plan pro --days 365
```

Paste the printed **Public JWK** and **Token** directly into `/app` — or copy `.env.example` to `.env` and set `PUBLIC_LICENSE_PUBLIC_KEY`.

> **Security Note:** `DEV_DEMO_PUBLIC_JWK` in `src/lib/license/config.ts` and `.env.example` is a **DEV-ONLY** placeholder public key (its private key was discarded at generation time). Never commit any private JWK (containing `"d"`) to Git or expose it to `PUBLIC_*` environment variables.
>
> **Engineering Scope:** Offline cryptographic verification prevents forged tokens and casual key sharing without phone-home servers; like any client-side web app, it is not DRM against local JS modification.

---

## Project Structure

```text
├── astro.config.mjs              # Astro 5 static config with build.format: 'file'
├── public/
│   ├── manifest.webmanifest      # PWA manifest (start_url: '/app')
│   ├── sw.js                     # Offline SW (navigateFallback '/app', CacheFirst .wasm)
│   └── icons/                    # Crisp SVG app icons (192, 512, maskable)
├── scripts/
│   └── keygen-dev.mjs            # Zero-dep Node WebCrypto ECDSA P-256 keygen & token CLI
├── src/
│   ├── lib/
│   │   ├── license/              # Zero-dep WebCrypto ECDSA P-256 signer/verifier/config
│   │   └── storage/              # IndexedDB wrapper with memory fallback
│   ├── components/
│   │   └── AppWorkbench.ts       # Interactive offline verifier, tamper lab & notes vault
│   └── pages/
│       ├── index.astro           # Lightweight developer landing page (no SW registration)
│       └── app.astro             # Offline-first PWA workbench (registers /sw.js here only)
└── tests/
    ├── license.test.ts           # Crypto, tamper, expiry, malformed, env & CLI tests
    └── idb.test.ts               # IndexedDB persistence + memory fallback tests
```

---

## MIT Free Core vs. PayOnceKit Pro

`astro-offline-license-starter` is 100% MIT-licensed and gives you everything you need to build and verify offline licenses on the client. When you're ready to sell commercially with automated checkout webhooks, license recovery, and hardened Cloudflare production infrastructure, upgrade to **[PayOnceKit Pro](https://kit.xiaomidi.fun/)**:

| Capability | `astro-offline-license-starter` (MIT Free) | [PayOnceKit Pro](https://kit.xiaomidi.fun/) ($79 Founder One-Time) |
| --- | :---: | :---: |
| Astro 5 + TypeScript Strict + `build.format: 'file'` | ✅ | ✅ |
| Zero-Dep WebCrypto ECDSA P-256 Verifier & Canonical JSON | ✅ | ✅ |
| IndexedDB Offline Persistence + SSR Fallback | ✅ | ✅ |
| SEO-Safe Offline PWA Service Worker (`/app` only, `.wasm` CacheFirst) | ✅ | ✅ |
| Local Ephemeral Dev Keygen CLI (`scripts/keygen-dev.mjs`) | ✅ | ✅ |
| Vitest Unit Test Suite (Crypto + Tamper + IDB) | ✅ | ✅ |
| Cloudflare Pages Functions Production Issuer (`/api/license/*`) | — | ✅ |
| Creem Constant-Time HMAC-SHA256 Webhook Verification & Idempotency | — | ✅ |
| Cloudflare KV 3-Device State Machine, Refund Revocation & Key Rotation (`kid`) | — | ✅ |
| Cloudflare WAF Rate Limiting & Security Headers Playbook | — | ✅ |
| Playwright Offline & E2E Test Suite + Production Deploy Checklist | — | ✅ |
| Commercial Multi-Product License & Lifetime Updates | — | ✅ |

---

## Built in Production With This Architecture

This exact offline-first Astro + WebCrypto ECDSA P-256 + Cloudflare Pages pattern powers three live commercial one-time-purchase products:

- **[OnceBill](https://oncebill.xiaomidi.fun)** — One-time offline invoice generator ($29)
- **[PaperAloud](https://paperaloud.xiaomidi.fun)** — Local offline neural PDF reader ($24)
- **[OnceBins](https://oncebins.xiaomidi.fun)** — Offline QR storage bin & inventory organizer ($39)

---

## License

MIT © 2026 PayOnceKit / LiuZhiXiong — see [LICENSE](./LICENSE).
