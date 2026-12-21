/// <reference types="astro/client" />

interface ImportMetaEnv {
  readonly PUBLIC_LICENSE_PUBLIC_KEY?: string;
  readonly PUBLIC_LICENSE_ISSUER?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
