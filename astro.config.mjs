import { defineConfig } from 'astro/config';

export default defineConfig({
  output: 'static',
  build: {
    // Emits dist/index.html and dist/app.html cleanly for Cloudflare Pages
    // and pairs with Service Worker navigateFallback: '/app' (never '/app.html').
    format: 'file',
  },
  vite: {
    build: {
      target: 'es2022',
    },
  },
});
