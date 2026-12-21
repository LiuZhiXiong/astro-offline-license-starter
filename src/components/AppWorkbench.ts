import {
  bytesToUtf8,
  decodeBase64Url,
  encodeBase64Url,
  generateKeyPair,
  loadLicensePublicKeyFromEnv,
  parsePublicKeyJwkString,
  signLicenseToken,
  utf8ToBytes,
  verifyLicenseToken,
  type LicensePayload,
  type LicensePublicJwk,
  type VerifyLicenseResult,
} from '../lib/license';
import { createOfflineStore, type OfflineNote } from '../lib/storage';

const FREE_NOTE_LIMIT = 2;

function byId<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) {
    throw new Error(`Missing required DOM element #${id}`);
  }
  return el as T;
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export function initAppWorkbench(): void {
  const config = loadLicensePublicKeyFromEnv({ allowDevFallback: true });
  const store = createOfflineStore();

  const networkPill = byId<HTMLSpanElement>('status-network');
  const storagePill = byId<HTMLSpanElement>('status-storage');
  const licensePill = byId<HTMLSpanElement>('status-license');
  const swPill = byId<HTMLSpanElement>('status-sw');

  const jwkInput = byId<HTMLTextAreaElement>('input-public-jwk');
  const tokenInput = byId<HTMLTextAreaElement>('input-license-token');
  const issuerInput = byId<HTMLInputElement>('input-issuer');
  const verifyResultBox = byId<HTMLDivElement>('verify-result');

  const btnGenerate = byId<HTMLButtonElement>('btn-generate-demo');
  const btnTamperPayload = byId<HTMLButtonElement>('btn-tamper-payload');
  const btnTamperSig = byId<HTMLButtonElement>('btn-tamper-sig');
  const btnVerify = byId<HTMLButtonElement>('btn-verify');
  const btnClearLicense = byId<HTMLButtonElement>('btn-clear-license');

  const noteTitleInput = byId<HTMLInputElement>('input-note-title');
  const noteBodyInput = byId<HTMLTextAreaElement>('input-note-body');
  const noteForm = byId<HTMLFormElement>('form-note');
  const noteQuotaHint = byId<HTMLParagraphElement>('note-quota-hint');
  const noteList = byId<HTMLUListElement>('note-list');
  const btnExportNotes = byId<HTMLButtonElement>('btn-export-notes');

  let unlockedPayload: LicensePayload | null = null;
  let cachedNotes: OfflineNote[] = [];

  jwkInput.value = JSON.stringify(config.publicJwk, null, 2);
  issuerInput.value = config.issuer;

  storagePill.textContent = `Storage: ${store.backend === 'indexeddb' ? 'IndexedDB' : 'Memory Fallback'}`;
  storagePill.className = `pill ${store.backend === 'indexeddb' ? 'pill-ok' : 'pill-warn'}`;

  const updateNetworkPill = (): void => {
    const online = navigator.onLine;
    networkPill.textContent = online ? 'Network: Online' : 'Network: Offline (Local Mode)';
    networkPill.className = `pill ${online ? 'pill-ok' : 'pill-warn'}`;
  };
  updateNetworkPill();
  window.addEventListener('online', updateNetworkPill);
  window.addEventListener('offline', updateNetworkPill);

  const updateLicensePill = (): void => {
    if (unlockedPayload) {
      licensePill.textContent = `License: ${unlockedPayload.plan.toUpperCase()} (${unlockedPayload.sub})`;
      licensePill.className = 'pill pill-ok';
    } else {
      licensePill.textContent = 'License: Free Tier (Unverified)';
      licensePill.className = 'pill';
    }
    updateNotesUi();
  };

  const renderVerifyResult = (
    result: VerifyLicenseResult,
    elapsedMs: number,
    extraNote?: string,
  ): void => {
    if (result.valid) {
      const expiryLabel = result.payload.exp
        ? new Date(result.payload.exp * 1000).toISOString()
        : 'Lifetime (no exp)';
      verifyResultBox.className = 'result-box valid';
      verifyResultBox.innerHTML = `
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:8px;">
          <strong style="color:var(--accent);">VERIFIED OFFLINE — ECDSA P-256 SIGNATURE VALID</strong>
          <span class="pill pill-ok">${elapsedMs.toFixed(2)} ms</span>
        </div>
        <p class="small muted" style="margin:0 0 10px;">
          ${extraNote ? `${escapeHtml(extraNote)} · ` : ''}Plan: <code>${escapeHtml(result.payload.plan)}</code> ·
          Expiry: <code>${escapeHtml(expiryLabel)}</code>
        </p>
        <pre class="code-block">${escapeHtml(JSON.stringify(result.payload, null, 2))}</pre>
      `;
    } else {
      verifyResultBox.className = 'result-box invalid';
      verifyResultBox.innerHTML = `
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:8px;">
          <strong style="color:var(--danger);">REJECTED — ${escapeHtml(result.code)}</strong>
          <span class="pill pill-danger">${elapsedMs.toFixed(2)} ms</span>
        </div>
        <p class="small" style="margin:0;color:var(--danger);">${escapeHtml(result.reason)}</p>
      `;
    }
  };

  const updateNotesUi = (): void => {
    const isPro = unlockedPayload !== null;
    noteQuotaHint.textContent = isPro
      ? `Unlocked (${unlockedPayload?.plan}): Unlimited offline notes + JSON export enabled.`
      : `Free tier: ${cachedNotes.length}/${FREE_NOTE_LIMIT} offline notes. Verify a license above to unlock unlimited notes & export.`;
    btnExportNotes.disabled = !isPro || cachedNotes.length === 0;

    if (cachedNotes.length === 0) {
      noteList.innerHTML =
        '<li class="small muted">No offline notes saved yet. Add one above to test IndexedDB persistence.</li>';
      return;
    }

    noteList.innerHTML = cachedNotes
      .map(
        (note) => `
          <li class="note-item">
            <div>
              <h4>${escapeHtml(note.title)}</h4>
              <p>${escapeHtml(note.body)}</p>
              <div class="note-meta">Saved ${escapeHtml(new Date(note.updatedAt).toLocaleString())}</div>
            </div>
            <button type="button" class="btn btn-sm btn-danger" data-delete-note="${escapeHtml(note.id)}">
              Delete
            </button>
          </li>
        `,
      )
      .join('');
  };

  const refreshNotes = async (): Promise<void> => {
    cachedNotes = await store.listNotes();
    updateNotesUi();
  };

  const runVerification = async (persistOnSuccess: boolean): Promise<void> => {
    const start = performance.now();
    let publicJwk: LicensePublicJwk;
    try {
      publicJwk = parsePublicKeyJwkString(jwkInput.value);
    } catch (error) {
      const elapsed = performance.now() - start;
      renderVerifyResult(
        {
          valid: false,
          code: 'INVALID_KEY',
          reason: error instanceof Error ? error.message : 'Invalid public JWK.',
        },
        elapsed,
      );
      return;
    }

    const token = tokenInput.value.trim();
    const expectedIssuer = issuerInput.value.trim() || undefined;
    const result = await verifyLicenseToken(token, publicJwk, { expectedIssuer });
    const elapsed = performance.now() - start;

    if (result.valid) {
      unlockedPayload = result.payload;
      if (persistOnSuccess) {
        await store.saveLicense({
          token: result.token,
          payload: result.payload,
          publicKeyJwk: publicJwk,
          verifiedAt: new Date().toISOString(),
        });
      }
      updateLicensePill();
      renderVerifyResult(
        result,
        elapsed,
        persistOnSuccess ? 'Saved to IndexedDB' : 'Restored & re-verified from IndexedDB',
      );
    } else {
      renderVerifyResult(result, elapsed);
    }
  };

  btnGenerate.addEventListener('click', async () => {
    const issuer = issuerInput.value.trim() || config.issuer;
    const kid = `browser-demo-${Date.now().toString(36)}`;
    const kp = await generateKeyPair(kid);
    const now = Math.floor(Date.now() / 1000);
    const payload: LicensePayload = {
      v: 1,
      iss: issuer,
      sub: 'indie@example.com',
      plan: 'pro',
      licenseId: `lic_${crypto.randomUUID().replace(/-/g, '').slice(0, 12)}`,
      iat: now,
      exp: now + 365 * 86400,
      features: ['offline-export', 'unlimited-notes'],
      kid,
    };
    const token = await signLicenseToken(payload, kp.privateKey);
    jwkInput.value = JSON.stringify(kp.publicJwk, null, 2);
    tokenInput.value = token;
    await runVerification(true);
  });

  btnTamperPayload.addEventListener('click', async () => {
    const parts = tokenInput.value.trim().split('.');
    if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
      verifyResultBox.className = 'result-box invalid';
      verifyResultBox.innerHTML =
        '<p class="small" style="margin:0;color:var(--danger);">Generate or paste a valid 3-part token first before tampering.</p>';
      return;
    }

    try {
      const payloadJson = bytesToUtf8(decodeBase64Url(parts[1]));
      const obj = JSON.parse(payloadJson) as Record<string, unknown>;
      // Flip 1 byte in a string claim (plan) without re-signing so JSON stays valid
      // and ECDSA P-256 signature verification fails cleanly.
      const currentPlan = typeof obj.plan === 'string' ? obj.plan : 'pro';
      obj.plan = currentPlan === 'enterprise' ? 'founder' : 'enterprise';
      const tamperedPayloadB64 = encodeBase64Url(utf8ToBytes(JSON.stringify(obj)));
      tokenInput.value = `${parts[0]}.${tamperedPayloadB64}.${parts[2]}`;
    } catch {
      // Fallback: flip 1 byte directly in raw payload bytes.
      const rawBytes = decodeBase64Url(parts[1]);
      rawBytes[0] = (rawBytes[0] ?? 0) ^ 0x01;
      tokenInput.value = `${parts[0]}.${encodeBase64Url(rawBytes)}.${parts[2]}`;
    }

    await runVerification(false);
  });

  btnTamperSig.addEventListener('click', async () => {
    const parts = tokenInput.value.trim().split('.');
    if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
      verifyResultBox.className = 'result-box invalid';
      verifyResultBox.innerHTML =
        '<p class="small" style="margin:0;color:var(--danger);">Generate or paste a valid 3-part token first before tampering.</p>';
      return;
    }

    try {
      const sigBytes = decodeBase64Url(parts[2]);
      sigBytes[sigBytes.length - 1] = (sigBytes[sigBytes.length - 1] ?? 0) ^ 0x01;
      tokenInput.value = `${parts[0]}.${parts[1]}.${encodeBase64Url(sigBytes)}`;
    } catch {
      tokenInput.value = `${parts[0]}.${parts[1]}.${parts[2].slice(0, -1)}A`;
    }

    await runVerification(false);
  });

  btnVerify.addEventListener('click', () => {
    void runVerification(true);
  });

  btnClearLicense.addEventListener('click', async () => {
    await store.clearLicense();
    unlockedPayload = null;
    tokenInput.value = '';
    jwkInput.value = JSON.stringify(config.publicJwk, null, 2);
    verifyResultBox.className = 'result-box';
    verifyResultBox.innerHTML =
      '<p class="small muted" style="margin:0;">Stored license cleared from IndexedDB. App returned to Free Tier.</p>';
    updateLicensePill();
  });

  noteForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    const title = noteTitleInput.value.trim();
    const body = noteBodyInput.value.trim();
    if (!title) return;

    if (!unlockedPayload && cachedNotes.length >= FREE_NOTE_LIMIT) {
      noteQuotaHint.textContent = `Free tier limit (${FREE_NOTE_LIMIT} notes) reached. Generate or paste a valid license token above to unlock unlimited notes.`;
      return;
    }

    await store.saveNote({
      id: crypto.randomUUID(),
      title,
      body: body || '(empty note)',
    });
    noteTitleInput.value = '';
    noteBodyInput.value = '';
    await refreshNotes();
  });

  noteList.addEventListener('click', async (event) => {
    const target = event.target as HTMLElement | null;
    const deleteId = target?.getAttribute('data-delete-note');
    if (!deleteId) return;
    await store.deleteNote(deleteId);
    await refreshNotes();
  });

  btnExportNotes.addEventListener('click', () => {
    if (!unlockedPayload) return;
    const blob = new Blob([JSON.stringify(cachedNotes, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'offline-notes-export.json';
    link.click();
    URL.revokeObjectURL(url);
  });

  // Restore saved state from IndexedDB and re-verify offline.
  void (async () => {
    await refreshNotes();
    const saved = await store.getLicense();
    if (saved) {
      jwkInput.value = JSON.stringify(saved.publicKeyJwk, null, 2);
      tokenInput.value = saved.token;
      issuerInput.value = saved.payload.iss;
      await runVerification(false);
    } else {
      updateLicensePill();
    }
  })();

  // Observe Service Worker status (registration happens exclusively in app.astro).
  if ('serviceWorker' in navigator) {
    void navigator.serviceWorker.ready
      .then(() => {
        swPill.textContent = 'PWA SW: Active (/app)';
        swPill.className = 'pill pill-ok';
      })
      .catch(() => {
        swPill.textContent = 'PWA SW: Unavailable';
        swPill.className = 'pill pill-warn';
      });
  } else {
    swPill.textContent = 'PWA SW: Not Supported';
    swPill.className = 'pill';
  }
}
