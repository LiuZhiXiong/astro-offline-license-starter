import { IDBFactory } from 'fake-indexeddb';
import { describe, expect, it } from 'vitest';
import {
  DEFAULT_LICENSE_ISSUER,
  generateKeyPair,
  signLicenseToken,
  verifyLicenseToken,
  type LicensePayload,
} from '../src/lib/license';
import { createOfflineStore } from '../src/lib/storage';

describe('Offline IndexedDB Storage', () => {
  it('persists verified license records and offline notes across IndexedDB store instances', async () => {
    const factory = new IDBFactory();
    const dbName = `test-db-${Date.now()}`;
    const store1 = createOfflineStore({ dbName, indexedDB: factory });

    expect(store1.backend).toBe('indexeddb');
    expect(await store1.getLicense()).toBeNull();
    expect(await store1.listNotes()).toEqual([]);

    const kp = await generateKeyPair('idb-test-v1');
    const now = Math.floor(Date.now() / 1000);
    const payload: LicensePayload = {
      v: 1,
      iss: DEFAULT_LICENSE_ISSUER,
      sub: 'offline@example.com',
      plan: 'pro',
      licenseId: 'lic_idb_01',
      iat: now,
      exp: now + 365 * 86400,
      features: ['offline-export', 'unlimited-notes'],
      kid: kp.kid,
    };
    const token = await signLicenseToken(payload, kp.privateKey);

    await store1.saveLicense({
      token,
      payload,
      publicKeyJwk: kp.publicJwk,
      verifiedAt: new Date().toISOString(),
    });

    await store1.saveNote({
      id: 'note-1',
      title: 'First offline note',
      body: 'Stored completely offline in IndexedDB.',
      updatedAt: '2026-12-21T00:00:00.000Z',
    });
    await store1.saveNote({
      id: 'note-2',
      title: 'Second offline note',
      body: 'Newer note should sort first.',
      updatedAt: '2026-12-21T01:00:00.000Z',
    });
    store1.close();

    // Open a fresh store handle on the same IDBFactory to verify real persistence.
    const store2 = createOfflineStore({ dbName, indexedDB: factory });
    const restoredLicense = await store2.getLicense();
    expect(restoredLicense).not.toBeNull();
    expect(restoredLicense?.token).toBe(token);

    // Re-verify persisted license cryptographically via WebCrypto.
    const verified = await verifyLicenseToken(
      restoredLicense!.token,
      restoredLicense!.publicKeyJwk,
      { expectedIssuer: DEFAULT_LICENSE_ISSUER },
    );
    expect(verified.valid).toBe(true);

    const notes = await store2.listNotes();
    expect(notes).toHaveLength(2);
    expect(notes[0]?.id).toBe('note-2');
    expect(notes[1]?.id).toBe('note-1');

    await store2.deleteNote('note-1');
    expect(await store2.listNotes()).toHaveLength(1);

    await store2.clearLicense();
    expect(await store2.getLicense()).toBeNull();

    await store2.clearAll();
    expect(await store2.listNotes()).toEqual([]);
    store2.close();
  });

  it('gracefully falls back to in-memory storage when IndexedDB is unavailable', async () => {
    const store = createOfflineStore({ indexedDB: null });
    expect(store.backend).toBe('memory');

    const kp = await generateKeyPair('mem-fallback-v1');
    const now = Math.floor(Date.now() / 1000);
    const payload: LicensePayload = {
      v: 1,
      iss: DEFAULT_LICENSE_ISSUER,
      sub: 'ssr@example.com',
      plan: 'pro',
      licenseId: 'lic_mem_01',
      iat: now,
      features: ['offline-export'],
      kid: kp.kid,
    };
    const token = await signLicenseToken(payload, kp.privateKey);

    await store.saveLicense({
      token,
      payload,
      publicKeyJwk: kp.publicJwk,
      verifiedAt: new Date().toISOString(),
    });
    expect((await store.getLicense())?.payload.licenseId).toBe('lic_mem_01');

    await store.saveNote({ id: 'm1', title: 'Memory note', body: 'Works in SSR/Node tests.' });
    expect(await store.listNotes()).toHaveLength(1);

    await store.clearAll();
    expect(await store.getLicense()).toBeNull();
    expect(await store.listNotes()).toEqual([]);
  });
});
