import type { LicensePayload, LicensePublicJwk } from '../license/types';

export const DEFAULT_DB_NAME = 'astro-offline-license-starter';
const DB_VERSION = 1;
const LICENSE_STORE = 'license';
const NOTES_STORE = 'notes';
const ACTIVE_LICENSE_KEY = 'active';

export type StorageBackend = 'indexeddb' | 'memory';

export interface StoredLicenseRecord {
  readonly id: 'active';
  readonly token: string;
  readonly payload: LicensePayload;
  readonly publicKeyJwk: LicensePublicJwk;
  readonly verifiedAt: string;
}

export interface OfflineNote {
  readonly id: string;
  readonly title: string;
  readonly body: string;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface OfflineStoreOptions {
  readonly dbName?: string;
  readonly indexedDB?: IDBFactory | null;
}

export interface OfflineStore {
  readonly backend: StorageBackend;
  getLicense(): Promise<StoredLicenseRecord | null>;
  saveLicense(record: Omit<StoredLicenseRecord, 'id'>): Promise<StoredLicenseRecord>;
  clearLicense(): Promise<void>;
  listNotes(): Promise<OfflineNote[]>;
  saveNote(note: Omit<OfflineNote, 'createdAt' | 'updatedAt'> & Partial<Pick<OfflineNote, 'createdAt' | 'updatedAt'>>): Promise<OfflineNote>;
  deleteNote(id: string): Promise<void>;
  clearAll(): Promise<void>;
  close(): void;
}

function resolveIdbFactory(override?: IDBFactory | null): IDBFactory | null {
  if (override !== undefined) {
    return override;
  }
  try {
    return typeof globalThis.indexedDB !== 'undefined' ? globalThis.indexedDB : null;
  } catch {
    return null;
  }
}

function createMemoryStore(): OfflineStore {
  let activeLicense: StoredLicenseRecord | null = null;
  const notes = new Map<string, OfflineNote>();

  return {
    backend: 'memory',

    async getLicense() {
      return activeLicense ? structuredClone(activeLicense) : null;
    },

    async saveLicense(record) {
      const full: StoredLicenseRecord = {
        ...structuredClone(record),
        id: ACTIVE_LICENSE_KEY,
      };
      activeLicense = full;
      return structuredClone(full);
    },

    async clearLicense() {
      activeLicense = null;
    },

    async listNotes() {
      return Array.from(notes.values())
        .sort((a, b) => b.updatedAt.localeCompare(a.updatedAt))
        .map((item) => structuredClone(item));
    },

    async saveNote(input) {
      const now = new Date().toISOString();
      const existing = notes.get(input.id);
      const record: OfflineNote = {
        id: input.id,
        title: input.title,
        body: input.body,
        createdAt: input.createdAt ?? existing?.createdAt ?? now,
        updatedAt: input.updatedAt ?? now,
      };
      notes.set(record.id, record);
      return structuredClone(record);
    },

    async deleteNote(id) {
      notes.delete(id);
    },

    async clearAll() {
      activeLicense = null;
      notes.clear();
    },

    close() {
      // No-op for memory fallback.
    },
  };
}

function openDatabase(factory: IDBFactory, dbName: string): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = factory.open(dbName, DB_VERSION);

    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains(LICENSE_STORE)) {
        db.createObjectStore(LICENSE_STORE, { keyPath: 'id' });
      }
      if (!db.objectStoreNames.contains(NOTES_STORE)) {
        const notesStore = db.createObjectStore(NOTES_STORE, { keyPath: 'id' });
        notesStore.createIndex('updatedAt', 'updatedAt', { unique: false });
      }
    };

    request.onsuccess = () => resolve(request.result);
    request.onerror = () =>
      reject(request.error ?? new Error(`Failed to open IndexedDB "${dbName}".`));
  });
}

function runTransaction<T>(
  db: IDBDatabase,
  storeName: string,
  mode: IDBTransactionMode,
  operation: (store: IDBObjectStore) => IDBRequest<T>,
): Promise<T> {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(storeName, mode);
    const store = tx.objectStore(storeName);
    const request = operation(store);

    let resultValue: T;
    request.onsuccess = () => {
      resultValue = request.result;
    };
    request.onerror = () => {
      reject(request.error ?? new Error(`IndexedDB operation failed on "${storeName}".`));
    };
    tx.oncomplete = () => resolve(resultValue);
    tx.onerror = () =>
      reject(tx.error ?? new Error(`IndexedDB transaction failed on "${storeName}".`));
    tx.onabort = () =>
      reject(tx.error ?? new Error(`IndexedDB transaction aborted on "${storeName}".`));
  });
}

/**
 * Creates an offline-first IndexedDB store for verified license state and local app notes.
 * Gracefully falls back to an in-memory store when IndexedDB is unavailable (e.g. SSR or tests).
 */
export function createOfflineStore(options: OfflineStoreOptions = {}): OfflineStore {
  const factory = resolveIdbFactory(options.indexedDB);
  if (!factory) {
    return createMemoryStore();
  }

  const dbName = options.dbName ?? DEFAULT_DB_NAME;
  let dbPromise: Promise<IDBDatabase> | null = null;

  const getDb = (): Promise<IDBDatabase> => {
    if (!dbPromise) {
      dbPromise = openDatabase(factory, dbName).catch((error) => {
        dbPromise = null;
        throw error;
      });
    }
    return dbPromise;
  };

  return {
    backend: 'indexeddb',

    async getLicense() {
      const db = await getDb();
      const record = await runTransaction<StoredLicenseRecord | undefined>(
        db,
        LICENSE_STORE,
        'readonly',
        (store) => store.get(ACTIVE_LICENSE_KEY),
      );
      return record ?? null;
    },

    async saveLicense(record) {
      const db = await getDb();
      const full: StoredLicenseRecord = {
        ...record,
        id: ACTIVE_LICENSE_KEY,
      };
      await runTransaction(db, LICENSE_STORE, 'readwrite', (store) => store.put(full));
      return full;
    },

    async clearLicense() {
      const db = await getDb();
      await runTransaction(db, LICENSE_STORE, 'readwrite', (store) =>
        store.delete(ACTIVE_LICENSE_KEY),
      );
    },

    async listNotes() {
      const db = await getDb();
      const items = await runTransaction<OfflineNote[]>(
        db,
        NOTES_STORE,
        'readonly',
        (store) => store.getAll(),
      );
      return [...items].sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
    },

    async saveNote(input) {
      const db = await getDb();
      const existing = await runTransaction<OfflineNote | undefined>(
        db,
        NOTES_STORE,
        'readonly',
        (store) => store.get(input.id),
      );
      const now = new Date().toISOString();
      const record: OfflineNote = {
        id: input.id,
        title: input.title,
        body: input.body,
        createdAt: input.createdAt ?? existing?.createdAt ?? now,
        updatedAt: input.updatedAt ?? now,
      };
      await runTransaction(db, NOTES_STORE, 'readwrite', (store) => store.put(record));
      return record;
    },

    async deleteNote(id) {
      const db = await getDb();
      await runTransaction(db, NOTES_STORE, 'readwrite', (store) => store.delete(id));
    },

    async clearAll() {
      const db = await getDb();
      await runTransaction(db, LICENSE_STORE, 'readwrite', (store) => store.clear());
      await runTransaction(db, NOTES_STORE, 'readwrite', (store) => store.clear());
    },

    close() {
      if (dbPromise) {
        void dbPromise.then((db) => db.close()).catch(() => {});
        dbPromise = null;
      }
    },
  };
}
