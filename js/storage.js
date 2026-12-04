/**
 * Offline Nood- & Huishoudkluis - IndexedDB & Backup Storage Manager
 * 
 * Beheert uitsluitend versleutelde blobs: { salt, iv, ciphertext, version, updatedAt }
 * Geen ongecodeerde gegevens of sleutels verlaten ooit het vluchtige geheugen.
 */

import { bytesToBase64, base64ToBytes } from './crypto.js';

const DB_NAME = 'VaultDB';
const DB_VERSION = 2;
const STORE_NAME = 'encrypted_vault';
const ATTACHMENTS_STORE = 'attachments';
const ITEM_ID_INDEX = 'by_itemId';
const RECORD_ID = 'primary_vault';
const APP_DATA_VERSION = 1;
const EXPECTED_SALT_BYTES = 16;
const EXPECTED_IV_BYTES = 12;

/**
 * Normalizes a stored binary field (Uint8Array or Base64 string) to Uint8Array.
 * @param {Uint8Array | ArrayBuffer | string | null | undefined} value
 * @returns {Uint8Array | null}
 */
function normalizeBytes(value) {
    if (!value) return null;
    if (value instanceof Uint8Array) return value;
    if (value instanceof ArrayBuffer) return new Uint8Array(value);
    if (typeof value === 'string') return base64ToBytes(value);
    throw new Error('Ongeldig binair opslagformaat.');
}

/**
 * Normalizes an encrypted attachment record read from IndexedDB.
 * @param {Object} record
 * @returns {Object}
 */
function normalizeAttachmentRecord(record) {
    return {
        id: record.id,
        itemId: record.itemId,
        iv: normalizeBytes(record.iv),
        ciphertext: normalizeBytes(record.ciphertext),
        metaIv: normalizeBytes(record.metaIv),
        metaCiphertext: normalizeBytes(record.metaCiphertext),
        thumbIv: normalizeBytes(record.thumbIv),
        thumbCiphertext: normalizeBytes(record.thumbCiphertext)
    };
}

/**
 * Opens or upgrades the IndexedDB database.
 * Migrates cleanly from v1 (vault only) to v2 (vault + indexed attachments store).
 * @returns {Promise<IDBDatabase>}
 */
function openDatabase() {
    return new Promise((resolve, reject) => {
        const request = indexedDB.open(DB_NAME, DB_VERSION);

        request.onupgradeneeded = (event) => {
            const db = event.target.result;
            const upgradeTx = event.target.transaction;

            if (!db.objectStoreNames.contains(STORE_NAME)) {
                db.createObjectStore(STORE_NAME, { keyPath: 'id' });
            }

            if (!db.objectStoreNames.contains(ATTACHMENTS_STORE)) {
                const attStore = db.createObjectStore(ATTACHMENTS_STORE, { keyPath: 'id' });
                attStore.createIndex(ITEM_ID_INDEX, 'itemId', { unique: false });
            } else if (upgradeTx) {
                const attStore = upgradeTx.objectStore(ATTACHMENTS_STORE);
                if (!attStore.indexNames.contains(ITEM_ID_INDEX)) {
                    attStore.createIndex(ITEM_ID_INDEX, 'itemId', { unique: false });
                }
            }
        };

        request.onsuccess = () => {
            const db = request.result;
            db.onversionchange = () => db.close();
            resolve(db);
        };
        request.onerror = () => reject(request.error);
    });
}

/**
 * Controleert of er al een bestaande kluis opgeslagen is in IndexedDB.
 * @returns {Promise<boolean>}
 */
export async function hasVaultStored() {
    const db = await openDatabase();
    return new Promise((resolve, reject) => {
        const tx = db.transaction(STORE_NAME, 'readonly');
        const store = tx.objectStore(STORE_NAME);
        const req = store.get(RECORD_ID);

        req.onsuccess = () => resolve(Boolean(req.result));
        req.onerror = () => reject(req.error);
    });
}

/**
 * Laadt de versleutelde payload uit IndexedDB.
 * @returns {Promise<{ salt: Uint8Array, iv: Uint8Array, ciphertext: Uint8Array, version: number, updatedAt: string } | null>}
 */
export async function loadEncryptedPayload() {
    const db = await openDatabase();
    return new Promise((resolve, reject) => {
        const tx = db.transaction(STORE_NAME, 'readonly');
        const store = tx.objectStore(STORE_NAME);
        const req = store.get(RECORD_ID);

        req.onsuccess = () => {
            const record = req.result;
            if (!record) {
                resolve(null);
                return;
            }
            resolve({
                salt: record.salt instanceof Uint8Array ? record.salt : base64ToBytes(record.salt),
                iv: record.iv instanceof Uint8Array ? record.iv : base64ToBytes(record.iv),
                ciphertext: record.ciphertext instanceof Uint8Array ? record.ciphertext : base64ToBytes(record.ciphertext),
                version: record.version || APP_DATA_VERSION,
                updatedAt: record.updatedAt
            });
        };
        req.onerror = () => reject(req.error);
    });
}

/**
 * Bewaart de versleutelde payload in IndexedDB.
 * 
 * @param {Uint8Array} salt 
 * @param {Uint8Array} iv 
 * @param {Uint8Array} ciphertext 
 * @returns {Promise<void>}
 */
export async function saveEncryptedPayload(salt, iv, ciphertext) {
    const db = await openDatabase();
    return new Promise((resolve, reject) => {
        const tx = db.transaction(STORE_NAME, 'readwrite');
        const store = tx.objectStore(STORE_NAME);

        const record = {
            id: RECORD_ID,
            salt: salt,
            iv: iv,
            ciphertext: ciphertext,
            version: APP_DATA_VERSION,
            updatedAt: new Date().toISOString()
        };

        const req = store.put(record);
        req.onsuccess = () => resolve();
        req.onerror = () => reject(req.error);
    });
}

/**
 * Saves an encrypted attachment record into the dedicated IndexedDB store.
 * Never persists unencrypted metadata, image bytes, or thumbnails.
 *
 * @param {Object} attachmentRecord
 * @returns {Promise<void>}
 */
export async function saveEncryptedAttachment(attachmentRecord) {
    const db = await openDatabase();
    return new Promise((resolve, reject) => {
        const tx = db.transaction(ATTACHMENTS_STORE, 'readwrite');
        const store = tx.objectStore(ATTACHMENTS_STORE);

        store.put({
            id: attachmentRecord.id,
            itemId: attachmentRecord.itemId,
            iv: attachmentRecord.iv,
            ciphertext: attachmentRecord.ciphertext,
            metaIv: attachmentRecord.metaIv || null,
            metaCiphertext: attachmentRecord.metaCiphertext || null,
            thumbIv: attachmentRecord.thumbIv || null,
            thumbCiphertext: attachmentRecord.thumbCiphertext || null
        });

        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error);
        tx.onabort = () => reject(tx.error || new Error('Opslaan van bijlage afgebroken.'));
    });
}

/**
 * Loads a single encrypted attachment record by its ID.
 *
 * @param {string} attachmentId
 * @returns {Promise<Object | null>}
 */
export async function loadEncryptedAttachment(attachmentId) {
    const db = await openDatabase();
    return new Promise((resolve, reject) => {
        const tx = db.transaction(ATTACHMENTS_STORE, 'readonly');
        const store = tx.objectStore(ATTACHMENTS_STORE);
        const req = store.get(attachmentId);

        req.onsuccess = () => {
            if (!req.result) {
                resolve(null);
                return;
            }
            resolve(normalizeAttachmentRecord(req.result));
        };
        req.onerror = () => reject(req.error);
    });
}

/**
 * Loads all encrypted attachment records belonging to a specific vault item.
 *
 * @param {string} itemId
 * @returns {Promise<Array<Object>>}
 */
export async function loadEncryptedAttachmentsByItemId(itemId) {
    const db = await openDatabase();
    return new Promise((resolve, reject) => {
        const tx = db.transaction(ATTACHMENTS_STORE, 'readonly');
        const store = tx.objectStore(ATTACHMENTS_STORE);
        const index = store.index(ITEM_ID_INDEX);
        const req = index.getAll(IDBKeyRange.only(itemId));

        req.onsuccess = () => {
            const records = req.result || [];
            resolve(records.map(normalizeAttachmentRecord));
        };
        req.onerror = () => reject(req.error);
    });
}

/**
 * Loads all encrypted attachment records across the entire vault (for backup export).
 *
 * @returns {Promise<Array<Object>>}
 */
export async function loadAllEncryptedAttachments() {
    const db = await openDatabase();
    return new Promise((resolve, reject) => {
        const tx = db.transaction(ATTACHMENTS_STORE, 'readonly');
        const store = tx.objectStore(ATTACHMENTS_STORE);
        const req = store.getAll();

        req.onsuccess = () => {
            const records = req.result || [];
            resolve(records.map(normalizeAttachmentRecord));
        };
        req.onerror = () => reject(req.error);
    });
}

/**
 * Deletes a single encrypted attachment record by its ID.
 *
 * @param {string} attachmentId
 * @returns {Promise<void>}
 */
export async function deleteEncryptedAttachment(attachmentId) {
    const db = await openDatabase();
    return new Promise((resolve, reject) => {
        const tx = db.transaction(ATTACHMENTS_STORE, 'readwrite');
        const store = tx.objectStore(ATTACHMENTS_STORE);
        store.delete(attachmentId);

        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error);
        tx.onabort = () => reject(tx.error || new Error('Verwijderen van bijlage afgebroken.'));
    });
}

/**
 * Deletes all encrypted attachments linked to a specific vault item (cascading delete).
 *
 * @param {string} itemId
 * @returns {Promise<number>} Number of deleted attachment records
 */
export async function deleteAttachmentsByItemId(itemId) {
    const db = await openDatabase();
    return new Promise((resolve, reject) => {
        const tx = db.transaction(ATTACHMENTS_STORE, 'readwrite');
        const store = tx.objectStore(ATTACHMENTS_STORE);
        const index = store.index(ITEM_ID_INDEX);
        const keysReq = index.getAllKeys(IDBKeyRange.only(itemId));
        let deletedCount = 0;

        keysReq.onsuccess = () => {
            const keys = keysReq.result || [];
            deletedCount = keys.length;
            keys.forEach((key) => store.delete(key));
        };

        tx.oncomplete = () => resolve(deletedCount);
        tx.onerror = () => reject(tx.error);
        tx.onabort = () => reject(tx.error || new Error('Verwijderen van bijlagen afgebroken.'));
    });
}

/**
 * Decodes and validates a Base64-encoded binary field from a backup file.
 *
 * @param {string} base64Value
 * @param {string} fieldLabel
 * @param {number | null} expectedLength
 * @returns {Uint8Array}
 */
function decodeBackupBinaryField(base64Value, fieldLabel, expectedLength = null) {
    if (typeof base64Value !== 'string' || base64Value.length === 0) {
        throw new Error(`Ongeldig backupbestand: veld '${fieldLabel}' ontbreekt.`);
    }

    let bytes;
    try {
        bytes = base64ToBytes(base64Value);
    } catch {
        throw new Error(`Ongeldig backupbestand: '${fieldLabel}' bevat corrupte gegevens.`);
    }

    if (expectedLength !== null && bytes.byteLength !== expectedLength) {
        throw new Error(`Ongeldig backupbestand: '${fieldLabel}' heeft een onverwachte lengte.`);
    }

    if (bytes.byteLength === 0) {
        throw new Error(`Ongeldig backupbestand: '${fieldLabel}' is leeg.`);
    }

    return bytes;
}

/**
 * Exporteert de huidige versleutelde kluis als downloadbare .vault.json string.
 * Bevat GEEN plaintext, enkel de zero-knowledge versleutelde data (inclusief bijlagen).
 * @returns {Promise<string>}
 */
export async function exportVaultBackupJSON() {
    const payload = await loadEncryptedPayload();
    if (!payload) {
        throw new Error('Geen kluisgegevens gevonden om te exporteren.');
    }

    const attachments = await loadAllEncryptedAttachments();

    const backupObject = {
        app: 'OfflineNoodKluis',
        fileVersion: 2,
        exportedAt: new Date().toISOString(),
        vault: {
            salt: bytesToBase64(payload.salt),
            iv: bytesToBase64(payload.iv),
            ciphertext: bytesToBase64(payload.ciphertext),
            version: payload.version,
            updatedAt: payload.updatedAt
        },
        attachments: attachments.map((att) => {
            const exportedAtt = {
                id: att.id,
                itemId: att.itemId,
                iv: bytesToBase64(att.iv),
                ciphertext: bytesToBase64(att.ciphertext)
            };
            if (att.metaIv && att.metaCiphertext) {
                exportedAtt.metaIv = bytesToBase64(att.metaIv);
                exportedAtt.metaCiphertext = bytesToBase64(att.metaCiphertext);
            }
            if (att.thumbIv && att.thumbCiphertext) {
                exportedAtt.thumbIv = bytesToBase64(att.thumbIv);
                exportedAtt.thumbCiphertext = bytesToBase64(att.thumbCiphertext);
            }
            return exportedAtt;
        })
    };

    return JSON.stringify(backupObject, null, 2);
}

/**
 * Importeert en overschrijft de IndexedDB atomisch met een gevalideerde .vault.json backup.
 * Ondersteunt zowel v1 (zonder bijlagen) als v2 (inclusief versleutelde bijlagen).
 *
 * @param {string} jsonText
 * @returns {Promise<{ salt: Uint8Array, iv: Uint8Array, ciphertext: Uint8Array, attachmentCount: number }>}
 */
export async function importVaultBackupJSON(jsonText) {
    let parsed;
    try {
        parsed = JSON.parse(jsonText);
    } catch {
        throw new Error('Ongeldig JSON bestand.');
    }

    if (!parsed || typeof parsed !== 'object') {
        throw new Error('Geen geldig kluis-backupbestand.');
    }

    if (parsed.app && parsed.app !== 'OfflineNoodKluis') {
        throw new Error('Dit backupbestand hoort niet bij Offline Nood- & Huishoudkluis.');
    }

    if (!parsed.vault || !parsed.vault.salt || !parsed.vault.iv || !parsed.vault.ciphertext) {
        throw new Error('Geen compatibel kluis-backupbestand (salt/iv/ciphertext ontbreken).');
    }

    const salt = decodeBackupBinaryField(parsed.vault.salt, 'vault.salt', EXPECTED_SALT_BYTES);
    const iv = decodeBackupBinaryField(parsed.vault.iv, 'vault.iv', EXPECTED_IV_BYTES);
    const ciphertext = decodeBackupBinaryField(parsed.vault.ciphertext, 'vault.ciphertext');

    const decodedAttachments = [];
    if (parsed.attachments !== undefined) {
        if (!Array.isArray(parsed.attachments)) {
            throw new Error('Ongeldig backupbestand: bijlagenlijst is corrupt.');
        }

        for (let i = 0; i < parsed.attachments.length; i++) {
            const rawAtt = parsed.attachments[i];
            if (!rawAtt || typeof rawAtt.id !== 'string' || !rawAtt.id || typeof rawAtt.itemId !== 'string' || !rawAtt.itemId) {
                throw new Error(`Ongeldig backupbestand: bijlage #${i + 1} mist een geldige ID.`);
            }

            const decodedAtt = {
                id: rawAtt.id,
                itemId: rawAtt.itemId,
                iv: decodeBackupBinaryField(rawAtt.iv, `attachments[${i}].iv`, EXPECTED_IV_BYTES),
                ciphertext: decodeBackupBinaryField(rawAtt.ciphertext, `attachments[${i}].ciphertext`),
                metaIv: rawAtt.metaIv ? decodeBackupBinaryField(rawAtt.metaIv, `attachments[${i}].metaIv`, EXPECTED_IV_BYTES) : null,
                metaCiphertext: rawAtt.metaCiphertext ? decodeBackupBinaryField(rawAtt.metaCiphertext, `attachments[${i}].metaCiphertext`) : null,
                thumbIv: rawAtt.thumbIv ? decodeBackupBinaryField(rawAtt.thumbIv, `attachments[${i}].thumbIv`, EXPECTED_IV_BYTES) : null,
                thumbCiphertext: rawAtt.thumbCiphertext ? decodeBackupBinaryField(rawAtt.thumbCiphertext, `attachments[${i}].thumbCiphertext`) : null
            };
            decodedAttachments.push(decodedAtt);
        }
    }

    const db = await openDatabase();
    await new Promise((resolve, reject) => {
        const tx = db.transaction([STORE_NAME, ATTACHMENTS_STORE], 'readwrite');
        const vaultStore = tx.objectStore(STORE_NAME);
        const attStore = tx.objectStore(ATTACHMENTS_STORE);

        vaultStore.put({
            id: RECORD_ID,
            salt: salt,
            iv: iv,
            ciphertext: ciphertext,
            version: parsed.vault.version || APP_DATA_VERSION,
            updatedAt: new Date().toISOString()
        });

        attStore.clear();
        decodedAttachments.forEach((att) => attStore.put(att));

        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error);
        tx.onabort = () => reject(tx.error || new Error('Importeren van backup afgebroken.'));
    });

    return { salt, iv, ciphertext, attachmentCount: decodedAttachments.length };
}

/**
 * Wist de gehele database inclusief alle versleutelde bijlagen (fabrieksherstel).
 * @returns {Promise<void>}
 */
export async function clearVaultDatabase() {
    const db = await openDatabase();
    return new Promise((resolve, reject) => {
        const tx = db.transaction([STORE_NAME, ATTACHMENTS_STORE], 'readwrite');
        tx.objectStore(STORE_NAME).clear();
        tx.objectStore(ATTACHMENTS_STORE).clear();
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error);
        tx.onabort = () => reject(tx.error || new Error('Wissen van database afgebroken.'));
    });
}
