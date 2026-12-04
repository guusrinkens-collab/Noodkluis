/**
 * Offline Nood- & Huishoudkluis - Encrypted Attachments & Image Compression Module
 *
 * Responsibilities:
 * - Validate user-selected image files (JPG, PNG, WebP)
 * - Resize & compress images client-side using an offscreen <canvas> (max 1600px, JPEG 0.82)
 * - Generate a lightweight encrypted thumbnail & metadata object
 * - Encrypt binary payloads and metadata with the active AES-GCM session key before storage
 * - Decrypt attachments in volatile memory and expose temporary object URLs for viewing
 */

import { encryptVault, decryptVault, encryptBinary, decryptBinary, generateRandomBytes } from './crypto.js';
import { saveEncryptedAttachment, loadEncryptedAttachment } from './storage.js';

export const ALLOWED_IMAGE_MIME_TYPES = ['image/jpeg', 'image/png', 'image/webp'];
export const ALLOWED_IMAGE_EXTENSIONS = ['.jpg', '.jpeg', '.png', '.webp'];
export const MAX_RAW_FILE_BYTES = 25 * 1024 * 1024; // 25 MB pre-compression safety cap
export const MAX_COMPRESSED_IMAGE_BYTES = 5 * 1024 * 1024; // 5 MB post-compression safety cap
export const MAX_IMAGE_DIMENSION = 1600;
export const JPEG_QUALITY = 0.82;
export const MAX_THUMB_DIMENSION = 240;
export const THUMB_QUALITY = 0.72;

/**
 * Generates a unique attachment identifier.
 * @returns {string}
 */
function createAttachmentId() {
    if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
        return `att_${crypto.randomUUID()}`;
    }
    const randomHex = Array.from(generateRandomBytes(12))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('');
    return `att_${Date.now()}_${randomHex}`;
}

/**
 * Formats byte size into a readable Dutch string.
 * @param {number} bytes
 * @returns {string}
 */
export function formatFileSize(bytes) {
    if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${Math.round(bytes / 1024)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(1).replace('.', ',')} MB`;
}

/**
 * Validates that a File is a supported image and within size limits.
 * @param {File} file
 */
export function validateImageFile(file) {
    if (!file) {
        throw new Error('Geen bestand geselecteerd.');
    }

    const fileName = file.name || 'afbeelding';
    const lowerName = fileName.toLowerCase();
    const hasAllowedMime = ALLOWED_IMAGE_MIME_TYPES.includes(file.type);
    const hasAllowedExt = ALLOWED_IMAGE_EXTENSIONS.some((ext) => lowerName.endsWith(ext));

    // Some mobile camera pickers omit file.type; accept known extensions when type is empty.
    if (!hasAllowedMime && !(file.type === '' && hasAllowedExt)) {
        throw new Error(`Ongeldig bestandstype voor '${fileName}'. Alleen JPG, PNG of WebP afbeeldingen zijn toegestaan.`);
    }

    if (file.size === 0) {
        throw new Error(`Het bestand '${fileName}' is leeg.`);
    }

    if (file.size > MAX_RAW_FILE_BYTES) {
        throw new Error(`Het bestand '${fileName}' is te groot (maximaal 25 MB).`);
    }
}

/**
 * Calculates scaled dimensions while preserving aspect ratio without upscaling.
 * @param {number} width
 * @param {number} height
 * @param {number} maxDim
 * @returns {{ width: number, height: number }}
 */
function computeTargetDimensions(width, height, maxDim) {
    if (width <= maxDim && height <= maxDim) {
        return { width, height };
    }
    const scale = Math.min(maxDim / width, maxDim / height);
    return {
        width: Math.max(1, Math.round(width * scale)),
        height: Math.max(1, Math.round(height * scale))
    };
}

/**
 * Loads a File into a drawable ImageBitmap or HTMLImageElement.
 * Ensures any temporary object URLs are revoked immediately after loading.
 * @param {File} file
 * @returns {Promise<{ source: ImageBitmap | HTMLImageElement, width: number, height: number, release: () => void }>}
 */
async function loadImageSource(file) {
    if (typeof createImageBitmap === 'function') {
        try {
            const bitmap = await createImageBitmap(file, { imageOrientation: 'from-image' });
            return {
                source: bitmap,
                width: bitmap.width,
                height: bitmap.height,
                release: () => {
                    if (typeof bitmap.close === 'function') {
                        bitmap.close();
                    }
                }
            };
        } catch {
            // Fall through to HTMLImageElement fallback
        }
    }

    const tempUrl = URL.createObjectURL(file);
    try {
        const img = await new Promise((resolve, reject) => {
            const image = new Image();
            image.onload = () => resolve(image);
            image.onerror = () => reject(new Error(`Kan afbeelding '${file.name || 'bestand'}' niet lezen. Mogelijk is het bestand beschadigd.`));
            image.src = tempUrl;
        });

        return {
            source: img,
            width: img.naturalWidth || img.width,
            height: img.naturalHeight || img.height,
            release: () => {}
        };
    } finally {
        URL.revokeObjectURL(tempUrl);
    }
}

/**
 * Renders a drawable image source onto an offscreen canvas and encodes it as JPEG bytes.
 * @param {CanvasImageSource} source
 * @param {number} targetWidth
 * @param {number} targetHeight
 * @param {number} quality
 * @returns {Promise<Uint8Array>}
 */
async function renderToJpegBytes(source, targetWidth, targetHeight, quality) {
    const canvas = document.createElement('canvas');
    canvas.width = targetWidth;
    canvas.height = targetHeight;

    const ctx = canvas.getContext('2d');
    if (!ctx) {
        throw new Error('Canvas 2D-context is niet beschikbaar in deze browser.');
    }

    // Fill white background so transparent PNG/WebP document scans remain readable as JPEG
    ctx.fillStyle = '#ffffff';
    ctx.fillRect(0, 0, targetWidth, targetHeight);
    ctx.imageSmoothingEnabled = true;
    ctx.imageSmoothingQuality = 'high';
    ctx.drawImage(source, 0, 0, targetWidth, targetHeight);

    const blob = await new Promise((resolve, reject) => {
        canvas.toBlob(
            (result) => {
                if (!result) {
                    reject(new Error('Afbeelding comprimeren is mislukt.'));
                    return;
                }
                resolve(result);
            },
            'image/jpeg',
            quality
        );
    });

    // Help GC reclaim canvas backing store promptly on mobile devices
    canvas.width = 0;
    canvas.height = 0;

    const buffer = await blob.arrayBuffer();
    return new Uint8Array(buffer);
}

/**
 * Normalizes the output filename to reflect JPEG compression when needed.
 * @param {string} originalName
 * @returns {string}
 */
function normalizeStoredFilename(originalName) {
    const cleanName = (originalName || 'scan.jpg').trim();
    if (!cleanName) return 'scan.jpg';
    return cleanName.replace(/\.(png|webp|jpeg|jpg)$/i, '') + '.jpg';
}

/**
 * Compresses and prepares an image File in volatile memory prior to encryption.
 * Does NOT persist anything to storage.
 *
 * @param {File} file
 * @returns {Promise<{ metadata: Object, imageBytes: Uint8Array, thumbnailBytes: Uint8Array }>}
 */
export async function prepareCompressedAttachment(file) {
    validateImageFile(file);

    const loaded = await loadImageSource(file);
    try {
        if (!loaded.width || !loaded.height) {
            throw new Error(`Afbeelding '${file.name || 'bestand'}' heeft ongeldige afmetingen.`);
        }

        const fullDims = computeTargetDimensions(loaded.width, loaded.height, MAX_IMAGE_DIMENSION);
        const thumbDims = computeTargetDimensions(loaded.width, loaded.height, MAX_THUMB_DIMENSION);

        const imageBytes = await renderToJpegBytes(loaded.source, fullDims.width, fullDims.height, JPEG_QUALITY);
        if (imageBytes.byteLength > MAX_COMPRESSED_IMAGE_BYTES) {
            throw new Error(`De gecomprimeerde afbeelding '${file.name}' blijft te groot (${formatFileSize(imageBytes.byteLength)}).`);
        }

        const thumbnailBytes = await renderToJpegBytes(loaded.source, thumbDims.width, thumbDims.height, THUMB_QUALITY);

        const metadata = {
            id: createAttachmentId(),
            filename: normalizeStoredFilename(file.name),
            mimeType: 'image/jpeg',
            sizeBytes: imageBytes.byteLength,
            width: fullDims.width,
            height: fullDims.height,
            createdAt: new Date().toISOString()
        };

        return {
            metadata,
            imageBytes,
            thumbnailBytes
        };
    } finally {
        loaded.release();
    }
}

/**
 * Encrypts a prepared attachment (image bytes, metadata, and thumbnail) with the active session key
 * and writes the encrypted record to IndexedDB.
 *
 * @param {string} itemId
 * @param {{ metadata: Object, imageBytes: Uint8Array, thumbnailBytes: Uint8Array }} prepared
 * @param {CryptoKey} cryptoKey
 * @returns {Promise<Object>} The metadata summary safe to embed inside encrypted vaultData
 */
export async function encryptAndStoreAttachment(itemId, prepared, cryptoKey) {
    if (!cryptoKey) {
        throw new Error('Geen actieve cryptosleutel beschikbaar.');
    }

    const encryptedImage = await encryptBinary(prepared.imageBytes, cryptoKey);
    const encryptedMeta = await encryptVault(prepared.metadata, cryptoKey);
    const encryptedThumb = prepared.thumbnailBytes
        ? await encryptBinary(prepared.thumbnailBytes, cryptoKey)
        : null;

    await saveEncryptedAttachment({
        id: prepared.metadata.id,
        itemId: itemId,
        iv: encryptedImage.iv,
        ciphertext: encryptedImage.ciphertext,
        metaIv: encryptedMeta.iv,
        metaCiphertext: encryptedMeta.ciphertext,
        thumbIv: encryptedThumb ? encryptedThumb.iv : null,
        thumbCiphertext: encryptedThumb ? encryptedThumb.ciphertext : null
    });

    return prepared.metadata;
}

/**
 * Loads an encrypted attachment from IndexedDB, decrypts it in volatile memory,
 * and returns a temporary Blob object URL. Caller MUST revoke the URL when closed or locked.
 *
 * @param {string} attachmentId
 * @param {CryptoKey} cryptoKey
 * @param {Object | null} fallbackMetadata
 * @returns {Promise<{ objectUrl: string, metadata: Object }>}
 */
export async function decryptAttachmentToObjectUrl(attachmentId, cryptoKey, fallbackMetadata = null) {
    if (!cryptoKey) {
        throw new Error('Kluis is vergrendeld.');
    }

    const record = await loadEncryptedAttachment(attachmentId);
    if (!record) {
        throw new Error('Bijlage niet gevonden in lokale opslag.');
    }

    let metadata = fallbackMetadata || { id: attachmentId, filename: 'scan.jpg', mimeType: 'image/jpeg' };
    if (record.metaIv && record.metaCiphertext) {
        try {
            metadata = await decryptVault(record.metaCiphertext, record.metaIv, cryptoKey);
        } catch {
            throw new Error('Kan bijlage-metadata niet ontsleutelen. Controleer of het juiste wachtwoord is gebruikt.');
        }
    }

    let decryptedBytes;
    try {
        decryptedBytes = await decryptBinary(record.ciphertext, record.iv, cryptoKey);
    } catch {
        throw new Error('Kan bijlage niet ontsleutelen. Mogelijk is het bestand beschadigd of met een andere sleutel versleuteld.');
    }

    const blob = new Blob([decryptedBytes], { type: metadata.mimeType || 'image/jpeg' });
    const objectUrl = URL.createObjectURL(blob);

    return {
        objectUrl,
        metadata
    };
}
