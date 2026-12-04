/**
 * Offline Nood- & Huishoudkluis - Cryptografische Module
 * Zero-Knowledge client-side encryptie met de Web Crypto API
 * 
 * Specificaties:
 * - PBKDF2 (SHA-256, 310.000 iteraties) voor sleutelafleiding
 * - AES-GCM (256-bit) met willekeurige 12-byte IV per schrijfbewerking
 * - Niet-extraheerbare CryptoKey ('extractable: false') in vluchtig geheugen
 */

const PBKDF2_ITERATIONS = 310000;
const SALT_BYTES = 16;
const IV_BYTES = 12;
const KEY_ALGO = 'AES-GCM';
const HASH_ALGO = 'SHA-256';

/**
 * Genereert cryptografisch veilige random bytes.
 * @param {number} length 
 * @returns {Uint8Array}
 */
export function generateRandomBytes(length) {
    const bytes = new Uint8Array(length);
    crypto.getRandomValues(bytes);
    return bytes;
}

/**
 * Leidt een 256-bit AES-GCM CryptoKey af van het master PIN/wachtwoord.
 * De sleutel wordt als niet-extraheerbaar gemarkeerd voor geheugenhygiëne.
 * 
 * @param {string} passphrase - Master PIN of wachtwoord
 * @param {Uint8Array} salt - 16 bytes cryptografische salt
 * @returns {Promise<CryptoKey>}
 */
export async function deriveKey(passphrase, salt) {
    const encoder = new TextEncoder();
    const passphraseBytes = encoder.encode(passphrase);

    // Importeer ruw wachtwoord als PBKDF2 basismateriaal
    const baseKey = await crypto.subtle.importKey(
        'raw',
        passphraseBytes,
        { name: 'PBKDF2' },
        false,
        ['deriveKey']
    );

    // Leid de daadwerkelijke AES-GCM encryptiesleutel af
    return crypto.subtle.deriveKey(
        {
            name: 'PBKDF2',
            salt: salt,
            iterations: PBKDF2_ITERATIONS,
            hash: HASH_ALGO
        },
        baseKey,
        {
            name: KEY_ALGO,
            length: 256
        },
        false, // NIET extraheerbaar uit browser context
        ['encrypt', 'decrypt']
    );
}

/**
 * Versleutelt een JavaScript object met AES-GCM.
 * Genereert altijd een unieke, verse 12-byte IV.
 * 
 * @param {Object} data - Te versleutelen JSON-object
 * @param {CryptoKey} cryptoKey - Afgeleide AES-GCM sleutel
 * @returns {Promise<{ iv: Uint8Array, ciphertext: Uint8Array }>}
 */
export async function encryptVault(data, cryptoKey) {
    const encoder = new TextEncoder();
    const plaintextBytes = encoder.encode(JSON.stringify(data));
    const iv = generateRandomBytes(IV_BYTES);

    const ciphertextBuffer = await crypto.subtle.encrypt(
        {
            name: KEY_ALGO,
            iv: iv
        },
        cryptoKey,
        plaintextBytes
    );

    return {
        iv: iv,
        ciphertext: new Uint8Array(ciphertextBuffer)
    };
}

/**
 * Ontsleutelt AES-GCM ciphertext terug naar een JavaScript object.
 * Gooit een fout als verificatietag (MAC) faalt of wachtwoord incorrect is.
 * 
 * @param {Uint8Array} ciphertext 
 * @param {Uint8Array} iv 
 * @param {CryptoKey} cryptoKey 
 * @returns {Promise<Object>}
 */
export async function decryptVault(ciphertext, iv, cryptoKey) {
    const decryptedBuffer = await crypto.subtle.decrypt(
        {
            name: KEY_ALGO,
            iv: iv
        },
        cryptoKey,
        ciphertext
    );

    const decoder = new TextDecoder();
    const jsonString = decoder.decode(decryptedBuffer);
    return JSON.parse(jsonString);
}

/**
 * Encrypts a binary payload (ArrayBuffer or Uint8Array) with AES-GCM.
 * Always generates a fresh random 12-byte IV.
 *
 * @param {ArrayBuffer | Uint8Array} binaryData
 * @param {CryptoKey} cryptoKey
 * @returns {Promise<{ iv: Uint8Array, ciphertext: Uint8Array }>}
 */
export async function encryptBinary(binaryData, cryptoKey) {
    const inputBytes = binaryData instanceof Uint8Array
        ? binaryData
        : new Uint8Array(binaryData);
    const iv = generateRandomBytes(IV_BYTES);

    const ciphertextBuffer = await crypto.subtle.encrypt(
        {
            name: KEY_ALGO,
            iv: iv
        },
        cryptoKey,
        inputBytes
    );

    return {
        iv: iv,
        ciphertext: new Uint8Array(ciphertextBuffer)
    };
}

/**
 * Decrypts an AES-GCM encrypted binary payload back into a Uint8Array.
 * Throws if the authentication tag fails or the key is invalid.
 *
 * @param {ArrayBuffer | Uint8Array} ciphertext
 * @param {ArrayBuffer | Uint8Array} iv
 * @param {CryptoKey} cryptoKey
 * @returns {Promise<Uint8Array>}
 */
export async function decryptBinary(ciphertext, iv, cryptoKey) {
    const cipherBytes = ciphertext instanceof Uint8Array
        ? ciphertext
        : new Uint8Array(ciphertext);
    const ivBytes = iv instanceof Uint8Array
        ? iv
        : new Uint8Array(iv);

    const decryptedBuffer = await crypto.subtle.decrypt(
        {
            name: KEY_ALGO,
            iv: ivBytes
        },
        cryptoKey,
        cipherBytes
    );

    return new Uint8Array(decryptedBuffer);
}

/**
 * Converteert een Uint8Array naar Base64 string (voor JSON backup & opslag helpers).
 * Uses chunked encoding to handle large binary attachments efficiently.
 * @param {Uint8Array} byteArray 
 * @returns {string}
 */
export function bytesToBase64(byteArray) {
    const CHUNK_SIZE = 0x8000;
    const chunks = [];
    for (let i = 0; i < byteArray.byteLength; i += CHUNK_SIZE) {
        const slice = byteArray.subarray(i, i + CHUNK_SIZE);
        chunks.push(String.fromCharCode.apply(null, slice));
    }
    return btoa(chunks.join(''));
}

/**
 * Converteert een Base64 string terug naar Uint8Array.
 * @param {string} base64 
 * @returns {Uint8Array}
 */
export function base64ToBytes(base64) {
    const binary = atob(base64);
    const len = binary.length;
    const bytes = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
        bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
}
