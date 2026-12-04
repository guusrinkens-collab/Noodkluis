/**
 * Offline Nood- & Huishoudkluis - Hoofd Applicatie Controller (app.js)
 * 
 * Verantwoordelijkheden:
 * - State management in vluchtig geheugen (nooit persisteren van geheimen)
 * - Auto-lock timer (300s inactiviteit) & onmiddellijke lock bij document visibilitychange
 * - Rate-limiting & exponentiële backoff bij foutieve PIN pogingen
 * - Categorieën, zoekfunctie, klembordbeveiliging (30s auto-clear)
 * - Nooduitrusting statuscalculatie & Nood-toolkit integratie
 */

import { deriveKey, encryptVault, decryptVault, generateRandomBytes } from './crypto.js';
import {
    hasVaultStored,
    loadEncryptedPayload,
    saveEncryptedPayload,
    exportVaultBackupJSON,
    importVaultBackupJSON,
    clearVaultDatabase,
    deleteEncryptedAttachment,
    deleteAttachmentsByItemId
} from './storage.js';
import { EmergencyToolkit, DEFAULT_EMERGENCY_REFERENCE } from './toolkit.js';
import {
    prepareCompressedAttachment,
    encryptAndStoreAttachment,
    decryptAttachmentToObjectUrl,
    formatFileSize
} from './attachments.js';

// Constanten
const AUTO_LOCK_SECONDS = 300;
const CLIPBOARD_AUTO_CLEAR_MS = 30000;
const MAX_CONSECUTIVE_ATTEMPTS_BEFORE_BACKOFF = 3;
const ATTACHMENT_SUPPORTED_TYPES = ['contacts', 'policies', 'housing', 'custom'];

/**
 * Initiële sjabloongegevens voor een kersverse kluis.
 */
function createInitialVaultData() {
    return {
        categories: {
            contacts: [
                { id: 'c1', name: 'Partner / ICE 1', relation: 'Partner', phone: '+31 6 12345678', notes: 'Heeft sleutels van kluis & meterkast' },
                { id: 'c2', name: 'Buurman / Sleutelhouder', relation: 'Buur', phone: '+31 6 87654321', notes: 'Reserve huissleutel in beheer' }
            ],
            policies: [
                { id: 'p1', insurer: 'Nationale-Nederlanden', policyType: 'Woonhuis & Inboedel', policyNumber: 'NN-99281-01', phone: '0800-0224422', notes: 'Polis inclusief storm- en waterschade' },
                { id: 'p2', insurer: 'Zilveren Kruis', policyType: 'Zorgverzekering Familie', policyNumber: 'ZK-77401-AA', phone: '+31 71 364 1222', notes: 'Alarmcentrale Eurocross' }
            ],
            housing: [
                { id: 'h1', title: 'Hoofdkraan Drinkwater', location: 'Onder het luik bij de voordeur (kruipruimte)', actionNotes: 'Draai kwartslag met de klok mee met meegeleverde T-sleutel' },
                { id: 'h2', title: 'Hoofdgaskraan', location: 'Meterkast links onder het gasmeterblok', actionNotes: 'Gele hendel haaks op leiding zetten' },
                { id: 'h3', title: 'Hoofdschakelaar Elektriciteit', location: 'Meterkast hoofdgroepenkast', actionNotes: 'Rode hoofdschakelaar omlaag drukken' },
                { id: 'h4', title: 'Nood-WiFi & Router Backup', ssid: 'ThuisNetwerk_5G', password: 'SuperVeiligOfflineWachtwoord#2026', notes: 'Router backup login: admin / routerlabel code' }
            ],
            custom: [
                { id: 'k1', key: 'Masterkluis Fysieke Code', value: '4-7-2-9-B', notes: 'Brandwerende kluis kelderkast' },
                { id: 'k2', key: 'Kentekenbewijs & Meldcode', value: 'AB-123-X (Meldcode: 4821)', notes: 'Gezinsauto' }
            ]
        },
        preparedness: [
            { id: 'g1', title: 'Drinkwater voorraad (3L p.p. per dag)', category: 'Water & Voedsel', lastCheckedDate: new Date().toISOString().split('T')[0], intervalDays: 180, notes: 'Minimaal 12L flessenwater op koele plek' },
            { id: 'g2', title: 'Noodradio (Opwindbaar & Solar met DAB+/FM)', category: 'Communicatie', lastCheckedDate: new Date().toISOString().split('T')[0], intervalDays: 90, notes: 'Inclusief laadkabel voor telefoon' },
            { id: 'g3', title: 'Powerbanks (20.000 mAh)', category: 'Energie', lastCheckedDate: new Date().toISOString().split('T')[0], intervalDays: 60, notes: 'Volledig opladen en kabels controleren' },
            { id: 'g4', title: 'EHBO-Koffer & Medicatievoorraad', category: 'Medisch', lastCheckedDate: new Date().toISOString().split('T')[0], intervalDays: 90, notes: 'Steriele gaasjes, jodium, pijnstillers, reservemedicijnen' },
            { id: 'g5', title: 'Waterdichte Zaklamp & Batterijen (AA/AAA)', category: 'Verlichting', lastCheckedDate: new Date().toISOString().split('T')[0], intervalDays: 90, notes: 'Reservebatterijen controleren op lekkage' }
        ],
        emergencyNotes: 'Blijf kalm. Controleer bij stroomuitval of de buren ook geen stroom hebben via storingsnummer 0800-9009. Stem bij een ramp af op NPO Radio 2 of de regionale rampenzender.'
    };
}

class AppController {
    constructor() {
        // Vluchtig geheugen (geheimen worden gewist bij auto-lock)
        this.activeCryptoKey = null;
        this.vaultData = null;
        this.currentSalt = null;

        // Inactiviteit & auto-lock
        this.autoLockTimer = null;
        this.remainingSeconds = AUTO_LOCK_SECONDS;
        this.countdownInterval = null;

        // Beveiliging tegen brute-force
        this.failedUnlockAttempts = 0;
        this.backoffUnlockTime = 0;

        // Clipboard auto-clear timer
        this.clipboardTimeout = null;

        // Nood-toolkit instantie
        this.toolkit = new EmergencyToolkit({
            onStrobeStateChange: (active) => this.renderStrobeOverlay(active)
        });

        this.activeTab = 'contacts';
        this.searchQuery = '';

        // Item creation/editing & volatile attachment state
        this.editingItemContext = null;
        this.existingAttachmentsDraft = [];
        this.removedAttachmentIds = [];
        this.pendingAttachments = [];
        this.isProcessingAttachment = false;

        // Lightbox state (volatile object URL must always be revoked on close/lock)
        this.activeLightboxObjectUrl = null;
        this.lightboxZoom = 1;
        this.lightboxBaseWidth = 0;
    }

    async init() {
        this.bindEvents();
        await this.checkVaultStatus();
    }

    /**
     * Koppel globale listeners voor auto-lock en toetsenbordinvoer.
     */
    bindEvents() {
        // Auto-lock bij gebruikersactiviteit herstarten
        const activityEvents = ['mousedown', 'keydown', 'touchstart', 'scroll'];
        activityEvents.forEach(evt => {
            window.addEventListener(evt, () => this.resetAutoLockTimer(), { passive: true });
        });

        // Harde beveiligingsregel: Vergrendel onmiddellijk zodra het tabblad/scherm naar de achtergrond gaat
        document.addEventListener('visibilitychange', () => {
            if (document.hidden && this.isUnlocked()) {
                console.info('App verplaatst naar achtergrond: direct vergrendelen.');
                this.lockVault('Geheugen automatisch gewist wegens achtergrondstatus.');
            }
        });

        // Formulier & Button bindingen
        document.getElementById('btn-setup-create')?.addEventListener('click', () => this.handleSetupCreate());
        document.getElementById('btn-unlock')?.addEventListener('click', () => this.handleUnlock());
        document.getElementById('unlock-passphrase')?.addEventListener('keydown', (e) => {
            if (e.key === 'Enter') this.handleUnlock();
        });
        document.getElementById('btn-lock-now')?.addEventListener('click', () => this.lockVault('Handmatig vergrendeld.'));

        // Nood-Toolkit modale triggers (toegankelijk vóór én na inloggen)
        document.getElementById('btn-open-toolkit-unauth')?.addEventListener('click', () => this.openToolkitModal());
        document.getElementById('btn-open-toolkit-auth')?.addEventListener('click', () => this.openToolkitModal());
        document.getElementById('btn-close-toolkit')?.addEventListener('click', () => this.closeToolkitModal());
        document.getElementById('btn-toggle-sos')?.addEventListener('click', () => this.handleToggleSOS());

        // Backup & Restore
        document.getElementById('btn-export-backup')?.addEventListener('click', () => this.handleExportBackup());
        document.getElementById('file-import-backup')?.addEventListener('change', (e) => this.handleImportBackup(e));
        document.getElementById('file-setup-import')?.addEventListener('change', (e) => this.handleImportBackup(e));
        document.getElementById('btn-factory-reset')?.addEventListener('click', () => this.handleFactoryReset());

        // Tab navigatie in de kluis
        document.querySelectorAll('.vault-tab-btn').forEach(btn => {
            btn.addEventListener('click', (e) => {
                const tab = e.currentTarget.getAttribute('data-tab');
                this.switchTab(tab);
            });
        });

        // Zoekveld
        document.getElementById('vault-search')?.addEventListener('input', (e) => {
            this.searchQuery = e.target.value.toLowerCase().trim();
            this.renderCurrentTab();
        });

        // Toevoegen & bewerken knoppen
        document.getElementById('btn-add-item')?.addEventListener('click', () => this.openAddItemModal());
        document.getElementById('modal-close-add')?.addEventListener('click', () => this.closeAddItemModal());
        document.getElementById('btn-cancel-add-item')?.addEventListener('click', () => this.closeAddItemModal());
        document.getElementById('form-add-item')?.addEventListener('submit', (e) => this.handleSaveNewItem(e));
        document.getElementById('inp-item-attachments')?.addEventListener('change', (e) => this.handleAttachmentFilesSelected(e));

        // Scan lightbox controls
        document.getElementById('btn-close-lightbox')?.addEventListener('click', () => this.closeLightbox());
        document.getElementById('btn-zoom-in')?.addEventListener('click', () => this.adjustLightboxZoom(0.5));
        document.getElementById('btn-zoom-out')?.addEventListener('click', () => this.adjustLightboxZoom(-0.5));
        document.getElementById('btn-zoom-reset')?.addEventListener('click', () => this.resetLightboxZoom());
        document.getElementById('lightbox-image')?.addEventListener('click', () => this.toggleLightboxQuickZoom());
        document.getElementById('modal-lightbox')?.addEventListener('click', (e) => {
            if (e.target && e.target.id === 'modal-lightbox') {
                this.closeLightbox();
            }
        });
        document.addEventListener('keydown', (e) => {
            if (e.key === 'Escape' && !document.getElementById('modal-lightbox')?.classList.contains('hidden')) {
                this.closeLightbox();
            }
        });
    }

    isUnlocked() {
        return this.activeCryptoKey !== null && this.vaultData !== null;
    }

    /**
     * Bepaalt of er een bestaande kluis is of dat dit de eerste run is.
     */
    async checkVaultStatus() {
        const hasVault = await hasVaultStored();
        const setupView = document.getElementById('view-setup');
        const unlockView = document.getElementById('view-unlock');
        const vaultView = document.getElementById('view-vault');

        vaultView.classList.add('hidden');

        if (!hasVault) {
            setupView.classList.remove('hidden');
            unlockView.classList.add('hidden');
        } else {
            setupView.classList.add('hidden');
            unlockView.classList.remove('hidden');
            document.getElementById('unlock-passphrase')?.focus();
        }
    }

    /**
     * Handelt eerste setup af: leidt sleutel af, versleutelt standaardsjabloon en slaat op in IndexedDB.
     */
    async handleSetupCreate() {
        const pin = document.getElementById('setup-passphrase')?.value;
        const pinConfirm = document.getElementById('setup-passphrase-confirm')?.value;
        const errorEl = document.getElementById('setup-error');
        errorEl.textContent = '';

        if (!pin || pin.length < 6) {
            errorEl.textContent = 'Kies een veilige PIN of wachtwoord van minimaal 6 tekens.';
            return;
        }

        if (pin !== pinConfirm) {
            errorEl.textContent = 'De ingevoerde wachtwoorden/PINs komen niet overeen.';
            return;
        }

        try {
            this.showLoading('Kluis initialiseren en sleutel afleiden (PBKDF2 310.000 iteraties)...');

            const salt = generateRandomBytes(16);
            const cryptoKey = await deriveKey(pin, salt);
            const defaultData = createInitialVaultData();

            const { iv, ciphertext } = await encryptVault(defaultData, cryptoKey);
            await saveEncryptedPayload(salt, iv, ciphertext);

            // Activeer sessie
            this.activeCryptoKey = cryptoKey;
            this.vaultData = defaultData;
            this.currentSalt = salt;

            document.getElementById('setup-passphrase').value = '';
            document.getElementById('setup-passphrase-confirm').value = '';

            this.showVaultView();
            this.resetAutoLockTimer();
            this.showNotification('Noodkluis succesvol versleuteld en aangemaakt!', 'success');
        } catch (err) {
            console.error(err);
            errorEl.textContent = 'Fout bij aanmaken kluis: ' + err.message;
        } finally {
            this.hideLoading();
        }
    }

    /**
     * Handelt het ontgrendelen af met exponentiële rate-limiting.
     */
    async handleUnlock() {
        const now = Date.now();
        const errorEl = document.getElementById('unlock-error');
        errorEl.textContent = '';

        if (this.backoffUnlockTime > now) {
            const waitSeconds = Math.ceil((this.backoffUnlockTime - now) / 1000);
            errorEl.textContent = `Te veel foute pogingen. Wacht ${waitSeconds} seconden voordat je het opnieuw probeert.`;
            return;
        }

        const passphraseInput = document.getElementById('unlock-passphrase');
        const passphrase = passphraseInput?.value;

        if (!passphrase) {
            errorEl.textContent = 'Voer je kluis PIN/wachtwoord in.';
            return;
        }

        try {
            this.showLoading('Kluis ontsleutelen en integriteit verifiëren...');

            const payload = await loadEncryptedPayload();
            if (!payload) {
                throw new Error('Geen kluisbestand gevonden in opslag.');
            }

            const cryptoKey = await deriveKey(passphrase, payload.salt);
            const decrypted = await decryptVault(payload.ciphertext, payload.iv, cryptoKey);

            // Succesvol ontsleuteld
            this.activeCryptoKey = cryptoKey;
            this.vaultData = decrypted;
            this.currentSalt = payload.salt;
            this.failedUnlockAttempts = 0;

            passphraseInput.value = '';
            this.showVaultView();
            this.resetAutoLockTimer();
            this.showNotification('Kluis ontgrendeld.', 'success');
        } catch (err) {
            console.warn('Ontgrendeling mislukt:', err);
            this.failedUnlockAttempts++;

            if (this.failedUnlockAttempts >= MAX_CONSECUTIVE_ATTEMPTS_BEFORE_BACKOFF) {
                // Exponentiële vertraging (bijv. 5s, 10s, 20s...)
                const delaySeconds = Math.min(60, 5 * Math.pow(2, this.failedUnlockAttempts - MAX_CONSECUTIVE_ATTEMPTS_BEFORE_BACKOFF));
                this.backoffUnlockTime = Date.now() + (delaySeconds * 1000);
                errorEl.textContent = `Onjuiste PIN/wachtwoord. Te veel foutieve pogingen: wacht ${delaySeconds}s.`;
            } else {
                const remaining = MAX_CONSECUTIVE_ATTEMPTS_BEFORE_BACKOFF - this.failedUnlockAttempts;
                errorEl.textContent = `Onjuiste PIN of wachtwoord. Resterende pogingen voor vertraging: ${remaining}.`;
            }
        } finally {
            this.hideLoading();
        }
    }

    /**
     * Schrijft de huidige data versleuteld weg naar IndexedDB.
     */
    async persistCurrentVault() {
        if (!this.activeCryptoKey || !this.vaultData || !this.currentSalt) {
            throw new Error('Kan niet opslaan: geen actieve cryptosleutel.');
        }

        const { iv, ciphertext } = await encryptVault(this.vaultData, this.activeCryptoKey);
        await saveEncryptedPayload(this.currentSalt, iv, ciphertext);
    }

    /**
     * Vergrendelt de kluis onmiddellijk en wist alle gevoelige data uit het geheugen.
     */
    lockVault(reason = '') {
        // Ensure any decrypted attachment object URLs and unsaved drafts are purged immediately
        this.closeLightbox();
        this.closeAddItemModal();

        // Grondige geheugenhygiëne
        this.activeCryptoKey = null;
        this.vaultData = null;
        this.currentSalt = null;

        if (this.autoLockTimer) clearTimeout(this.autoLockTimer);
        if (this.countdownInterval) clearInterval(this.countdownInterval);

        // Klembord timer wissen indien actief
        if (this.clipboardTimeout) clearTimeout(this.clipboardTimeout);

        document.getElementById('view-vault')?.classList.add('hidden');
        document.getElementById('view-setup')?.classList.add('hidden');
        document.getElementById('view-unlock')?.classList.remove('hidden');

        const passphraseInput = document.getElementById('unlock-passphrase');
        if (passphraseInput) {
            passphraseInput.value = '';
            passphraseInput.focus();
        }

        const unlockError = document.getElementById('unlock-error');
        if (unlockError && reason) {
            unlockError.textContent = reason;
        }

        console.info('Kluis vergrendeld. Geheugentoestand gezuiverd.');
    }

    /**
     * Reset de timer voor automatische vergrendeling.
     */
    resetAutoLockTimer() {
        if (!this.isUnlocked()) return;

        if (this.autoLockTimer) clearTimeout(this.autoLockTimer);
        if (this.countdownInterval) clearInterval(this.countdownInterval);

        this.remainingSeconds = AUTO_LOCK_SECONDS;
        this.updateLockTimerUI();

        this.countdownInterval = setInterval(() => {
            this.remainingSeconds--;
            this.updateLockTimerUI();
            if (this.remainingSeconds <= 0) {
                clearInterval(this.countdownInterval);
            }
        }, 1000);

        this.autoLockTimer = setTimeout(() => {
            this.lockVault('Automatisch vergrendeld wegens inactiviteit (5 minuten).');
        }, AUTO_LOCK_SECONDS * 1000);
    }

    updateLockTimerUI() {
        const timerBadge = document.getElementById('lock-countdown-badge');
        if (timerBadge) {
            const mins = Math.floor(this.remainingSeconds / 60);
            const secs = this.remainingSeconds % 60;
            timerBadge.textContent = `Auto-lock: ${mins}:${secs < 10 ? '0' : ''}${secs}`;
        }
    }

    /**
     * Toont het hoofdoverzicht van de kluis na ontgrendelen.
     */
    showVaultView() {
        document.getElementById('view-setup')?.classList.add('hidden');
        document.getElementById('view-unlock')?.classList.add('hidden');
        document.getElementById('view-vault')?.classList.remove('hidden');

        this.switchTab(this.activeTab);
    }

    switchTab(tabId) {
        this.activeTab = tabId;
        document.querySelectorAll('.vault-tab-btn').forEach(btn => {
            if (btn.getAttribute('data-tab') === tabId) {
                btn.classList.add('active');
            } else {
                btn.classList.remove('active');
            }
        });

        this.renderCurrentTab();
    }

    renderCurrentTab() {
        if (!this.vaultData) return;

        const container = document.getElementById('vault-content-container');
        if (!container) return;

        container.innerHTML = '';

        if (this.activeTab === 'contacts') {
            this.renderContacts(container);
        } else if (this.activeTab === 'policies') {
            this.renderPolicies(container);
        } else if (this.activeTab === 'housing') {
            this.renderHousing(container);
        } else if (this.activeTab === 'custom') {
            this.renderCustomItems(container);
        } else if (this.activeTab === 'preparedness') {
            this.renderPreparedness(container);
        }
    }

    // --- Render Secties ---

    /**
     * Checks whether a vault item matches the active search query (including attachment filenames).
     * @param {Array<string>} textParts
     * @param {Object} item
     * @returns {boolean}
     */
    matchesSearchQuery(textParts, item) {
        if (!this.searchQuery) return true;
        const attachmentNames = Array.isArray(item.attachments)
            ? item.attachments.map((att) => att.filename || '').join(' ')
            : '';
        return [...textParts, attachmentNames].join(' ').toLowerCase().includes(this.searchQuery);
    }

    /**
     * Renders clickable encrypted attachment badges for a vault item card.
     * @param {Object} item
     * @param {string} type
     * @returns {string}
     */
    renderAttachmentBadgesHTML(item, type) {
        const attachments = Array.isArray(item.attachments) ? item.attachments : [];
        if (attachments.length === 0) return '';

        return `
            <div class="card-attachments">
                <span class="field-label">Bijlagen &amp; Scans (${attachments.length}):</span>
                <div class="attachments-badge-list">
                    ${attachments.map((att) => `
                        <button type="button" class="btn attachment-badge-btn btn-view-attachment" data-attachment-id="${this.escapeHTML(att.id)}" data-item-id="${this.escapeHTML(item.id)}" data-type="${this.escapeHTML(type)}">
                            <span class="attachment-badge-left">
                                <svg class="attachment-icon" viewBox="0 0 24 24" aria-hidden="true">
                                    <path d="M14 2H6c-1.1 0-2 .9-2 2v16c0 1.1.9 2 2 2h12c1.1 0 2-.9 2-2V8l-6-6zm4 18H6V4h7v5h5v11z"/>
                                </svg>
                                <span class="attachment-badge-text">
                                    <span class="attachment-badge-name">${this.escapeHTML(att.filename || 'scan.jpg')}</span>
                                    <span class="attachment-badge-sub">${this.escapeHTML(formatFileSize(att.sizeBytes || 0))}</span>
                                </span>
                            </span>
                            <span class="attachment-badge-cta">Scan bekijken</span>
                        </button>
                    `).join('')}
                </div>
            </div>
        `;
    }

    renderContacts(container) {
        const items = (this.vaultData.categories.contacts || []).filter(c =>
            this.matchesSearchQuery([c.name, c.relation, c.phone, c.notes], c)
        );

        if (items.length === 0) {
            container.innerHTML = `<div class="empty-state">Geen noodcontacten gevonden. Voeg er een toe via '+ Toevoegen'.</div>`;
            return;
        }

        const grid = document.createElement('div');
        grid.className = 'cards-grid';

        items.forEach(c => {
            const card = document.createElement('div');
            card.className = 'vault-card';
            card.innerHTML = `
                <div class="card-header">
                    <div>
                        <h4 class="card-title">${this.escapeHTML(c.name)}</h4>
                        <span class="card-tag tag-emergency">${this.escapeHTML(c.relation)}</span>
                    </div>
                    <div class="card-actions">
                        <button type="button" class="btn-sm btn-edit-item" data-type="contacts" data-id="${c.id}" title="Bewerken">Bewerk</button>
                        <button type="button" class="btn-icon btn-delete-item" data-type="contacts" data-id="${c.id}" title="Verwijderen">&times;</button>
                    </div>
                </div>
                <div class="card-field">
                    <span class="field-label">Telefoon:</span>
                    <div class="field-value-row">
                        <span class="field-value">${this.escapeHTML(c.phone)}</span>
                        <div class="card-actions">
                            <a href="tel:${this.escapeHTML(c.phone)}" class="btn-sm btn-call">Bel</a>
                            <button class="btn-sm btn-copy" data-val="${this.escapeHTML(c.phone)}">Kopieer</button>
                        </div>
                    </div>
                </div>
                ${c.notes ? `<div class="card-field"><span class="field-label">Notities:</span><p class="field-desc">${this.escapeHTML(c.notes)}</p></div>` : ''}
                ${this.renderAttachmentBadgesHTML(c, 'contacts')}
            `;
            grid.appendChild(card);
        });

        container.appendChild(grid);
        this.bindCardActions(container);
    }

    renderPolicies(container) {
        const items = (this.vaultData.categories.policies || []).filter(p =>
            this.matchesSearchQuery([p.insurer, p.policyType, p.policyNumber, p.phone, p.notes], p)
        );

        if (items.length === 0) {
            container.innerHTML = `<div class="empty-state">Geen polissen of financiële items gevonden.</div>`;
            return;
        }

        const grid = document.createElement('div');
        grid.className = 'cards-grid';

        items.forEach(p => {
            const card = document.createElement('div');
            card.className = 'vault-card';
            card.innerHTML = `
                <div class="card-header">
                    <div>
                        <h4 class="card-title">${this.escapeHTML(p.insurer)}</h4>
                        <span class="card-tag tag-policy">${this.escapeHTML(p.policyType)}</span>
                    </div>
                    <div class="card-actions">
                        <button type="button" class="btn-sm btn-edit-item" data-type="policies" data-id="${p.id}" title="Bewerken">Bewerk</button>
                        <button type="button" class="btn-icon btn-delete-item" data-type="policies" data-id="${p.id}" title="Verwijderen">&times;</button>
                    </div>
                </div>
                <div class="card-field">
                    <span class="field-label">Polisnummer:</span>
                    <div class="field-value-row">
                        <span class="field-value font-mono">${this.escapeHTML(p.policyNumber)}</span>
                        <button class="btn-sm btn-copy" data-val="${this.escapeHTML(p.policyNumber)}">Kopieer</button>
                    </div>
                </div>
                ${p.phone ? `
                <div class="card-field">
                    <span class="field-label">Noodtelefoon Schade / Alarm:</span>
                    <div class="field-value-row">
                        <span class="field-value">${this.escapeHTML(p.phone)}</span>
                        <div class="card-actions">
                            <a href="tel:${this.escapeHTML(p.phone)}" class="btn-sm btn-call">Bel</a>
                            <button class="btn-sm btn-copy" data-val="${this.escapeHTML(p.phone)}">Kopieer</button>
                        </div>
                    </div>
                </div>` : ''}
                ${p.notes ? `<div class="card-field"><span class="field-label">Details:</span><p class="field-desc">${this.escapeHTML(p.notes)}</p></div>` : ''}
                ${this.renderAttachmentBadgesHTML(p, 'policies')}
            `;
            grid.appendChild(card);
        });

        container.appendChild(grid);
        this.bindCardActions(container);
    }

    renderHousing(container) {
        const items = (this.vaultData.categories.housing || []).filter(h =>
            this.matchesSearchQuery([h.title, h.location, h.actionNotes, h.ssid, h.notes], h)
        );

        if (items.length === 0) {
            container.innerHTML = `<div class="empty-state">Geen woning- of techniekgegevens gevonden.</div>`;
            return;
        }

        const grid = document.createElement('div');
        grid.className = 'cards-grid';

        items.forEach(h => {
            const card = document.createElement('div');
            card.className = 'vault-card';

            const isWifi = Boolean(h.ssid || h.password);

            card.innerHTML = `
                <div class="card-header">
                    <div>
                        <h4 class="card-title">${this.escapeHTML(h.title)}</h4>
                        <span class="card-tag tag-housing">${isWifi ? 'Netwerk / Wi-Fi' : 'Nutsvoorziening & Afsluiter'}</span>
                    </div>
                    <div class="card-actions">
                        <button type="button" class="btn-sm btn-edit-item" data-type="housing" data-id="${h.id}" title="Bewerken">Bewerk</button>
                        <button type="button" class="btn-icon btn-delete-item" data-type="housing" data-id="${h.id}" title="Verwijderen">&times;</button>
                    </div>
                </div>
                ${h.location ? `
                <div class="card-field">
                    <span class="field-label">Exacte Locatie:</span>
                    <p class="field-highlight">${this.escapeHTML(h.location)}</p>
                </div>` : ''}
                ${h.actionNotes ? `
                <div class="card-field">
                    <span class="field-label">Afsluitprocedure / Instructie:</span>
                    <p class="field-desc">${this.escapeHTML(h.actionNotes)}</p>
                </div>` : ''}
                ${isWifi ? `
                <div class="card-field">
                    <span class="field-label">SSID (Netwerknaam):</span>
                    <div class="field-value-row">
                        <span class="field-value font-mono">${this.escapeHTML(h.ssid || '')}</span>
                        <button class="btn-sm btn-copy" data-val="${this.escapeHTML(h.ssid || '')}">Kopieer</button>
                    </div>
                </div>
                <div class="card-field">
                    <span class="field-label">Wachtwoord:</span>
                    <div class="field-value-row">
                        <span class="field-value font-mono masked-value" data-raw="${this.escapeHTML(h.password || '')}">••••••••••••</span>
                        <div class="card-actions">
                            <button class="btn-sm btn-reveal-toggle">Toon</button>
                            <button class="btn-sm btn-copy" data-val="${this.escapeHTML(h.password || '')}">Kopieer</button>
                        </div>
                    </div>
                </div>` : ''}
                ${h.notes ? `<div class="card-field"><span class="field-label">Extra info:</span><p class="field-desc">${this.escapeHTML(h.notes)}</p></div>` : ''}
                ${this.renderAttachmentBadgesHTML(h, 'housing')}
            `;
            grid.appendChild(card);
        });

        container.appendChild(grid);
        this.bindCardActions(container);
    }

    renderCustomItems(container) {
        const items = (this.vaultData.categories.custom || []).filter(c =>
            this.matchesSearchQuery([c.key, c.value, c.notes], c)
        );

        if (items.length === 0) {
            container.innerHTML = `<div class="empty-state">Geen overige kluisitems opgeslagen.</div>`;
            return;
        }

        const grid = document.createElement('div');
        grid.className = 'cards-grid';

        items.forEach(c => {
            const card = document.createElement('div');
            card.className = 'vault-card';
            card.innerHTML = `
                <div class="card-header">
                    <div>
                        <h4 class="card-title">${this.escapeHTML(c.key)}</h4>
                        <span class="card-tag tag-custom">Kluisitem</span>
                    </div>
                    <div class="card-actions">
                        <button type="button" class="btn-sm btn-edit-item" data-type="custom" data-id="${c.id}" title="Bewerken">Bewerk</button>
                        <button type="button" class="btn-icon btn-delete-item" data-type="custom" data-id="${c.id}" title="Verwijderen">&times;</button>
                    </div>
                </div>
                <div class="card-field">
                    <span class="field-label">Waarde / Code:</span>
                    <div class="field-value-row">
                        <span class="field-value font-mono masked-value" data-raw="${this.escapeHTML(c.value)}">••••••••••••</span>
                        <div class="card-actions">
                            <button class="btn-sm btn-reveal-toggle">Toon</button>
                            <button class="btn-sm btn-copy" data-val="${this.escapeHTML(c.value)}">Kopieer</button>
                        </div>
                    </div>
                </div>
                ${c.notes ? `<div class="card-field"><span class="field-label">Notities:</span><p class="field-desc">${this.escapeHTML(c.notes)}</p></div>` : ''}
                ${this.renderAttachmentBadgesHTML(c, 'custom')}
            `;
            grid.appendChild(card);
        });

        container.appendChild(grid);
        this.bindCardActions(container);
    }

    renderPreparedness(container) {
        const items = this.vaultData.preparedness || [];
        const now = new Date();

        const wrapper = document.createElement('div');
        wrapper.className = 'prep-tracker-wrapper';

        wrapper.innerHTML = `
            <div class="prep-header-info">
                <h3>Onderhouds- & Nooduitrusting Tracker</h3>
                <p>Controleer periodiek essentiële middelen (water, radio, batterijen, EHBO). Zorg dat de status altijd groen blijft.</p>
            </div>
            <div class="prep-items-list" id="prep-items-list"></div>
        `;

        const list = wrapper.querySelector('#prep-items-list');

        items.forEach(item => {
            const lastCheck = new Date(item.lastCheckedDate);
            const daysSince = Math.floor((now - lastCheck) / (1000 * 60 * 60 * 24));
            const daysRemaining = item.intervalDays - daysSince;

            let badgeClass = 'badge-ok';
            let badgeText = 'OK';

            if (daysRemaining < 0) {
                badgeClass = 'badge-danger';
                badgeText = 'Actie vereist';
            } else if (daysRemaining <= 14) {
                badgeClass = 'badge-warning';
                badgeText = 'Bijna verlopen';
            }

            const row = document.createElement('div');
            row.className = 'prep-item-row';
            row.innerHTML = `
                <div class="prep-info">
                    <div class="prep-title-line">
                        <h4 class="prep-title">${this.escapeHTML(item.title)}</h4>
                        <span class="badge ${badgeClass}">${badgeText}</span>
                    </div>
                    <div class="prep-meta">
                        <span>Categorie: <strong>${this.escapeHTML(item.category || 'Algemeen')}</strong></span>
                        <span>Laatst gecontroleerd: <strong>${item.lastCheckedDate}</strong> (${daysSince} dgn geleden)</span>
                        <span>Interval: <strong>elke ${item.intervalDays} dagen</strong></span>
                    </div>
                    ${item.notes ? `<p class="prep-notes">${this.escapeHTML(item.notes)}</p>` : ''}
                </div>
                <div class="prep-actions">
                    <button class="btn-sm btn-primary btn-check-now" data-id="${item.id}">Controleer Nu</button>
                    <button class="btn-icon btn-delete-item" data-type="preparedness" data-id="${item.id}" title="Verwijderen">&times;</button>
                </div>
            `;
            list.appendChild(row);
        });

        container.appendChild(wrapper);

        // Bind 'Controleer Nu' knoppen
        container.querySelectorAll('.btn-check-now').forEach(btn => {
            btn.addEventListener('click', async (e) => {
                const id = e.currentTarget.getAttribute('data-id');
                const target = this.vaultData.preparedness.find(p => p.id === id);
                if (target) {
                    target.lastCheckedDate = new Date().toISOString().split('T')[0];
                    await this.persistCurrentVault();
                    this.renderPreparedness(container);
                    this.showNotification(`Controle voor '${target.title}' bijgewerkt naar vandaag!`, 'success');
                }
            });
        });

        this.bindCardActions(container);
    }

    /**
     * Bind interacties voor kopiëren, onthullen en verwijderen van items.
     */
    bindCardActions(container) {
        // Veilige Klembord-kopieerknop met automatische 30s wissing
        container.querySelectorAll('.btn-copy').forEach(btn => {
            btn.addEventListener('click', async (e) => {
                const val = e.currentTarget.getAttribute('data-val');
                if (!val) return;

                try {
                    await navigator.clipboard.writeText(val);
                    const originalText = e.currentTarget.textContent;
                    e.currentTarget.textContent = 'Gekopieerd!';
                    e.currentTarget.classList.add('btn-copied');

                    this.showNotification('Gekopieerd naar klembord! Wordt over 30s automatisch gewist.', 'info');

                    if (this.clipboardTimeout) clearTimeout(this.clipboardTimeout);

                    // Automatische wissing na 30 seconden ter preventie van klembord-lekken
                    this.clipboardTimeout = setTimeout(async () => {
                        try {
                            const current = await navigator.clipboard.readText();
                            if (current === val) {
                                await navigator.clipboard.writeText('');
                                console.info('Klembord automatisch gezuiverd.');
                            }
                        } catch {
                            // Leesrechten klembord geweigerd door browser
                        }
                    }, CLIPBOARD_AUTO_CLEAR_MS);

                    setTimeout(() => {
                        e.currentTarget.textContent = originalText;
                        e.currentTarget.classList.remove('btn-copied');
                    }, 2000);
                } catch (err) {
                    this.showNotification('Fout bij kopiëren: ' + err.message, 'error');
                }
            });
        });

        // Mask/Reveal toggle
        container.querySelectorAll('.btn-reveal-toggle').forEach(btn => {
            btn.addEventListener('click', (e) => {
                const row = e.currentTarget.closest('.field-value-row');
                const valEl = row?.querySelector('.masked-value');
                if (!valEl) return;

                const isRevealed = valEl.getAttribute('data-revealed') === 'true';
                if (isRevealed) {
                    valEl.textContent = '••••••••••••';
                    valEl.setAttribute('data-revealed', 'false');
                    e.currentTarget.textContent = 'Toon';
                } else {
                    valEl.textContent = valEl.getAttribute('data-raw') || '';
                    valEl.setAttribute('data-revealed', 'true');
                    e.currentTarget.textContent = 'Verberg';
                }
            });
        });

        // Edit item knop
        container.querySelectorAll('.btn-edit-item').forEach(btn => {
            btn.addEventListener('click', (e) => {
                const type = e.currentTarget.getAttribute('data-type');
                const id = e.currentTarget.getAttribute('data-id');
                this.openEditItemModal(type, id);
            });
        });

        // View encrypted attachment scan knop
        container.querySelectorAll('.btn-view-attachment').forEach(btn => {
            btn.addEventListener('click', (e) => {
                const attachmentId = e.currentTarget.getAttribute('data-attachment-id');
                const itemId = e.currentTarget.getAttribute('data-item-id');
                const type = e.currentTarget.getAttribute('data-type');
                this.openAttachmentLightbox(attachmentId, itemId, type);
            });
        });

        // Verwijder item knop (inclusief cascading delete van versleutelde bijlagen)
        container.querySelectorAll('.btn-delete-item').forEach(btn => {
            btn.addEventListener('click', async (e) => {
                const type = e.currentTarget.getAttribute('data-type');
                const id = e.currentTarget.getAttribute('data-id');

                let hasAttachments = false;
                if (type !== 'preparedness' && this.vaultData.categories[type]) {
                    const target = this.vaultData.categories[type].find(item => item.id === id);
                    hasAttachments = Boolean(target && Array.isArray(target.attachments) && target.attachments.length > 0);
                }

                const confirmMsg = hasAttachments
                    ? 'Weet je zeker dat je dit item en alle gekoppelde versleutelde scans wilt verwijderen?'
                    : 'Weet je zeker dat je dit item wilt verwijderen?';
                if (!confirm(confirmMsg)) return;

                try {
                    if (type === 'preparedness') {
                        this.vaultData.preparedness = this.vaultData.preparedness.filter(item => item.id !== id);
                    } else if (this.vaultData.categories[type]) {
                        this.vaultData.categories[type] = this.vaultData.categories[type].filter(item => item.id !== id);
                        await deleteAttachmentsByItemId(id);
                    }

                    await this.persistCurrentVault();
                    this.renderCurrentTab();
                    this.showNotification('Item verwijderd.', 'info');
                } catch (err) {
                    this.showNotification('Fout bij verwijderen: ' + err.message, 'error');
                }
            });
        });
    }

    // --- Toevoegen & Bewerken Modal Logica ---

    resetAttachmentFormState() {
        this.existingAttachmentsDraft = [];
        this.removedAttachmentIds = [];
        this.pendingAttachments = [];
        this.isProcessingAttachment = false;

        const errorEl = document.getElementById('attachment-upload-error');
        if (errorEl) errorEl.textContent = '';

        const statusEl = document.getElementById('attachment-upload-status');
        if (statusEl) {
            statusEl.textContent = '';
            statusEl.classList.add('hidden');
        }

        const fileInput = document.getElementById('inp-item-attachments');
        if (fileInput) fileInput.value = '';
    }

    openAddItemModal() {
        const modal = document.getElementById('modal-add-item');
        if (!modal) return;

        this.editingItemContext = null;
        this.resetAttachmentFormState();

        const titleEl = document.getElementById('modal-add-title');
        if (titleEl) titleEl.textContent = 'Kluisitem Toevoegen';

        const selectType = document.getElementById('add-item-type');
        selectType.disabled = false;
        selectType.value = this.activeTab === 'preparedness' ? 'preparedness' : (this.activeTab || 'contacts');
        this.updateAddItemFields(selectType.value);

        selectType.onchange = (e) => {
            this.resetAttachmentFormState();
            this.updateAddItemFields(e.target.value);
        };
        modal.classList.remove('hidden');
    }

    openEditItemModal(type, id) {
        const modal = document.getElementById('modal-add-item');
        const list = this.vaultData?.categories?.[type];
        if (!modal || !Array.isArray(list)) return;

        const item = list.find((entry) => entry.id === id);
        if (!item) return;

        this.resetAttachmentFormState();
        this.editingItemContext = { type, id };
        this.existingAttachmentsDraft = Array.isArray(item.attachments)
            ? item.attachments.map((att) => ({ ...att }))
            : [];

        const titleEl = document.getElementById('modal-add-title');
        if (titleEl) titleEl.textContent = 'Kluisitem Bewerken';

        const selectType = document.getElementById('add-item-type');
        selectType.value = type;
        selectType.disabled = true;
        selectType.onchange = null;

        this.updateAddItemFields(type, item);
        modal.classList.remove('hidden');
    }

    closeAddItemModal() {
        this.editingItemContext = null;
        this.resetAttachmentFormState();
        const selectType = document.getElementById('add-item-type');
        if (selectType) selectType.disabled = false;
        document.getElementById('modal-add-item')?.classList.add('hidden');
        document.getElementById('form-add-item')?.reset();
    }

    updateAddItemFields(type, existingItem = null) {
        const container = document.getElementById('dynamic-add-fields');
        if (!container) return;
        container.innerHTML = '';

        if (type === 'contacts') {
            container.innerHTML = `
                <div class="form-group">
                    <label>Naam *</label>
                    <input type="text" id="inp-c-name" class="input-field" required placeholder="bijv. Huisarts of Partner">
                </div>
                <div class="form-group">
                    <label>Relatie / Type</label>
                    <input type="text" id="inp-c-rel" class="input-field" placeholder="bijv. ICE Partner, Buur, Zorg">
                </div>
                <div class="form-group">
                    <label>Telefoonnummer *</label>
                    <input type="tel" id="inp-c-phone" class="input-field" required placeholder="+31 6 ...">
                </div>
                <div class="form-group">
                    <label>Extra Notities</label>
                    <input type="text" id="inp-c-notes" class="input-field" placeholder="bijv. Heeft reservesleutel">
                </div>
            `;
            if (existingItem) {
                document.getElementById('inp-c-name').value = existingItem.name || '';
                document.getElementById('inp-c-rel').value = existingItem.relation || '';
                document.getElementById('inp-c-phone').value = existingItem.phone || '';
                document.getElementById('inp-c-notes').value = existingItem.notes || '';
            }
        } else if (type === 'policies') {
            container.innerHTML = `
                <div class="form-group">
                    <label>Verzekeraar / Instantie *</label>
                    <input type="text" id="inp-p-ins" class="input-field" required placeholder="bijv. Centraal Beheer">
                </div>
                <div class="form-group">
                    <label>Polissoort</label>
                    <input type="text" id="inp-p-type" class="input-field" placeholder="bijv. Opstal & Inboedel">
                </div>
                <div class="form-group">
                    <label>Polisnummer *</label>
                    <input type="text" id="inp-p-num" class="input-field font-mono" required placeholder="CB-001928-X">
                </div>
                <div class="form-group">
                    <label>Nood- / Alarmnummer</label>
                    <input type="tel" id="inp-p-phone" class="input-field" placeholder="0800-...">
                </div>
                <div class="form-group">
                    <label>Bijzonderheden</label>
                    <input type="text" id="inp-p-notes" class="input-field" placeholder="Eigen risico € 150,-">
                </div>
            `;
            if (existingItem) {
                document.getElementById('inp-p-ins').value = existingItem.insurer || '';
                document.getElementById('inp-p-type').value = existingItem.policyType || '';
                document.getElementById('inp-p-num').value = existingItem.policyNumber || '';
                document.getElementById('inp-p-phone').value = existingItem.phone || '';
                document.getElementById('inp-p-notes').value = existingItem.notes || '';
            }
        } else if (type === 'housing') {
            container.innerHTML = `
                <div class="form-group">
                    <label>Onderdeel / Titel *</label>
                    <input type="text" id="inp-h-title" class="input-field" required placeholder="bijv. Hoofdkraan water of Meterkast">
                </div>
                <div class="form-group">
                    <label>Exacte Locatie</label>
                    <input type="text" id="inp-h-loc" class="input-field" placeholder="Kruipruimte onder mat bij voordeur">
                </div>
                <div class="form-group">
                    <label>Instructie / Afsluitprocedure</label>
                    <input type="text" id="inp-h-action" class="input-field" placeholder="Kwartslag draaien met klok mee">
                </div>
                <div class="form-group">
                    <label>Wi-Fi SSID (Optioneel)</label>
                    <input type="text" id="inp-h-ssid" class="input-field" placeholder="Netwerknaam">
                </div>
                <div class="form-group">
                    <label>Wi-Fi / Router Wachtwoord (Optioneel)</label>
                    <input type="text" id="inp-h-pass" class="input-field font-mono" placeholder="Wachtwoord">
                </div>
                <div class="form-group">
                    <label>Extra Notities</label>
                    <input type="text" id="inp-h-notes" class="input-field" placeholder="Eventuele meterstanden of details">
                </div>
            `;
            if (existingItem) {
                document.getElementById('inp-h-title').value = existingItem.title || '';
                document.getElementById('inp-h-loc').value = existingItem.location || '';
                document.getElementById('inp-h-action').value = existingItem.actionNotes || '';
                document.getElementById('inp-h-ssid').value = existingItem.ssid || '';
                document.getElementById('inp-h-pass').value = existingItem.password || '';
                document.getElementById('inp-h-notes').value = existingItem.notes || '';
            }
        } else if (type === 'custom') {
            container.innerHTML = `
                <div class="form-group">
                    <label>Item Naam / Sleutel *</label>
                    <input type="text" id="inp-k-key" class="input-field" required placeholder="bijv. Kluiscombinatie berging">
                </div>
                <div class="form-group">
                    <label>Gevoelige Waarde / Code *</label>
                    <input type="text" id="inp-k-val" class="input-field font-mono" required placeholder="Waarde of pincode">
                </div>
                <div class="form-group">
                    <label>Notitie</label>
                    <input type="text" id="inp-k-notes" class="input-field" placeholder="Optionele context">
                </div>
            `;
            if (existingItem) {
                document.getElementById('inp-k-key').value = existingItem.key || '';
                document.getElementById('inp-k-val').value = existingItem.value || '';
                document.getElementById('inp-k-notes').value = existingItem.notes || '';
            }
        } else if (type === 'preparedness') {
            container.innerHTML = `
                <div class="form-group">
                    <label>Nooduitrusting Item *</label>
                    <input type="text" id="inp-g-title" class="input-field" required placeholder="bijv. Drinkwatervoorraad (12L)">
                </div>
                <div class="form-group">
                    <label>Categorie</label>
                    <input type="text" id="inp-g-cat" class="input-field" placeholder="Water & Voedsel / Energie / Medisch">
                </div>
                <div class="form-group">
                    <label>Controle Interval (dagen) *</label>
                    <input type="number" id="inp-g-interval" class="input-field" value="90" min="7" max="365" required>
                </div>
                <div class="form-group">
                    <label>Specificaties & Instructies</label>
                    <input type="text" id="inp-g-notes" class="input-field" placeholder="Houdbaarheid controleren, koel bewaren">
                </div>
            `;
        }

        const attSection = document.getElementById('item-attachments-section');
        if (attSection) {
            if (ATTACHMENT_SUPPORTED_TYPES.includes(type)) {
                attSection.classList.remove('hidden');
                this.renderAttachmentFormList();
            } else {
                attSection.classList.add('hidden');
            }
        }
    }

    async handleAttachmentFilesSelected(event) {
        const files = Array.from(event.target.files || []);
        if (files.length === 0) return;

        const errorEl = document.getElementById('attachment-upload-error');
        const statusEl = document.getElementById('attachment-upload-status');
        if (errorEl) errorEl.textContent = '';

        this.isProcessingAttachment = true;
        const errors = [];

        if (statusEl) {
            statusEl.textContent = 'Afbeelding verwerken en versleutelen...';
            statusEl.classList.remove('hidden');
        }

        try {
            for (const file of files) {
                try {
                    const prepared = await prepareCompressedAttachment(file);
                    // Guard against auto-lock occurring mid-compression
                    if (!this.isUnlocked()) return;
                    this.pendingAttachments.push(prepared);
                } catch (err) {
                    errors.push(err.message);
                }
            }
        } finally {
            this.isProcessingAttachment = false;
            event.target.value = '';
            if (statusEl) {
                statusEl.textContent = '';
                statusEl.classList.add('hidden');
            }
        }

        if (errors.length > 0 && errorEl) {
            errorEl.textContent = errors.join(' ');
        }

        this.renderAttachmentFormList();
    }

    renderAttachmentFormList() {
        const listEl = document.getElementById('attachment-form-list');
        if (!listEl) return;

        if (this.existingAttachmentsDraft.length === 0 && this.pendingAttachments.length === 0) {
            listEl.innerHTML = '';
            return;
        }

        const existingRows = this.existingAttachmentsDraft.map((att) => `
            <div class="attachment-form-row">
                <div class="attachment-form-info">
                    <span class="attachment-form-name">${this.escapeHTML(att.filename)}</span>
                    <span class="attachment-form-meta">${this.escapeHTML(formatFileSize(att.sizeBytes || 0))} &bull; Opgeslagen (versleuteld)</span>
                </div>
                <button type="button" class="btn-sm btn-danger-outline btn-remove-form-attachment" data-kind="existing" data-id="${this.escapeHTML(att.id)}">Verwijder</button>
            </div>
        `);

        const pendingRows = this.pendingAttachments.map((item) => `
            <div class="attachment-form-row">
                <div class="attachment-form-info">
                    <span class="attachment-form-name">${this.escapeHTML(item.metadata.filename)}</span>
                    <span class="attachment-form-meta">${this.escapeHTML(formatFileSize(item.metadata.sizeBytes))} &bull; <span class="attachment-badge-pending">Klaar om te versleutelen</span></span>
                </div>
                <button type="button" class="btn-sm btn-danger-outline btn-remove-form-attachment" data-kind="pending" data-id="${this.escapeHTML(item.metadata.id)}">Verwijder</button>
            </div>
        `);

        listEl.innerHTML = [...existingRows, ...pendingRows].join('');

        listEl.querySelectorAll('.btn-remove-form-attachment').forEach((btn) => {
            btn.addEventListener('click', (e) => {
                const kind = e.currentTarget.getAttribute('data-kind');
                const attId = e.currentTarget.getAttribute('data-id');
                if (kind === 'existing') {
                    this.existingAttachmentsDraft = this.existingAttachmentsDraft.filter((a) => a.id !== attId);
                    if (!this.removedAttachmentIds.includes(attId)) {
                        this.removedAttachmentIds.push(attId);
                    }
                } else {
                    this.pendingAttachments = this.pendingAttachments.filter((a) => a.metadata.id !== attId);
                }
                this.renderAttachmentFormList();
            });
        });
    }

    buildItemFieldsFromForm(type) {
        if (type === 'contacts') {
            return {
                name: document.getElementById('inp-c-name')?.value.trim(),
                relation: document.getElementById('inp-c-rel')?.value.trim() || 'Contact',
                phone: document.getElementById('inp-c-phone')?.value.trim(),
                notes: document.getElementById('inp-c-notes')?.value.trim() || ''
            };
        }
        if (type === 'policies') {
            return {
                insurer: document.getElementById('inp-p-ins')?.value.trim(),
                policyType: document.getElementById('inp-p-type')?.value.trim() || 'Polis',
                policyNumber: document.getElementById('inp-p-num')?.value.trim(),
                phone: document.getElementById('inp-p-phone')?.value.trim() || '',
                notes: document.getElementById('inp-p-notes')?.value.trim() || ''
            };
        }
        if (type === 'housing') {
            return {
                title: document.getElementById('inp-h-title')?.value.trim(),
                location: document.getElementById('inp-h-loc')?.value.trim() || '',
                actionNotes: document.getElementById('inp-h-action')?.value.trim() || '',
                ssid: document.getElementById('inp-h-ssid')?.value.trim() || '',
                password: document.getElementById('inp-h-pass')?.value.trim() || '',
                notes: document.getElementById('inp-h-notes')?.value.trim() || ''
            };
        }
        if (type === 'custom') {
            return {
                key: document.getElementById('inp-k-key')?.value.trim(),
                value: document.getElementById('inp-k-val')?.value.trim(),
                notes: document.getElementById('inp-k-notes')?.value.trim() || ''
            };
        }
        if (type === 'preparedness') {
            return {
                title: document.getElementById('inp-g-title')?.value.trim(),
                category: document.getElementById('inp-g-cat')?.value.trim() || 'Algemeen',
                intervalDays: parseInt(document.getElementById('inp-g-interval')?.value, 10) || 90,
                lastCheckedDate: new Date().toISOString().split('T')[0],
                notes: document.getElementById('inp-g-notes')?.value.trim() || ''
            };
        }
        return {};
    }

    async handleSaveNewItem(e) {
        e.preventDefault();

        if (this.isProcessingAttachment) {
            this.showNotification('Even geduld, de afbeelding wordt nog verwerkt...', 'info');
            return;
        }

        const isEditing = Boolean(this.editingItemContext);
        const type = isEditing
            ? this.editingItemContext.type
            : document.getElementById('add-item-type').value;
        const itemId = isEditing
            ? this.editingItemContext.id
            : 'item_' + Date.now();

        const supportsAttachments = ATTACHMENT_SUPPORTED_TYPES.includes(type);
        const hasPendingAttachments = supportsAttachments && this.pendingAttachments.length > 0;
        const newlyStoredIds = [];

        try {
            this.showLoading(
                hasPendingAttachments
                    ? 'Afbeelding verwerken en versleutelen...'
                    : 'Kluisitem veilig versleutelen en opslaan...'
            );

            const fields = this.buildItemFieldsFromForm(type);
            let finalAttachments = [];

            if (supportsAttachments) {
                const newlyStoredMeta = [];
                for (const prepared of this.pendingAttachments) {
                    const storedMeta = await encryptAndStoreAttachment(itemId, prepared, this.activeCryptoKey);
                    newlyStoredIds.push(storedMeta.id);
                    newlyStoredMeta.push(storedMeta);
                }

                for (const removedId of this.removedAttachmentIds) {
                    await deleteEncryptedAttachment(removedId);
                }

                finalAttachments = [...this.existingAttachmentsDraft, ...newlyStoredMeta];
            }

            if (type === 'preparedness') {
                this.vaultData.preparedness.push({ id: itemId, ...fields });
            } else if (isEditing) {
                const list = this.vaultData.categories[type] || [];
                const index = list.findIndex((entry) => entry.id === itemId);
                if (index === -1) {
                    throw new Error('Het te bewerken item kon niet worden gevonden.');
                }
                list[index] = { id: itemId, ...fields, attachments: finalAttachments };
            } else {
                this.vaultData.categories[type].push({ id: itemId, ...fields, attachments: finalAttachments });
            }

            await this.persistCurrentVault();
            this.closeAddItemModal();
            this.switchTab(type === 'preparedness' ? 'preparedness' : type);
            this.showNotification(
                isEditing ? 'Kluisitem bijgewerkt en versleuteld opgeslagen!' : 'Nieuw kluisitem veilig versleuteld en opgeslagen!',
                'success'
            );
        } catch (err) {
            // Roll back newly persisted attachment blobs if saving the vault failed
            for (const orphanId of newlyStoredIds) {
                try {
                    await deleteEncryptedAttachment(orphanId);
                } catch {
                    // Ignore cleanup error
                }
            }
            this.showNotification('Fout bij opslaan: ' + err.message, 'error');
        } finally {
            this.hideLoading();
        }
    }

    // --- Encrypted Scan Lightbox Viewer ---

    async openAttachmentLightbox(attachmentId, itemId, type) {
        if (!this.isUnlocked()) return;

        const item = this.vaultData?.categories?.[type]?.find((entry) => entry.id === itemId);
        const fallbackMeta = item?.attachments?.find((att) => att.id === attachmentId) || null;

        try {
            this.showLoading('Scan in geheugen ontsleutelen...');
            const { objectUrl, metadata } = await decryptAttachmentToObjectUrl(attachmentId, this.activeCryptoKey, fallbackMeta);

            // Safety guard if vault locked while decrypting
            if (!this.isUnlocked()) {
                URL.revokeObjectURL(objectUrl);
                return;
            }

            // Revoke any previous URL before assigning a new one
            if (this.activeLightboxObjectUrl) {
                URL.revokeObjectURL(this.activeLightboxObjectUrl);
            }
            this.activeLightboxObjectUrl = objectUrl;

            const modal = document.getElementById('modal-lightbox');
            const imgEl = document.getElementById('lightbox-image');
            const titleEl = document.getElementById('lightbox-filename');
            const metaEl = document.getElementById('lightbox-meta');
            if (!modal || !imgEl) {
                URL.revokeObjectURL(objectUrl);
                this.activeLightboxObjectUrl = null;
                return;
            }

            if (titleEl) titleEl.textContent = metadata.filename || 'Scan bekijken';
            if (metaEl) {
                const dimPart = metadata.width && metadata.height ? ` • ${metadata.width} × ${metadata.height} px` : '';
                metaEl.textContent = `${formatFileSize(metadata.sizeBytes || 0)}${dimPart}`;
            }

            this.lightboxZoom = 1;
            this.lightboxBaseWidth = 0;
            imgEl.classList.remove('is-zoomed');
            imgEl.style.width = '';
            imgEl.onload = () => {
                this.lightboxBaseWidth = imgEl.clientWidth || imgEl.naturalWidth || 0;
                this.applyLightboxZoom();
            };
            imgEl.src = objectUrl;

            modal.classList.remove('hidden');
            this.resetAutoLockTimer();
        } catch (err) {
            this.showNotification(err.message || 'Kan scan niet openen.', 'error');
        } finally {
            this.hideLoading();
        }
    }

    closeLightbox() {
        if (this.activeLightboxObjectUrl) {
            URL.revokeObjectURL(this.activeLightboxObjectUrl);
            this.activeLightboxObjectUrl = null;
        }

        const imgEl = document.getElementById('lightbox-image');
        if (imgEl) {
            imgEl.onload = null;
            imgEl.removeAttribute('src');
            imgEl.classList.remove('is-zoomed');
            imgEl.style.width = '';
        }

        this.lightboxZoom = 1;
        this.lightboxBaseWidth = 0;
        document.getElementById('modal-lightbox')?.classList.add('hidden');
    }

    adjustLightboxZoom(delta) {
        const nextZoom = Math.min(4, Math.max(1, Number((this.lightboxZoom + delta).toFixed(2))));
        this.lightboxZoom = nextZoom;
        this.applyLightboxZoom();
    }

    resetLightboxZoom() {
        this.lightboxZoom = 1;
        this.applyLightboxZoom();
    }

    toggleLightboxQuickZoom() {
        this.lightboxZoom = this.lightboxZoom > 1 ? 1 : 2;
        this.applyLightboxZoom();
    }

    applyLightboxZoom() {
        const imgEl = document.getElementById('lightbox-image');
        const resetBtn = document.getElementById('btn-zoom-reset');
        if (!imgEl) return;

        if (this.lightboxZoom <= 1) {
            imgEl.classList.remove('is-zoomed');
            imgEl.style.width = '';
            if (resetBtn) resetBtn.textContent = '100%';
        } else {
            const baseWidth = this.lightboxBaseWidth || imgEl.clientWidth || 320;
            imgEl.classList.add('is-zoomed');
            imgEl.style.width = `${Math.round(baseWidth * this.lightboxZoom)}px`;
            if (resetBtn) resetBtn.textContent = `${Math.round(this.lightboxZoom * 100)}%`;
        }
    }

    // --- Nood Toolkit Modal Logica ---

    openToolkitModal() {
        const modal = document.getElementById('modal-toolkit');
        if (!modal) return;

        this.renderEmergencyReference();
        modal.classList.remove('hidden');
    }

    closeToolkitModal() {
        this.toolkit.stopSOS();
        this.updateSOSUI(false);
        document.getElementById('modal-toolkit')?.classList.add('hidden');
    }

    async handleToggleSOS() {
        const btn = document.getElementById('btn-toggle-sos');
        if (this.toolkit.isSOSRunning) {
            this.toolkit.stopSOS();
            this.updateSOSUI(false);
        } else {
            this.updateSOSUI(true);
            await this.toolkit.startSOS();
            this.updateSOSUI(false);
        }
    }

    updateSOSUI(isRunning) {
        const btn = document.getElementById('btn-toggle-sos');
        const statusEl = document.getElementById('sos-status-label');
        if (!btn || !statusEl) return;

        if (isRunning) {
            btn.textContent = 'STOP SOS Baken';
            btn.classList.add('btn-sos-active');
            statusEl.textContent = 'SOS Morse Baken actief: Licht & 800Hz audiotoon worden uitgezonden (... --- ...)';
        } else {
            btn.textContent = 'START SOS Baken (... --- ...)';
            btn.classList.remove('btn-sos-active');
            statusEl.textContent = 'SOS Baken inactief. Tik op start om noodsignaal uit te zenden.';
        }
    }

    renderStrobeOverlay(active) {
        const overlay = document.getElementById('sos-strobe-overlay');
        if (!overlay) return;
        if (active) {
            overlay.classList.remove('hidden');
        } else {
            overlay.classList.add('hidden');
        }
    }

    renderEmergencyReference() {
        const container = document.getElementById('toolkit-reference-container');
        if (!container) return;

        // Laad uit LocalStorage indien gebruiker custom radiofrequenties heeft bewaard
        let reference = DEFAULT_EMERGENCY_REFERENCE;
        try {
            const saved = localStorage.getItem('noodkluis_emergency_reference');
            if (saved) reference = JSON.parse(saved);
        } catch {
            // fallback naar default
        }

        container.innerHTML = `
            <div class="ref-section">
                <h4>Landelijke Nood- & Storingsnummers</h4>
                <div class="ref-grid">
                    ${reference.emergencyNumbers.map(n => `
                        <div class="ref-card">
                            <div class="ref-title-row">
                                <strong>${this.escapeHTML(n.name)}</strong>
                                <a href="tel:${this.escapeHTML(n.number)}" class="badge badge-emergency">${this.escapeHTML(n.number)}</a>
                            </div>
                            <p class="ref-desc">${this.escapeHTML(n.desc)}</p>
                        </div>
                    `).join('')}
                </div>
            </div>
            <div class="ref-section">
                <h4>Regionale & Nationale Calamiteitenzenders (FM/DAB+)</h4>
                <div class="ref-grid">
                    ${reference.radioFrequencies.map(r => `
                        <div class="ref-card">
                            <div class="ref-title-row">
                                <strong>${this.escapeHTML(r.name)}</strong>
                                <span class="badge badge-warning">${this.escapeHTML(r.frequency)}</span>
                            </div>
                            <p class="ref-desc">${this.escapeHTML(r.note)}</p>
                        </div>
                    `).join('')}
                </div>
            </div>
        `;
    }

    // --- Backup & Restore ---

    async handleExportBackup() {
        try {
            this.showLoading('Versleutelde backup (inclusief bijlagen) voorbereiden...');
            const jsonText = await exportVaultBackupJSON();
            const blob = new Blob([jsonText], { type: 'application/json' });
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            const dateStr = new Date().toISOString().split('T')[0];
            a.href = url;
            a.download = `noodkluis-backup-${dateStr}.vault.json`;
            document.body.appendChild(a);
            a.click();
            document.body.removeChild(a);
            URL.revokeObjectURL(url);
            this.showNotification('Versleutelde backup gedownload (.vault.json)', 'success');
        } catch (err) {
            this.showNotification('Export mislukt: ' + err.message, 'error');
        } finally {
            this.hideLoading();
        }
    }

    async handleImportBackup(event) {
        const file = event.target.files?.[0];
        if (!file) return;

        if (!confirm('Let op: Het importeren van een backup overschrijft de huidige kluis op dit apparaat. Doorgaan?')) {
            event.target.value = '';
            return;
        }

        const reader = new FileReader();
        reader.onload = async (e) => {
            try {
                this.showLoading('Backup importeren en verifiëren...');
                const result = await importVaultBackupJSON(e.target.result);
                this.lockVault();
                await this.checkVaultStatus();
                const attInfo = result.attachmentCount > 0
                    ? ` (${result.attachmentCount} versleutelde bijlage${result.attachmentCount === 1 ? '' : 'n'})`
                    : '';
                this.showNotification(`Backup succesvol geïmporteerd${attInfo}! Voer de bijbehorende PIN/wachtwoord in om te ontgrendelen.`, 'success');
            } catch (err) {
                alert('Fout bij importeren backup: ' + err.message);
            } finally {
                this.hideLoading();
                event.target.value = '';
            }
        };
        reader.onerror = () => {
            this.hideLoading();
            event.target.value = '';
            alert('Fout bij het lezen van het backupbestand.');
        };
        reader.readAsText(file);
    }

    async handleFactoryReset() {
        if (!confirm('WAARSCHUWING: Hiermee wis je de gehele kluis van dit apparaat definitief. Heb je een .vault.json backup?')) {
            return;
        }
        if (!confirm('Typte je per ongeluk op annuleren? Bevestig nogmaals om de kluis echt volledig te wissen.')) {
            return;
        }

        try {
            await clearVaultDatabase();
            this.lockVault();
            await this.checkVaultStatus();
            this.showNotification('Kluis succesvol gewist. Je kunt nu een nieuwe kluis instellen.', 'info');
        } catch (err) {
            alert('Fout bij wissen: ' + err.message);
        }
    }

    // --- Helpers ---

    escapeHTML(str) {
        if (!str) return '';
        return String(str)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    }

    showNotification(msg, type = 'info') {
        const notif = document.getElementById('app-notification');
        if (!notif) return;

        notif.textContent = msg;
        notif.className = `notification notification-${type}`;
        notif.classList.remove('hidden');

        setTimeout(() => {
            notif.classList.add('hidden');
        }, 4000);
    }

    showLoading(text = 'Bezig met verwerken...') {
        const el = document.getElementById('loading-overlay');
        const textEl = document.getElementById('loading-text');
        if (textEl) textEl.textContent = text;
        el?.classList.remove('hidden');
    }

    hideLoading() {
        document.getElementById('loading-overlay')?.classList.add('hidden');
    }
}

// Start app bij DOM ready
document.addEventListener('DOMContentLoaded', () => {
    window.app = new AppController();
    window.app.init();
});

// Wachtwoord zichtbaarheid (oogje) & sterk wachtwoord generator
document.addEventListener('DOMContentLoaded', () => {
    document.querySelectorAll('.btn-toggle-password').forEach((btn) => {
        btn.addEventListener('click', () => {
            const target = document.getElementById(btn.dataset.target);
            if (!target) return;
            target.type = target.type === 'password' ? 'text' : 'password';
        });
    });

    const genBtn = document.getElementById('btn-generate-password');
    if (genBtn) {
        genBtn.addEventListener('click', () => {
            const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%&*?';
            const arr = new Uint32Array(16);
            crypto.getRandomValues(arr);
            const pwd = Array.from(arr, (x) => chars[x % chars.length]).join('');

            const p1 = document.getElementById('setup-passphrase');
            const p2 = document.getElementById('setup-passphrase-confirm');
            if (p1 && p2) {
                p1.value = pwd;
                p2.value = pwd;
                p1.type = 'text';
                p2.type = 'text';
            }
        });
    }
});
