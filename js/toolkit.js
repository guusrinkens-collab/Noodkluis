/**
 * Offline Nood- & Huishoudkluis - Nood-Toolkit Module (Onbeveiligd & Direct Toegankelijk)
 * 
 * Bevat:
 * - SOS Baken Generator (Morse '... --- ...')
 *   - Hardware camerazaklamp via navigator.mediaDevices.getUserMedia (torch: true)
 *   - Automatische visuele fallback: Schermstroboscoop (wit/zwart contrast)
 *   - Synchrone 800Hz audiotoon via native Web Audio API (OscillatorNode)
 * - Statische & Bewerkbare Offline Noodkaart (Radiofrequenties & Noodnummers)
 */

export class EmergencyToolkit {
    constructor(callbacks = {}) {
        this.callbacks = callbacks; // onStrobeStateChange(active: boolean)
        this.audioCtx = null;
        this.oscillator = null;
        this.gainNode = null;
        this.mediaStream = null;
        this.videoTrack = null;
        this.hasTorchCapability = false;
        this.isSOSRunning = false;
        this.sosAbortController = null;

        // Morse timings (in milliseconden):
        // Kort (dit): 200ms
        // Lang (dah): 600ms (3 * dit)
        // Element pauze: 200ms
        // Letter pauze: 600ms
        // Woord/SOS herhaalpauze: 1400ms
        this.timing = {
            dot: 180,
            dash: 540,
            symbolPause: 180,
            letterPause: 540,
            wordPause: 1400
        };
    }

    /**
     * Initialiseert Web Audio Context bij gebruikersinteractie.
     */
    initAudio() {
        if (!this.audioCtx) {
            const AudioContextClass = window.AudioContext || window.webkitAudioContext;
            if (AudioContextClass) {
                this.audioCtx = new AudioContextClass();
            }
        }
        if (this.audioCtx && this.audioCtx.state === 'suspended') {
            this.audioCtx.resume();
        }
    }

    /**
     * Probeert hardware camerazaklamp (torch) te activeren indien ondersteund.
     * Faalt gracieus zonder uitzonderingen te werpen.
     */
    async initHardwareTorch() {
        if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
            this.hasTorchCapability = false;
            return false;
        }

        try {
            const stream = await navigator.mediaDevices.getUserMedia({
                video: {
                    facingMode: { ideal: 'environment' }
                }
            });

            const track = stream.getVideoTracks()[0];
            if (!track) {
                this.hasTorchCapability = false;
                return false;
            }

            const capabilities = track.getCapabilities ? track.getCapabilities() : {};
            if (capabilities.torch) {
                this.mediaStream = stream;
                this.videoTrack = track;
                this.hasTorchCapability = true;
                return true;
            } else {
                // Sluit onnodige camerastream als er geen torch is
                track.stop();
                this.hasTorchCapability = false;
                return false;
            }
        } catch (err) {
            console.warn('Zaklamp hardware niet beschikbaar of geweigerd:', err.message);
            this.hasTorchCapability = false;
            return false;
        }
    }

    /**
     * Schakelt de hardware zaklamp in of uit.
     * @param {boolean} on 
     */
    async setHardwareTorch(on) {
        if (this.videoTrack && this.hasTorchCapability) {
            try {
                await this.videoTrack.applyConstraints({
                    advanced: [{ torch: on }]
                });
            } catch (err) {
                console.warn('Fout bij aanpassen zaklampstatus:', err);
            }
        }
    }

    /**
     * Speelt een 800Hz audiotoon gedurende een specifieke tijdsduur.
     * @param {number} durationMs 
     * @returns {Promise<void>}
     */
    playTone(durationMs) {
        return new Promise((resolve) => {
            if (!this.audioCtx) {
                setTimeout(resolve, durationMs);
                return;
            }

            try {
                const osc = this.audioCtx.createOscillator();
                const gain = this.audioCtx.createGain();

                osc.type = 'sine';
                osc.frequency.setValueAtTime(800, this.audioCtx.currentTime); // 800Hz acute noodtoon

                // Klik/pop vermijden door micro fade-in/out
                gain.gain.setValueAtTime(0, this.audioCtx.currentTime);
                gain.gain.linearRampToValueAtTime(0.35, this.audioCtx.currentTime + 0.01);
                gain.gain.setValueAtTime(0.35, this.audioCtx.currentTime + (durationMs / 1000) - 0.01);
                gain.gain.linearRampToValueAtTime(0, this.audioCtx.currentTime + (durationMs / 1000));

                osc.connect(gain);
                gain.connect(this.audioCtx.destination);

                osc.start();
                osc.stop(this.audioCtx.currentTime + (durationMs / 1000));

                setTimeout(resolve, durationMs);
            } catch (err) {
                setTimeout(resolve, durationMs);
            }
        });
    }

    /**
     * Geeft een signaalpuls (licht + geluid) gelijktijdig weer.
     * @param {number} durationMs 
     * @param {AbortSignal} signal 
     */
    async pulse(durationMs, signal) {
        if (signal.aborted) return;

        // Activeer licht
        if (this.hasTorchCapability) {
            await this.setHardwareTorch(true);
        }
        if (this.callbacks.onStrobeStateChange) {
            this.callbacks.onStrobeStateChange(true);
        }

        // Activeer synchroon geluid
        await this.playTone(durationMs);

        // Deactiveer licht
        if (this.hasTorchCapability) {
            await this.setHardwareTorch(false);
        }
        if (this.callbacks.onStrobeStateChange) {
            this.callbacks.onStrobeStateChange(false);
        }
    }

    /**
     * Wacht een opgegeven duur tenzij geannuleerd.
     * @param {number} ms 
     * @param {AbortSignal} signal 
     */
    sleep(ms, signal) {
        return new Promise((resolve) => {
            if (signal.aborted) return resolve();
            const timer = setTimeout(resolve, ms);
            signal.addEventListener('abort', () => {
                clearTimeout(timer);
                resolve();
            }, { once: true });
        });
    }

    /**
     * Start de doorlopende SOS cyclus (... --- ...).
     */
    async startSOS() {
        if (this.isSOSRunning) return;
        this.isSOSRunning = true;
        this.sosAbortController = new AbortController();
        const signal = this.sosAbortController.signal;

        this.initAudio();
        await this.initHardwareTorch();

        // Morse SOS definitie:
        // S: [dit, dit, dit]
        // O: [dah, dah, dah]
        // S: [dit, dit, dit]
        const pattern = [
            // S (... )
            { type: 'dot' }, { type: 'dot' }, { type: 'dot' },
            // Pauze tussen letters
            { type: 'letterPause' },
            // O (---)
            { type: 'dash' }, { type: 'dash' }, { type: 'dash' },
            // Pauze tussen letters
            { type: 'letterPause' },
            // S (...)
            { type: 'dot' }, { type: 'dot' }, { type: 'dot' },
            // Pauze tussen herhalingen
            { type: 'wordPause' }
        ];

        try {
            while (!signal.aborted) {
                for (let i = 0; i < pattern.length; i++) {
                    if (signal.aborted) break;
                    const step = pattern[i];

                    if (step.type === 'dot') {
                        await this.pulse(this.timing.dot, signal);
                        await this.sleep(this.timing.symbolPause, signal);
                    } else if (step.type === 'dash') {
                        await this.pulse(this.timing.dash, signal);
                        await this.sleep(this.timing.symbolPause, signal);
                    } else if (step.type === 'letterPause') {
                        await this.sleep(this.timing.letterPause, signal);
                    } else if (step.type === 'wordPause') {
                        await this.sleep(this.timing.wordPause, signal);
                    }
                }
            }
        } finally {
            this.cleanup();
        }
    }

    /**
     * Stopt de actieve SOS uitzending direct en ruimt hardware streams op.
     */
    stopSOS() {
        if (!this.isSOSRunning) return;
        if (this.sosAbortController) {
            this.sosAbortController.abort();
        }
        this.cleanup();
    }

    /**
     * Ruimt camerastreams, audio en visuele overlays direct op.
     */
    cleanup() {
        this.isSOSRunning = false;
        if (this.hasTorchCapability && this.videoTrack) {
            this.setHardwareTorch(false);
            this.videoTrack.stop();
            this.videoTrack = null;
            this.mediaStream = null;
        }
        if (this.callbacks.onStrobeStateChange) {
            this.callbacks.onStrobeStateChange(false);
        }
    }
}

/**
 * Standaard Noodkaart gegevens (Offline radiozenders en landelijke alarmnummers).
 */
export const DEFAULT_EMERGENCY_REFERENCE = {
    emergencyNumbers: [
        { name: 'Algemeen Alarmnummer', number: '112', desc: 'Directe levensbedreigende situaties, brandweer, ambulance, politie' },
        { name: 'Politie (Geen spoed)', number: '0900-8844', desc: 'Wel politie, geen spoed' },
        { name: 'Nationaal Storingsnummer Gas & Stroom', number: '0800-9009', desc: 'Gaslucht, stroomuitval of netwerkstoringen' },
        { name: 'Huisartsenpost (Centraal/Regio)', number: 'Raadpleeg lokale huisartsenpost', desc: 'Buiten kantooruren voor acute medische hulp' }
    ],
    radioFrequencies: [
        { name: 'NPO Radio 2 (Calamiteitenzender)', frequency: 'Landelijke FM / DAB+ (bijv. 92.6 / 88.0 MHz)', note: 'Officiële rijkscalamiteitenzender bij rampen' },
        { name: 'Regionale Noodzender L1 Radio', frequency: 'FM 95.3 / 100.3 MHz (Limburg)', note: 'Officiële rampenzender Provincie Limburg' },
        { name: 'Regionale Noodzender Omroep Brabant', frequency: 'FM 87.6 / 91.9 / 95.8 MHz', note: 'Officiële rampenzender Provincie Noord-Brabant' },
        { name: 'Regionale Noodzender RTV Rijnmond', frequency: 'FM 93.4 MHz', note: 'Officiële rampenzender Rotterdam-Rijnmond' }
    ]
};
