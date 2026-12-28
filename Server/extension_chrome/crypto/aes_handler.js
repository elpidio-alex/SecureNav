// =============================================================================
// aes_handler.js — Chiffrement AES-256-CBC via Web Crypto API
//
// Même logique qu'aes_handler.py mais utilise l'API native du navigateur
// (self.crypto.subtle) au lieu de la bibliothèque Python cryptography.
//
// Web Crypto API est intégrée dans tous les navigateurs modernes —
// pas de dépendance externe nécessaire.
// =============================================================================

class AESHandler {
  /**
   * Initialise AESHandler.
   * La clé n'est pas générée ici — utiliser generateKey() ou importKey().
   */
  constructor() {
    this._key = null;       // CryptoKey — clé AES
    this._rawKey = null;    // ArrayBuffer — clé brute pour export RSA
  }

  /**
   * Génère une nouvelle clé AES-256 aléatoire.
   * Utilise self.crypto.subtle — cryptographiquement sûr.
   *
   * @returns {Promise<void>}
   */
  async generateKey() {
    this._key = await self.crypto.subtle.generateKey(
      {
        name:   "AES-CBC",
        length: 256           // 256 bits = AES-256
      },
      true,                   // extractable = true pour pouvoir l'exporter
      ["encrypt", "decrypt"]
    );

    // Export de la clé brute pour pouvoir la chiffrer via RSA
    this._rawKey = await self.crypto.subtle.exportKey("raw", this._key);
  }

  /**
   * Importe une clé AES brute (reçue après déchiffrement RSA).
   *
   * @param {ArrayBuffer} rawKey - Clé AES de 32 octets
   * @returns {Promise<void>}
   */
  async importKey(rawKey) {
    this._rawKey = rawKey;
    this._key = await self.crypto.subtle.importKey(
      "raw",
      rawKey,
      { name: "AES-CBC" },
      false,                  // pas besoin d'extraire cette clé
      ["encrypt", "decrypt"]
    );
  }

  /**
   * Retourne la clé AES brute pour chiffrement RSA.
   *
   * @returns {ArrayBuffer} Clé AES de 32 octets
   * @throws {Error} Si aucune clé n'est générée
   */
  getRawKey() {
    if (!this._rawKey) {
      throw new Error("Aucune clé AES disponible. Appeler generateKey() d'abord.");
    }
    return this._rawKey;
  }

  /**
   * Chiffre des données en AES-256-CBC.
   *
   * @param {ArrayBuffer} data - Données à chiffrer
   * @returns {Promise<{ciphertext: ArrayBuffer, iv: ArrayBuffer}>}
   * @throws {Error} Si le chiffrement échoue
   */
  async encrypt(data) {
    if (!this._key) {
      throw new Error("Clé AES non initialisée.");
    }

    // Génération d'un IV aléatoire de 16 octets
    const iv = self.crypto.getRandomValues(new Uint8Array(16));

    const ciphertext = await self.crypto.subtle.encrypt(
      {
        name: "AES-CBC",
        iv:   iv
      },
      this._key,
      data
    );

    return { ciphertext, iv: iv.buffer };
  }

  /**
   * Déchiffre des données AES-256-CBC.
   *
   * @param {ArrayBuffer} ciphertext - Données chiffrées
   * @param {ArrayBuffer} iv         - Vecteur d'initialisation
   * @returns {Promise<ArrayBuffer>} Données déchiffrées
   * @throws {Error} Si le déchiffrement échoue
   */
  async decrypt(ciphertext, iv) {
    if (!this._key) {
      throw new Error("Clé AES non initialisée.");
    }

    return await self.crypto.subtle.decrypt(
      {
        name: "AES-CBC",
        iv:   iv
      },
      this._key,
      ciphertext
    );
  }
}

export default AESHandler;