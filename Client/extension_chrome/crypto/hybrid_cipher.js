// =============================================================================
// hybrid_cipher.js — Orchestration du chiffrement hybride AES + RSA
//
// Même logique qu'hybrid_cipher.py — combine AES et RSA :
//   1. Génère une clé AES aléatoire
//   2. Chiffre les données avec AES-256-CBC
//   3. Chiffre la clé AES avec RSA-OAEP
//   4. Retourne { encryptedKey, iv, ciphertext }
// =============================================================================

import AESHandler from './aes_handler.js';
import RSAHandler from './rsa_handler.js';

class HybridCipher {
  /**
   * Initialise HybridCipher.
   * Appeler loadPublicKey() avant d'utiliser encrypt().
   */
  constructor() {
    this._rsa = new RSAHandler();
    this._aes = null;
  }

  /**
   * Charge la clé publique RSA du serveur.
   *
   * @param {string} pem - Clé publique RSA au format PEM
   * @returns {Promise<void>}
   */
  async loadPublicKey(pem) {
    await this._rsa.loadPublicKeyFromPem(pem);
  }

  /**
   * Chiffre des données avec le schéma hybride AES + RSA.
   *
   * @param {ArrayBuffer|string} data - Données à chiffrer
   * @returns {Promise<{encryptedKey: ArrayBuffer, iv: ArrayBuffer, ciphertext: ArrayBuffer}>}
   * @throws {Error} Si le chiffrement échoue
   */
  async encrypt(data) {
    // Conversion string → ArrayBuffer si nécessaire
    let dataBuffer;
    if (typeof data === 'string') {
      dataBuffer = new TextEncoder().encode(data).buffer;
    } else {
      dataBuffer = data;
    }

    // Étape 1 : génération d'une clé AES aléatoire
    this._aes = new AESHandler();
    await this._aes.generateKey();

    // Étape 2 : chiffrement AES des données
    const { ciphertext, iv } = await this._aes.encrypt(dataBuffer);

    // Étape 3 : chiffrement RSA de la clé AES
    const rawAesKey = this._aes.getRawKey();
    const encryptedKey = await this._rsa.encryptKey(rawAesKey);

    return { encryptedKey, iv, ciphertext };
  }

  /**
   * Chiffre un objet JSON.
   * Raccourci pour les requêtes JSON les plus courantes.
   *
   * @param {object} data - Objet à sérialiser et chiffrer
   * @returns {Promise<object>} Paquet chiffré encodé en Base64
   */
  async encryptJson(data) {
    const jsonString = JSON.stringify(data);
    return await this.encrypt(jsonString);
  }
}

export default HybridCipher;