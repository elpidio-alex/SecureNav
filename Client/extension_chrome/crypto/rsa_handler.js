// =============================================================================
// rsa_handler.js — Chiffrement RSA-OAEP via Web Crypto API
//
// Gère le chiffrement de la clé AES avec la clé publique RSA du serveur.
// Même logique qu'rsa_handler.py mais en JavaScript natif.
//
// Web Crypto API supporte RSA-OAEP nativement dans tous les navigateurs.
// =============================================================================

class RSAHandler {
  /**
   * Initialise RSAHandler sans clé.
   * Appeler loadPublicKeyFromPem() pour charger la clé du serveur.
   */
  constructor() {
    this._publicKey  = null;  // CryptoKey — clé publique RSA du serveur
    this._privateKey = null;  // CryptoKey — clé privée (si générée localement)
  }

  /**
   * Charge une clé publique RSA depuis son format PEM.
   * Appelé après GET /securenav/pubkey.
   *
   * @param {string} pem - Clé publique RSA au format PEM
   * @returns {Promise<void>}
   * @throws {Error} Si le chargement échoue
   */
  async loadPublicKeyFromPem(pem) {
    // Extraction du contenu Base64 entre les marqueurs PEM
    const pemContent = pem
      .replace(/-----BEGIN PUBLIC KEY-----/, '')
      .replace(/-----END PUBLIC KEY-----/, '')
      .replace(/\s/g, '');

    // Décodage Base64 → ArrayBuffer
    const derBuffer = this._base64ToArrayBuffer(pemContent);

    // Import de la clé via Web Crypto API
    this._publicKey = await self.crypto.subtle.importKey(
      "spki",                   // Format SubjectPublicKeyInfo (standard PEM)
      derBuffer,
      {
        name: "RSA-OAEP",
        hash: "SHA-256"         // Même hash que côté Python
      },
      false,                    // non extractable
      ["encrypt"]               // usage : chiffrement uniquement
    );
  }

  /**
   * Chiffre une clé AES avec la clé publique RSA du serveur.
   * Même algorithme OAEP-SHA256 que côté Python.
   *
   * @param {ArrayBuffer} aesKey - Clé AES de 32 octets à chiffrer
   * @returns {Promise<ArrayBuffer>} Clé AES chiffrée
   * @throws {Error} Si la clé publique est absente ou le chiffrement échoue
   */
  async encryptKey(aesKey) {
    if (!this._publicKey) {
      throw new Error(
        "Clé publique RSA absente. " +
        "Appeler loadPublicKeyFromPem() d'abord."
      );
    }

    return await self.crypto.subtle.encrypt(
      {
        name: "RSA-OAEP"
        // Pas de label — cohérent avec le Python (label=None)
      },
      this._publicKey,
      aesKey
    );
  }

  /**
   * Convertit une chaîne Base64 en ArrayBuffer.
   * Méthode privée utilitaire.
   *
   * @param {string} base64 - Chaîne Base64
   * @returns {ArrayBuffer}
   */
  _base64ToArrayBuffer(base64) {
    const binary = atob(base64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes.buffer;
  }
}

export default RSAHandler;