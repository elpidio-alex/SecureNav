// =============================================================================
// base64_helper.js — Encodage Base64 URL-safe pour transport HTTP
//
// Même logique que base64_helper.py côté Python —
// convertit les ArrayBuffer (données binaires) en strings
// sûres pour transport HTTP.
// =============================================================================

class Base64Helper {
  /**
   * Encode un ArrayBuffer en chaîne Base64 URL-safe.
   *
   * @param {ArrayBuffer} buffer - Données binaires à encoder
   * @returns {string} Chaîne Base64 URL-safe
   */
  static encode(buffer) {
    const bytes = new Uint8Array(buffer);
    let binary = '';
    for (let i = 0; i < bytes.byteLength; i++) {
      binary += String.fromCharCode(bytes[i]);
    }
    // Conversion en Base64 puis remplacement des caractères non URL-safe
    return btoa(binary)
      .replace(/\+/g, '-')
      .replace(/\//g, '_')
      .replace(/=/g, '');
  }

  /**
   * Décode une chaîne Base64 URL-safe en ArrayBuffer.
   *
   * @param {string} str - Chaîne Base64 URL-safe
   * @returns {ArrayBuffer} Données binaires décodées
   */
  static decode(str) {
    // Restauration des caractères Base64 standard
    let base64 = str
      .replace(/-/g, '+')
      .replace(/_/g, '/');

    // Ré-ajout du padding si nécessaire
    while (base64.length % 4 !== 0) {
      base64 += '=';
    }

    const binary = atob(base64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes.buffer;
  }

  /**
   * Encode tous les champs d'un paquet HybridCipher en Base64.
   *
   * @param {object} packet - { encryptedKey, iv, ciphertext } en ArrayBuffer
   * @returns {object} Même structure avec valeurs en string Base64
   */
  static encodePacket(packet) {
    return {
      encrypted_key: Base64Helper.encode(packet.encryptedKey),
      iv:            Base64Helper.encode(packet.iv),
      ciphertext:    Base64Helper.encode(packet.ciphertext)
    };
  }

  /**
   * Décode tous les champs Base64 d'un paquet reçu en ArrayBuffer.
   *
   * @param {object} packet - { encrypted_key, iv, ciphertext } en string Base64
   * @returns {object} Même structure avec valeurs en ArrayBuffer
   */
  static decodePacket(packet) {
    return {
      encryptedKey: Base64Helper.decode(packet.encrypted_key),
      iv:           Base64Helper.decode(packet.iv),
      ciphertext:   Base64Helper.decode(packet.ciphertext)
    };
  }
}

export default Base64Helper;