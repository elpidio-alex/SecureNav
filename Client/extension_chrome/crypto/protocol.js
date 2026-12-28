// Protocole SecureNav v2, côté navigateur (Web Crypto).
// Format des trames : voir Server/shared_crypto/protocol.py, son jumeau.
(() => {
  'use strict';

  const VERSION = 2;
  const HEADER_SIZE = 22; // "SNV2" + kid (8) + horodatage (8) + longueur (2)
  const IV_SIZE = 12;
  const REQUEST_MAGIC = new TextEncoder().encode('SNV2');
  const RESPONSE_MAGIC = new TextEncoder().encode('SNR2');
  const { subtle } = globalThis.crypto;

  const toHex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  const fromHex = (hex) => Uint8Array.from(hex.match(/../g) ?? [], (pair) => parseInt(pair, 16));
  const fromBase64 = (text) => Uint8Array.from(atob(text), (char) => char.charCodeAt(0));
  const sha256 = async (bytes) => new Uint8Array(await subtle.digest('SHA-256', bytes));

  function concat(...parts) {
    const result = new Uint8Array(parts.reduce((size, part) => size + part.length, 0));
    let offset = 0;
    for (const part of parts) {
      result.set(part, offset);
      offset += part.length;
    }
    return result;
  }

  function deriveKey(material, label, usage) {
    return subtle.deriveKey(
      {
        name: 'HKDF',
        hash: 'SHA-256',
        salt: new Uint8Array(0),
        info: new TextEncoder().encode(`SecureNav v2 ${label}`)
      },
      material,
      { name: 'AES-GCM', length: 256 },
      false,
      [usage]
    );
  }

  function packPayload(meta, body) {
    const encoded = new TextEncoder().encode(JSON.stringify(meta));
    const size = new Uint8Array(4);
    new DataView(size.buffer).setUint32(0, encoded.length);
    return concat(size, encoded, body);
  }

  function unpackPayload(payload) {
    const size = new DataView(payload.buffer, payload.byteOffset).getUint32(0);
    if (4 + size > payload.length) throw new Error('invalid_payload');
    return {
      meta: JSON.parse(new TextDecoder().decode(payload.subarray(4, 4 + size))),
      body: payload.slice(4 + size)
    };
  }

  function importPublicKey(spki) {
    return subtle.importKey('spki', spki, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt']);
  }

  /** Chiffre une requête. `responseKey` est la seule clé qui ouvrira sa réponse. */
  async function sealRequest(publicKey, kid, timestampMs, meta, body) {
    const secret = crypto.getRandomValues(new Uint8Array(32));
    const material = await subtle.importKey('raw', secret, 'HKDF', false, ['deriveKey']);
    const [requestKey, responseKey, encrypted] = await Promise.all([
      deriveKey(material, 'request', 'encrypt'),
      deriveKey(material, 'response', 'decrypt'),
      subtle.encrypt({ name: 'RSA-OAEP' }, publicKey, secret)
    ]);
    secret.fill(0);

    const header = new Uint8Array(HEADER_SIZE);
    const view = new DataView(header.buffer);
    header.set(REQUEST_MAGIC, 0);
    header.set(fromHex(kid), 4);
    view.setBigUint64(12, BigInt(Math.round(timestampMs)));
    view.setUint16(20, encrypted.byteLength);

    const additionalData = concat(header, new Uint8Array(encrypted));
    const iv = crypto.getRandomValues(new Uint8Array(IV_SIZE));
    const sealed = await subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData }, requestKey, packPayload(meta, body)
    );
    return { frame: concat(additionalData, iv, new Uint8Array(sealed)), responseKey };
  }

  /** Déchiffre une réponse, ou lève une erreur si elle n'est pas authentique. */
  async function openResponse(responseKey, frame) {
    if (frame.length < 32 || RESPONSE_MAGIC.some((byte, i) => frame[i] !== byte)) {
      throw new Error('malformed_frame');
    }
    const payload = await subtle.decrypt(
      { name: 'AES-GCM', iv: frame.subarray(4, 16), additionalData: RESPONSE_MAGIC },
      responseKey,
      frame.subarray(16)
    );
    return unpackPayload(new Uint8Array(payload));
  }

  globalThis.SecureNavProtocol = Object.freeze({
    VERSION, toHex, fromBase64, sha256, importPublicKey, sealRequest, openResponse
  });
})();
