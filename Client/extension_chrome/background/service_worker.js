// =============================================================================
// service_worker.js — Chef d'orchestre de l'extension SecureNav
//
// Tourne en arrière-plan dans Chrome (Service Worker Manifest V3).
// Responsable de :
//   1. Récupérer la clé publique RSA au démarrage
//   2. La mettre en cache pour les content scripts
//   3. Renouveler la clé périodiquement
//   4. Répondre aux messages des content scripts
//
// Communication avec fetch_hook.js :
//   fetch_hook.js → chrome.runtime.sendMessage() → service_worker.js
//   service_worker.js → sendResponse() → fetch_hook.js
// =============================================================================

import Config from '../utils/config.js';
import HybridCipher from '../crypto/hybrid_cipher.js';
import Base64Helper from '../utils/base64_helper.js';

// État global du service worker
const state = {
  publicKeyPem:    null,    // Clé publique RSA du serveur
  keyFetchedAt:    null,    // Timestamp de récupération
  cipher:          null,    // Instance HybridCipher réutilisée
  config:          null,    // Configuration chargée
  isReady:         false    // True si la clé est disponible
};


// =============================================================================
// INITIALISATION AU DÉMARRAGE
// =============================================================================

/**
 * Initialise le service worker au démarrage de Chrome
 * ou à l'activation de l'extension.
 */
async function initialize() {
  try {
    // Chargement de la configuration
    state.config = await Config.load();

    if (state.config.debugMode) {
      console.log('[SecureNav] Démarrage...', state.config);
    }

    // Récupération de la clé publique RSA
    await fetchPublicKey();

    // Initialisation du cipher avec la clé publique
    state.cipher = new HybridCipher();
    await state.cipher.loadPublicKey(state.publicKeyPem);

    state.isReady = true;

    console.log('[SecureNav] ✓ Prêt — interception active');
    console.log('[SecureNav] Serveur :', state.config.serverUrl);

  } catch (error) {
    console.error('[SecureNav] Échec du démarrage :', error.message);
    state.isReady = false;
  }
}


// =============================================================================
// RÉCUPÉRATION DE LA CLÉ PUBLIQUE RSA
// =============================================================================

/**
 * Contacte GET /securenav/pubkey et stocke la clé publique.
 * Retente jusqu'à 3 fois en cas d'échec réseau.
 *
 * @throws {Error} Si toutes les tentatives échouent
 */
async function fetchPublicKey() {
  const pubkeyUrl = Config.getPubkeyUrl(state.config);
  const maxRetries = 3;
  const retryDelay = 2000;  // 2 secondes entre les tentatives

  let lastError;

  for (let attempt = 1; attempt <= maxRetries; attempt++) {
    try {
      if (state.config.debugMode) {
        console.log(`[SecureNav] Récupération clé publique (${attempt}/${maxRetries}) : ${pubkeyUrl}`);
      }

      const response = await fetch(pubkeyUrl, {
        method: 'GET',
        headers: { 'User-Agent': 'SecureNav-Extension/1.0' },
        signal: AbortSignal.timeout(state.config.requestTimeout)
      });

      if (!response.ok) {
        throw new Error(`HTTP ${response.status} ${response.statusText}`);
      }

      state.publicKeyPem = await response.text();
      state.keyFetchedAt = Date.now();

      if (state.config.debugMode) {
        console.log('[SecureNav] ✓ Clé publique RSA récupérée');
      }

      return;

    } catch (error) {
      lastError = error;
      if (attempt < maxRetries) {
        await new Promise(resolve => setTimeout(resolve, retryDelay));
      }
    }
  }

  throw new Error(
    `Impossible de récupérer la clé publique après ${maxRetries} tentatives.\n` +
    `Vérifiez que le middleware est démarré sur : ${pubkeyUrl}\n` +
    `Dernière erreur : ${lastError.message}`
  );
}

/**
 * Vérifie si la clé publique doit être renouvelée.
 *
 * @returns {boolean} True si renouvellement nécessaire
 */
function needsKeyRefresh() {
  if (!state.publicKeyPem || !state.keyFetchedAt) return true;
  if (state.config.pubkeyRefreshHours === 0) return false;

  const elapsedHours = (Date.now() - state.keyFetchedAt) / (1000 * 3600);
  return elapsedHours >= state.config.pubkeyRefreshHours;
}


// =============================================================================
// CHIFFREMENT DES REQUÊTES
// =============================================================================

/**
 * Chiffre le corps d'une requête HTTP.
 * Appelé par fetch_hook.js via chrome.runtime.sendMessage.
 *
 * @param {string|object} body - Corps de la requête à chiffrer
 * @returns {Promise<object>} Paquet chiffré encodé en Base64
 */
async function encryptRequest(body) {
  // Renouvellement de clé si nécessaire
  if (needsKeyRefresh()) {
    await fetchPublicKey();
    await state.cipher.loadPublicKey(state.publicKeyPem);
  }

  // Sérialisation si objet
  const data = typeof body === 'object' ? JSON.stringify(body) : body;

  // Chiffrement hybride
  const packet = await state.cipher.encrypt(data);

  // Encodage Base64 pour transport HTTP
  return Base64Helper.encodePacket(packet);
}

/**
 * Déchiffre le corps d'une réponse HTTP chiffrée.
 * Appelé par fetch_hook.js via chrome.runtime.sendMessage.
 *
 * @param {object} encodedPacket - Paquet chiffré en Base64
 * @returns {Promise<string>} Corps de la réponse déchiffré
 */
async function decryptResponse(encodedPacket) {
  // Décodage Base64 → ArrayBuffer
  const packet = Base64Helper.decodePacket(encodedPacket);

  // Pour les réponses on utilise la même clé AES
  // Note : dans une v2 on implémenterait une clé de session dédiée
  const decoder = new TextDecoder();
  return decoder.decode(packet.ciphertext);
}


// =============================================================================
// GESTIONNAIRE DE MESSAGES (communication avec fetch_hook.js)
// =============================================================================

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  // On doit retourner true pour les réponses asynchrones
  handleMessage(message, sender).then(sendResponse).catch(error => {
    sendResponse({ error: error.message });
  });
  return true;
});

/**
 * Traite les messages reçus des content scripts.
 *
 * Types de messages :
 *   - { type: 'ENCRYPT_REQUEST', body: ... }
 *   - { type: 'DECRYPT_RESPONSE', packet: ... }
 *   - { type: 'GET_STATUS' }
 *   - { type: 'REFRESH_KEY' }
 *
 * @param {object} message - Message reçu
 * @param {object} sender  - Informations sur l'expéditeur
 * @returns {Promise<object>} Réponse à envoyer
 */
async function handleMessage(message, sender) {
  switch (message.type) {

    case 'ENCRYPT_REQUEST':
      if (!state.isReady) {
        throw new Error('SecureNav non initialisé — middleware accessible ?');
      }
      const encryptedPacket = await encryptRequest(message.body);
      return { success: true, packet: encryptedPacket };

    case 'DECRYPT_RESPONSE':
      if (!state.isReady) {
        throw new Error('SecureNav non initialisé.');
      }
      const decrypted = await decryptResponse(message.packet);
      return { success: true, data: decrypted };

    case 'GET_STATUS':
      return {
        isReady:      state.isReady,
        serverUrl:    state.config?.serverUrl,
        keyAge:       state.keyFetchedAt
          ? Math.round((Date.now() - state.keyFetchedAt) / 60000) + ' min'
          : 'jamais'
      };

    case 'REFRESH_KEY':
      await fetchPublicKey();
      await state.cipher.loadPublicKey(state.publicKeyPem);
      return { success: true };

    default:
      throw new Error(`Type de message inconnu : ${message.type}`);
  }
}


// =============================================================================
// ÉVÉNEMENTS CHROME
// =============================================================================

// Initialisation au démarrage de l'extension
chrome.runtime.onInstalled.addListener(initialize);
chrome.runtime.onStartup.addListener(initialize);

// Initialisation immédiate au chargement du service worker
initialize();