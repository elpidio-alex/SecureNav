// =============================================================================
// fetch_hook.js — Interception de fetch() et XMLHttpRequest
//
// Ce script est injecté dans TOUTES les pages web visitées
// (défini dans manifest.json content_scripts).
//
// Il remplace les fonctions fetch() et XMLHttpRequest natives
// par des versions qui chiffrent automatiquement les corps des
// requêtes avant envoi et déchiffrent les réponses à la réception.
//
// Le chiffrement réel est délégué au service_worker.js via
// chrome.runtime.sendMessage() pour garder la logique crypto
// centralisée dans le background.
//
// Requêtes NON interceptées (pour ne pas casser le navigateur) :
//   - Requêtes vers les endpoints SecureNav (/securenav/*)
//   - Requêtes sans corps (GET sans body)
//   - Ressources statiques (.js, .css, .png, .jpg...)
// =============================================================================

(function() {
  'use strict';

  // Extensions de fichiers statiques à ne pas chiffrer
  const STATIC_EXTENSIONS = [
    '.js', '.css', '.png', '.jpg', '.jpeg',
    '.gif', '.svg', '.ico', '.woff', '.woff2', '.ttf'
  ];

  // Préfixes d'URL à ne pas intercepter
  const EXCLUDED_PREFIXES = ['/securenav/'];


  // ===========================================================================
  // UTILITAIRES
  // ===========================================================================

  /**
   * Vérifie si une URL doit être interceptée.
   *
   * @param {string} url - URL à vérifier
   * @returns {boolean} True si l'URL doit être chiffrée
   */
  function shouldIntercept(url) {
    try {
      const urlObj = new URL(url, window.location.href);
      const path = urlObj.pathname;

      // Exclusion des endpoints SecureNav
      if (EXCLUDED_PREFIXES.some(prefix => path.startsWith(prefix))) {
        return false;
      }

      // Exclusion des ressources statiques
      if (STATIC_EXTENSIONS.some(ext => path.endsWith(ext))) {
        return false;
      }

      return true;
    } catch {
      return false;
    }
  }

  /**
   * Envoie un message au service worker et attend la réponse.
   *
   * @param {object} message - Message à envoyer
   * @returns {Promise<object>} Réponse du service worker
   */
  function sendToServiceWorker(message) {
  return new Promise((resolve, reject) => {
    const messageId = Math.random().toString(36).substring(2);

    const handler = (event) => {
      if (event.source !== window) return;
      if (event.data?.type !== 'SECURENAV_RESPONSE') return;
      if (event.data?.messageId !== messageId) return;

      window.removeEventListener('message', handler);

      if (event.data.error) {
        reject(new Error(event.data.error));
      } else {
        resolve(event.data.response);
      }
    };

    window.addEventListener('message', handler);

    // Envoi vers bridge.js via postMessage
    window.postMessage({
      type: `SECURENAV_${message.type}`,
      payload: message,
      messageId
    }, '*');

    // Timeout de 5 secondes
    setTimeout(() => {
      window.removeEventListener('message', handler);
      reject(new Error('Timeout — service worker ne répond pas'));
    }, 5000);
  });
}


  /**
   * Lit le corps d'une requête fetch (Request ou string).
   *
   * @param {Request|string|null} body - Corps de la requête
   * @returns {Promise<string|null>} Corps sous forme de string
   */
  async function readBody(body) {
    if (!body) return null;
    if (typeof body === 'string') return body;
    if (body instanceof Request) return await body.text();
    if (body instanceof Blob) return await body.text();
    if (body instanceof ArrayBuffer) {
      return new TextDecoder().decode(body);
    }
    if (body instanceof FormData) {
      // FormData → on ne chiffre pas (trop complexe pour v1)
      return null;
    }
    return String(body);
  }


  // ===========================================================================
  // REMPLACEMENT DE fetch()
  // ===========================================================================

  const originalFetch = window.fetch;

  window.fetch = async function(input, init = {}) {
    const url = input instanceof Request ? input.url : input;

    // Vérification si on doit intercepter cette requête
    if (!shouldIntercept(url)) {
      return originalFetch(input, init);
    }

    // Lecture du corps original
    const originalBody = init.body ||
      (input instanceof Request ? await input.clone().text() : null);

    if (!originalBody) {
      // Pas de corps → on laisse passer (GET sans body)
      return originalFetch(input, init);
    }

    try {
      const bodyText = await readBody(originalBody);
      if (!bodyText) {
        return originalFetch(input, init);
      }

      console.log('[SecureNav] Body intercepté :', bodyText.substring(0, 50));
      
      const response = await sendToServiceWorker({
        type: 'ENCRYPT_REQUEST',
        body: bodyText
      });

      console.log('[SecureNav] Réponse service worker :', JSON.stringify(response));

      if (!response || !response.success) {
        console.warn('[SecureNav] Chiffrement échoué :', response);
        return originalFetch(input, init);
      }

      // Remplacement du corps par le paquet chiffré
      const encryptedBody = JSON.stringify(response.packet);

      const newInit = {
        ...init,
        body: encryptedBody,
        headers: {
          ...(init.headers || {}),
          'Content-Type':           'application/json',
          'X-SecureNav-Encrypted':  'true',
          'X-SecureNav-Version':    '1.0'
        }
      };

      // Envoi de la requête chiffrée
      const fetchResponse = await originalFetch(input, newInit);

      // Tentative de déchiffrement de la réponse
      return await interceptResponse(fetchResponse);

    } catch (error) {
      console.error('[SecureNav] ERREUR CHIFFREMENT :', error.message, error);
      return originalFetch(input, init);
    }
  };


  // ===========================================================================
  // INTERCEPTION DES RÉPONSES
  // ===========================================================================

  /**
   * Tente de déchiffrer une réponse chiffrée du serveur.
   * Si la réponse n'est pas chiffrée, la retourne telle quelle.
   *
   * @param {Response} response - Réponse HTTP reçue
   * @returns {Promise<Response>} Réponse déchiffrée ou originale
   */
  async function interceptResponse(response) {
    // On vérifie si la réponse est chiffrée via le header
    const isEncrypted = response.headers.get('X-SecureNav-Encrypted') === 'true';

    if (!isEncrypted) {
      return response;
    }

    try {
      const encryptedData = await response.json();

      // Déchiffrement via service worker
      const result = await sendToServiceWorker({
        type: 'DECRYPT_RESPONSE',
        packet: encryptedData
      });

      if (!result.success) {
        return response;
      }

      // Reconstruction d'une Response avec les données déchiffrées
      return new Response(result.data, {
        status:     response.status,
        statusText: response.statusText,
        headers:    response.headers
      });

    } catch {
      return response;
    }
  }


  // ===========================================================================
  // REMPLACEMENT DE XMLHttpRequest
  // ===========================================================================

  const OriginalXHR = window.XMLHttpRequest;

  window.XMLHttpRequest = function() {
    const xhr = new OriginalXHR();
    let _method = '';
    let _url = '';

    const originalOpen = xhr.open.bind(xhr);
    const originalSend = xhr.send.bind(xhr);
    const originalSetHeader = xhr.setRequestHeader.bind(xhr);

    // Surcharge de open() pour capturer méthode et URL
    xhr.open = function(method, url, ...args) {
      _method = method;
      _url = url;
      return originalOpen(method, url, ...args);
    };

    // Surcharge de send() pour chiffrer le corps
    xhr.send = async function(body) {
      if (!body || !shouldIntercept(_url)) {
        return originalSend(body);
      }

      try {
        const bodyText = typeof body === 'string' ? body : JSON.stringify(body);

        const response = await sendToServiceWorker({
          type: 'ENCRYPT_REQUEST',
          body: bodyText
        });

        if (!response.success) {
          return originalSend(body);
        }

        // Ajout du header de chiffrement
        originalSetHeader('X-SecureNav-Encrypted', 'true');
        originalSetHeader('X-SecureNav-Version', '1.0');
        originalSetHeader('Content-Type', 'application/json');

        return originalSend(JSON.stringify(response.packet));

      } catch (error) {
        console.warn('[SecureNav] XHR chiffrement échoué :', error.message);
        return originalSend(body);
      }
    };

    return xhr;
  };

  // Copie des propriétés statiques de XMLHttpRequest
  Object.assign(window.XMLHttpRequest, OriginalXHR);

  console.log('[SecureNav] fetch_hook.js injecté ✓');

})();