// =============================================================================
// bridge.js — Pont entre le monde MAIN et le service worker
//
// Tourne dans le monde ISOLATED — a accès à chrome.runtime
// Reçoit les messages de fetch_hook.js via window.postMessage
// et les transmet au service worker via chrome.runtime.sendMessage
// =============================================================================

window.addEventListener('message', (event) => {
  // On n'accepte que les messages de la même page
  if (event.source !== window) return;
  if (!event.data?.type?.startsWith('SECURENAV_')) return;

  const { type, payload, messageId } = event.data;

  // Transmission au service worker
  chrome.runtime.sendMessage(
    { type: type.replace('SECURENAV_', ''), ...payload },
    (response) => {
      // Retour de la réponse vers fetch_hook.js
      window.postMessage({
        type: 'SECURENAV_RESPONSE',
        messageId,
        response: response || null,
        error: chrome.runtime.lastError?.message || null
      }, '*');
    }
  );
});