// Service worker : récupère, vérifie et met en cache la clé publique du
// serveur. Le chiffrement a lieu dans content/bridge.js, car Chrome peut
// arrêter ce processus à tout moment.
importScripts('../config.js', '../crypto/protocol.js', 'cookie_jar.js');

const { serverUrl, pageOrigins, pinnedKeys } = SECURENAV_CONFIG;
const { VERSION, toHex, fromBase64, sha256 } = SecureNavProtocol;
const KEY_LIFETIME_MS = 12 * 3600 * 1000;
const MIN_REFRESH_INTERVAL_MS = 3000;

let pending = null;

async function downloadKey() {
  const sentAt = Date.now();
  const response = await fetch(`${serverUrl}/securenav/pubkey`, {
    cache: 'no-store',
    credentials: 'omit',
    redirect: 'error',
    signal: AbortSignal.timeout(10_000)
  });
  if (!response.ok) throw new Error('server_unavailable');
  const receivedAt = Date.now();
  const { v, kid, spki, now } = await response.json();
  if (v !== VERSION) throw new Error('unsupported_version');

  const fingerprint = toHex(await sha256(fromBase64(spki)));
  if (kid !== fingerprint.slice(0, 16) || !Number.isFinite(now)) throw new Error('invalid_key');
  if (pinnedKeys.length > 0 && !pinnedKeys.includes(fingerprint)) {
    throw new Error('untrusted_key');
  }
  return {
    kid,
    spki,
    fingerprint,
    // Écart avec l'horloge du serveur : un poste mal réglé reste utilisable.
    clockOffset: Math.round(now - (sentAt + receivedAt) / 2),
    fetchedAt: receivedAt
  };
}

async function getKey(force = false) {
  const { key, error } = await chrome.storage.session.get(['key', 'error']);
  const age = key ? Date.now() - key.fetchedAt : Infinity;
  if (key && age >= 0 && age < (force ? MIN_REFRESH_INTERVAL_MS : KEY_LIFETIME_MS)) {
    if (!error || !force) return key;
  }
  pending ??= downloadKey()
    .then(async (fresh) => {
      await chrome.storage.session.set({ key: fresh });
      await chrome.storage.session.remove('error');
      return fresh;
    })
    .catch(async (reason) => {
      // Une clé refusée ou injoignable n'est jamais remplacée par l'ancienne.
      const code = /^[a-z_]+$/.test(reason.message) ? reason.message : 'server_unavailable';
      await chrome.storage.session.set({ error: code });
      await chrome.storage.session.remove('key');
      throw new Error(code);
    })
    .finally(() => { pending = null; });
  return pending;
}

function isAllowedSender(sender) {
  if (sender.id !== chrome.runtime.id) return false;
  if (sender.url?.startsWith(chrome.runtime.getURL('popup/'))) return true;
  return pageOrigins.includes(sender.origin);
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!isAllowedSender(sender)) return false;
  const handlers = {
    GET_KEY: async () => ({ key: await getKey(message.force === true) }),
    GET_COOKIES: async () => ({ cookie: await CookieJar.header(message.path) }),
    SET_COOKIES: async () => {
      await CookieJar.store(message.cookies, message.path);
      return {};
    }
  };
  if (!Object.hasOwn(handlers, message?.type)) return false;
  handlers[message.type]().then(sendResponse, (error) => sendResponse({ error: error.message }));
  return true;
});
