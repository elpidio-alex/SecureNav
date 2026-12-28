// =============================================================================
// config.js — Configuration de l'extension SecureNav
//
// L'admin système remplit ces valeurs lors du déploiement.
// En test local, les valeurs par défaut pointent vers localhost.
//
// Pour modifier la configuration sans toucher au code :
//   chrome.storage.sync.set({ serverUrl: "https://mon-serveur.com" })
// =============================================================================

const DEFAULT_CONFIG = {
  serverUrl: "http://localhost:8080",
  pubkeyEndpoint: "/securenav/pubkey",
  requestTimeout: 10000,
  pubkeyRefreshHours: 24,
  debugMode: true
};

class Config {
  static async load() {
    return new Promise((resolve) => {
      try {
        chrome.storage.sync.get(DEFAULT_CONFIG, (result) => {
          resolve(result);
        });
      } catch (e) {
        // Fallback si chrome.storage non disponible
        resolve(DEFAULT_CONFIG);
      }
    });
  }

  static async set(key, value) {
    return new Promise((resolve) => {
      chrome.storage.sync.set({ [key]: value }, resolve);
    });
  }

  static getPubkeyUrl(config) {
    const base = (config.serverUrl || DEFAULT_CONFIG.serverUrl).replace(/\/$/, '');
    const endpoint = config.pubkeyEndpoint || DEFAULT_CONFIG.pubkeyEndpoint;
    return `${base}${endpoint}`;
  }

  static getProxyUrl(config) {
    return (config.serverUrl || DEFAULT_CONFIG.serverUrl).replace(/\/$/, '');
  }
}

export default Config;