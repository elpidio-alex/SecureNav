const MESSAGES = {
  server_unavailable: 'Serveur injoignable : les appels protégés sont bloqués.',
  untrusted_key: 'Clé du serveur non reconnue : prévenez votre administrateur.',
  invalid_key: 'Clé du serveur invalide : prévenez votre administrateur.',
  unsupported_version: 'Le serveur et l’extension n’ont pas la même version.'
};

const byId = (id) => document.getElementById(id);
const refreshButton = byId('refresh');

async function showStatus(force) {
  refreshButton.disabled = true;
  const reply = await chrome.runtime.sendMessage({ type: 'GET_KEY', force }).catch(() => null);
  const ready = Boolean(reply?.key);
  byId('status').className = `status ${ready ? 'ok' : 'error'}`;
  byId('status').textContent = ready
    ? 'Protection active'
    : MESSAGES[reply?.error] ?? 'SecureNav est indisponible.';
  byId('fingerprint').textContent = reply?.key?.fingerprint ?? '–';
  refreshButton.disabled = false;
}

byId('server').textContent = SECURENAV_CONFIG.serverUrl;
byId('pinned').textContent = SECURENAV_CONFIG.pinnedKeys.length > 0 ? 'Oui' : 'Non';
refreshButton.addEventListener('click', () => showStatus(true));
showStatus(false);
