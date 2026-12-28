// =============================================================================
// popup.js — Interface utilisateur de l'extension SecureNav
//
// Gère l'affichage du statut et la configuration de l'extension.
// =============================================================================

// Éléments du DOM
const statusBadge    = document.getElementById('statusBadge');
const serverUrlEl    = document.getElementById('serverUrl');
const keyAgeEl       = document.getElementById('keyAge');
const serverUrlInput = document.getElementById('serverUrlInput');
const saveBtn        = document.getElementById('saveBtn');
const refreshKeyBtn  = document.getElementById('refreshKeyBtn');


/**
 * Envoie un message au service worker.
 *
 * @param {object} message - Message à envoyer
 * @returns {Promise<object>} Réponse
 */
function sendMessage(message) {
  return new Promise((resolve, reject) => {
    chrome.runtime.sendMessage(message, (response) => {
      if (chrome.runtime.lastError) {
        reject(new Error(chrome.runtime.lastError.message));
        return;
      }
      resolve(response);
    });
  });
}

/**
 * Charge et affiche le statut actuel du service worker.
 */
async function loadStatus() {
  try {
    const status = await sendMessage({ type: 'GET_STATUS' });

    // Mise à jour du badge
    if (status.isReady) {
      statusBadge.textContent = 'Actif';
      statusBadge.className = 'badge badge-active';
    } else {
      statusBadge.textContent = 'Inactif';
      statusBadge.className = 'badge badge-inactive';
    }

    // URL du serveur
    serverUrlEl.textContent = status.serverUrl || '—';

    // Âge de la clé
    keyAgeEl.textContent = status.keyAge || '—';

  } catch (error) {
    statusBadge.textContent = 'Erreur';
    statusBadge.className = 'badge badge-inactive';
  }
}

/**
 * Charge la configuration sauvegardée dans les inputs.
 */
async function loadConfig() {
  const config = await new Promise(resolve => {
    chrome.storage.sync.get({ serverUrl: 'http://localhost:8080' }, resolve);
  });
  serverUrlInput.value = config.serverUrl;
}

/**
 * Sauvegarde la configuration et recharge l'extension.
 */
saveBtn.addEventListener('click', async () => {
  const newUrl = serverUrlInput.value.trim();

  if (!newUrl) {
    alert('Veuillez entrer une URL valide.');
    return;
  }

  saveBtn.textContent = 'Enregistrement...';
  saveBtn.disabled = true;

  await new Promise(resolve => {
    chrome.storage.sync.set({ serverUrl: newUrl }, resolve);
  });

  // Demande au service worker de se réinitialiser
  try {
    await sendMessage({ type: 'REFRESH_KEY' });
    saveBtn.textContent = '✓ Enregistré';
    await loadStatus();
  } catch {
    saveBtn.textContent = '✗ Erreur';
  }

  setTimeout(() => {
    saveBtn.textContent = 'Enregistrer';
    saveBtn.disabled = false;
  }, 2000);
});

/**
 * Force le renouvellement de la clé RSA.
 */
refreshKeyBtn.addEventListener('click', async () => {
  refreshKeyBtn.textContent = 'Renouvellement...';
  refreshKeyBtn.disabled = true;

  try {
    await sendMessage({ type: 'REFRESH_KEY' });
    refreshKeyBtn.textContent = '✓ Clé renouvelée';
    await loadStatus();
  } catch (error) {
    refreshKeyBtn.textContent = '✗ Échec';
    console.error('[SecureNav Popup] Erreur :', error.message);
  }

  setTimeout(() => {
    refreshKeyBtn.textContent = 'Renouveler la clé RSA';
    refreshKeyBtn.disabled = false;
  }, 2000);
});


// Initialisation au chargement du popup
loadConfig();
loadStatus();