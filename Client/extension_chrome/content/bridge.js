// Monde isolé : chiffre les requêtes confiées par page_hook.js, les envoie
// dans le tunnel et déchiffre les réponses. Rien n'est jamais renvoyé en clair.
(() => {
  'use strict';

  const { serverUrl, apiPrefix, pageOrigins } = SECURENAV_CONFIG;
  if (!pageOrigins.includes(self.origin)) return;

  const { fromBase64, importPublicKey, sealRequest, openResponse } = SecureNavProtocol;
  const TUNNEL_URL = `${serverUrl}/securenav/tunnel`;
  const API_ORIGIN = new URL(serverUrl).origin;
  const MAX_REDIRECTS = 10;
  // Refus émis avant tout traitement : recommencer ne peut pas dupliquer l'action.
  const RETRYABLE = new Set(['unknown_key', 'stale_request']);
  const running = new Map();

  async function getKey(force) {
    return (await ask({ type: 'GET_KEY', force })).key;
  }

  async function ask(message) {
    const reply = await chrome.runtime.sendMessage(message);
    if (!reply || reply.error) throw new Error(reply?.error ?? 'extension_unavailable');
    return reply;
  }

  // Mêmes règles que le navigateur : pas de cookie sans `credentials: 'include'`
  // quand la page et l'API ont des origines différentes.
  function usesCookies({ credentials }) {
    return credentials === 'include' ||
      (credentials === 'same-origin' && self.origin === API_ORIGIN);
  }

  async function sendOnce(request, signal, force) {
    const key = await getKey(force);
    const publicKey = await importPublicKey(fromBase64(key.spki));
    const { pathname, search } = new URL(request.url);
    const meta = { m: request.method, p: pathname + search, h: request.headers };
    const withCookies = usesCookies(request);
    if (withCookies) meta.c = (await ask({ type: 'GET_COOKIES', path: pathname })).cookie;
    const { frame, responseKey } = await sealRequest(
      publicKey, key.kid, Date.now() + key.clockOffset, meta, request.body
    );
    signal.throwIfAborted();
    const response = await fetch(TUNNEL_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/octet-stream', 'X-SecureNav': '2' },
      body: frame,
      credentials: 'omit', // les cookies voyagent dans la trame chiffrée
      cache: 'no-store',
      redirect: 'error',
      keepalive: request.keepalive && frame.length < 60_000,
      signal
    });
    if (!response.ok) {
      const { error } = await response.json().catch(() => ({}));
      throw new Error(error ?? `http_${response.status}`);
    }
    const { meta: reply, body } = await openResponse(
      responseKey, new Uint8Array(await response.arrayBuffer())
    );
    if (withCookies && reply.c?.length > 0) {
      await ask({ type: 'SET_COOKIES', path: pathname, cookies: reply.c });
    }
    return { status: reply.s, headers: reply.h, body };
  }

  async function send(request, signal) {
    try {
      return await sendOnce(request, signal, false);
    } catch (error) {
      if (!RETRYABLE.has(error.message)) throw error;
      return sendOnce(request, signal, true);
    }
  }

  function isProtected(url) {
    return url.origin === API_ORIGIN &&
      (url.pathname === apiPrefix || url.pathname.startsWith(`${apiPrefix}/`));
  }

  async function execute(request, signal) {
    let current = request;
    for (let count = 0; count <= MAX_REDIRECTS; count++) {
      const response = await send(current, signal);
      const location = response.headers.find(([name]) => name.toLowerCase() === 'location')?.[1];
      const isRedirect = [301, 302, 303, 307, 308].includes(response.status) && location;
      if (!isRedirect) return { ...response, url: current.url, redirected: count > 0 };
      if (request.redirect !== 'follow') throw new Error('redirect_refused');

      const target = new URL(location, current.url);
      if (!isProtected(target)) throw new Error('redirect_outside_api');
      const becomesGet = (response.status === 303 && current.method !== 'HEAD') ||
        ([301, 302].includes(response.status) && current.method === 'POST');
      current = { ...current, url: target.href };
      if (becomesGet) {
        current.method = 'GET';
        current.body = new Uint8Array(0);
        current.headers = current.headers.filter(([name]) => !name.startsWith('content-'));
      }
    }
    throw new Error('too_many_redirects');
  }

  function serve(port) {
    port.onmessage = async ({ data }) => {
      if (data.type === 'abort') {
        running.get(data.id)?.abort();
        return;
      }
      const controller = new AbortController();
      running.set(data.id, controller);
      try {
        const response = await execute(data.request, controller.signal);
        port.postMessage({ id: data.id, response }, [response.body.buffer]);
      } catch (error) {
        port.postMessage({ id: data.id, error: error.message || 'network_error' });
      } finally {
        running.delete(data.id);
      }
    };
    port.postMessage({ type: 'connected' });
  }

  window.addEventListener('message', function connect(event) {
    if (event.source !== window || event.data !== 'SECURENAV_HELLO' || !event.ports[0]) return;
    event.stopImmediatePropagation();
    window.removeEventListener('message', connect);
    serve(event.ports[0]);
  });
  window.postMessage('SECURENAV_READY', self.origin);
})();
