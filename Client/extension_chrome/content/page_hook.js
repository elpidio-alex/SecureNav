// Monde de la page : remplace fetch, XMLHttpRequest et sendBeacon pour les
// seuls appels à l'API protégée. Tout le reste passe par les fonctions natives.
//
// En cas d'échec, l'appel échoue : il n'est jamais rejoué en clair.
(() => {
  'use strict';

  const { serverUrl, apiPrefix, pageOrigins } = SECURENAV_CONFIG;
  delete globalThis.SECURENAV_CONFIG;
  if (!pageOrigins.includes(self.origin)) return;

  const API_ORIGIN = new URL(serverUrl).origin;
  const NativeXHR = window.XMLHttpRequest;
  const nativeFetch = window.fetch;
  const nativeBeacon = navigator.sendBeacon;
  const NULL_BODY_STATUS = new Set([204, 205, 304]);

  // ── Liaison avec bridge.js ─────────────────────────────────────────────────

  const waiting = new Map();
  let nextId = 0;

  const connection = new Promise((resolve, reject) => {
    let connected = false;
    const hello = () => {
      const { port1, port2 } = new MessageChannel();
      port1.onmessage = ({ data }) => {
        if (data.type === 'connected') {
          connected = true;
          window.removeEventListener('message', onReady);
          resolve(port1);
          return;
        }
        const call = waiting.get(data.id);
        waiting.delete(data.id);
        if (data.error) call?.reject(new TypeError(`SecureNav : ${data.error}`));
        else call?.resolve(data.response);
      };
      window.postMessage('SECURENAV_HELLO', self.origin, [port2]);
    };
    const onReady = (event) => {
      if (event.source === window && event.data === 'SECURENAV_READY' && !connected) hello();
    };
    window.addEventListener('message', onReady);
    hello();
    setTimeout(() => reject(new TypeError('SecureNav : extension_unavailable')), 10_000);
  });
  connection.catch(() => {});

  function resolveUrl(input) {
    try {
      return new URL(input instanceof Request ? input.url : input, document.baseURI);
    } catch {
      return null; // la fonction native lèvera l'erreur attendue
    }
  }

  function isProtected(url) {
    return url !== null && url.origin === API_ORIGIN &&
      (url.pathname === apiPrefix || url.pathname.startsWith(`${apiPrefix}/`));
  }

  async function secureFetch(request) {
    const { signal } = request;
    signal.throwIfAborted();
    if (request.integrity) throw new TypeError('SecureNav : integrity_unsupported');
    const body = new Uint8Array(await request.arrayBuffer());
    const port = await connection;
    signal.throwIfAborted();

    const id = nextId++;
    const reply = await new Promise((resolve, reject) => {
      waiting.set(id, { resolve, reject });
      signal.addEventListener('abort', () => {
        waiting.delete(id);
        port.postMessage({ type: 'abort', id });
        reject(signal.reason);
      }, { once: true });
      port.postMessage({
        type: 'request',
        id,
        request: {
          url: request.url,
          method: request.method,
          headers: [...request.headers],
          credentials: request.credentials,
          redirect: request.redirect,
          keepalive: request.keepalive,
          body
        }
      }, [body.buffer]);
    });

    const hasBody = !NULL_BODY_STATUS.has(reply.status) && request.method !== 'HEAD';
    const response = new Response(hasBody ? reply.body : null, {
      status: reply.status,
      headers: reply.headers
    });
    Object.defineProperties(response, {
      url: { value: reply.url },
      redirected: { value: reply.redirected }
    });
    return response;
  }

  // ── fetch ──────────────────────────────────────────────────────────────────

  window.fetch = async function fetch(input, init) {
    // Une seule conversion : un objet ne peut pas changer d'URL après le contrôle.
    const target = input instanceof Request ? input : String(input);
    if (!isProtected(resolveUrl(target))) return nativeFetch.call(window, target, init);
    return secureFetch(new Request(target, init));
  };

  // ── sendBeacon ─────────────────────────────────────────────────────────────

  navigator.sendBeacon = function sendBeacon(input, data) {
    const target = String(input);
    if (!isProtected(resolveUrl(target))) return nativeBeacon.call(navigator, target, data);
    const request = new Request(target, {
      method: 'POST', body: data, credentials: 'include', keepalive: true
    });
    secureFetch(request).catch(() => {});
    return true;
  };

  // ── XMLHttpRequest ─────────────────────────────────────────────────────────

  class SecureXHR extends NativeXHR {
    #call = null; // null : requête native

    #setState(readyState) {
      this.#call.readyState = readyState;
      this.dispatchEvent(new Event('readystatechange'));
    }

    #finish(type) {
      const call = this.#call;
      clearTimeout(call.timer);
      call.active = false;
      this.#setState(4);
      if (this.#call !== call) return; // un gestionnaire a rappelé open()
      const loaded = call.body?.byteLength ?? 0;
      for (const name of [type, 'loadend']) {
        this.dispatchEvent(new ProgressEvent(name, {
          loaded, total: loaded, lengthComputable: type === 'load'
        }));
      }
    }

    open(method, url, async = true, ...credentials) {
      if (this.#call?.active) {
        this.#call.active = false;
        this.#call.controller.abort();
      }
      const target = String(url);
      const resolved = resolveUrl(target);
      if (!isProtected(resolved)) {
        this.#call = null;
        return super.open(method, target, async, ...credentials);
      }
      if (!async) {
        throw new DOMException('SecureNav : synchronous_unsupported', 'InvalidAccessError');
      }
      this.#call = {
        method: String(method).toUpperCase(),
        url: resolved.href,
        headers: new Headers(),
        controller: new AbortController(),
        response: null,
        body: null,
        active: false,
        sent: false,
        readyState: 0
      };
      this.#setState(1);
      return undefined;
    }

    setRequestHeader(name, value) {
      const call = this.#call;
      if (!call) return super.setRequestHeader(name, value);
      if (call.readyState !== 1 || call.sent) {
        throw new DOMException('Requête non ouverte', 'InvalidStateError');
      }
      call.headers.append(name, value);
      return undefined;
    }

    send(body = null) {
      const call = this.#call;
      if (!call) return super.send(body);
      if (call.readyState !== 1 || call.sent) {
        throw new DOMException('Requête non ouverte', 'InvalidStateError');
      }
      const content = body instanceof Document ? new XMLSerializer().serializeToString(body) : body;
      const request = new Request(call.url, {
        method: call.method,
        headers: call.headers,
        body: ['GET', 'HEAD'].includes(call.method) ? null : content,
        credentials: this.withCredentials ? 'include' : 'same-origin',
        signal: call.controller.signal
      });
      call.sent = true;
      call.active = true;
      if (this.timeout > 0) {
        call.timer = setTimeout(() => {
          if (!call.active) return;
          this.#finish('timeout');
          call.controller.abort();
        }, this.timeout);
      }
      this.dispatchEvent(new ProgressEvent('loadstart'));
      this.#run(call, request);
      return undefined;
    }

    async #run(call, request) {
      try {
        const response = await secureFetch(request);
        const content = await response.arrayBuffer();
        if (!call.active) return;
        call.response = response;
        this.#setState(2);
        call.body = content;
        if (call.active) this.#setState(3);
        if (call.active) this.#finish('load');
      } catch {
        if (!call.active) return;
        call.response = null;
        this.#finish('error');
      }
    }

    abort() {
      const call = this.#call;
      if (!call) return super.abort();
      if (call.active) {
        call.response = null;
        call.body = null;
        this.#finish('abort');
        call.controller.abort();
      }
      call.readyState = 0;
      return undefined;
    }

    #text() {
      return this.#call.body ? new TextDecoder().decode(this.#call.body) : '';
    }

    get readyState() { return this.#call ? this.#call.readyState : super.readyState; }
    get status() { return this.#call ? this.#call.response?.status ?? 0 : super.status; }
    get statusText() { return this.#call ? '' : super.statusText; }
    get responseURL() { return this.#call ? this.#call.response?.url ?? '' : super.responseURL; }

    get responseText() {
      if (!this.#call) return super.responseText;
      if (this.responseType !== '' && this.responseType !== 'text') {
        throw new DOMException('responseType incompatible', 'InvalidStateError');
      }
      return this.#text();
    }

    get responseXML() {
      return this.#call ? this.#document() : super.responseXML;
    }

    #document() {
      const { body, response } = this.#call;
      if (!body || this.readyState !== 4) return null;
      const type = (response.headers.get('content-type') ?? '').split(';')[0].trim();
      const isXml = type === 'text/xml' || type === 'application/xml' || type.endsWith('+xml');
      const isHtml = type === 'text/html' && this.responseType === 'document';
      if (!isXml && !isHtml) return null;
      return new DOMParser().parseFromString(this.#text(), isHtml ? 'text/html' : 'application/xml');
    }

    get response() {
      const call = this.#call;
      if (!call) return super.response;
      if (this.responseType === '' || this.responseType === 'text') return this.#text();
      if (!call.body || call.readyState !== 4) return null;
      if (call.cached === undefined) {
        switch (this.responseType) {
          case 'json':
            try { call.cached = JSON.parse(this.#text()); } catch { call.cached = null; }
            break;
          case 'blob':
            call.cached = new Blob([call.body], {
              type: call.response.headers.get('content-type') ?? ''
            });
            break;
          case 'document':
            call.cached = this.#document();
            break;
          default:
            call.cached = call.body;
        }
      }
      return call.cached;
    }

    getResponseHeader(name) {
      if (!this.#call) return super.getResponseHeader(name);
      return this.#call.response?.headers.get(name) ?? null;
    }

    getAllResponseHeaders() {
      if (!this.#call) return super.getAllResponseHeaders();
      const headers = this.#call.response?.headers ?? [];
      return [...headers].map(([name, value]) => `${name}: ${value}\r\n`).join('');
    }
  }

  Object.defineProperty(SecureXHR, 'name', { value: 'XMLHttpRequest' });
  window.XMLHttpRequest = SecureXHR;
})();
