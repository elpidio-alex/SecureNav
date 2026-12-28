// Cookies de l'API protégée. Ils arrivent et repartent dans le tunnel chiffré :
// un proxy qui déchiffre HTTPS ne les voit jamais. Ils vivent en mémoire et
// disparaissent à la fermeture de Chrome ; les pages n'y ont pas accès.
const CookieJar = (() => {
  const MAX_COOKIES = 100;
  const MAX_SIZE = 4096;
  let queue = Promise.resolve();

  function matches(cookiePath, path) {
    return path === cookiePath ||
      (path.startsWith(cookiePath) && (cookiePath.endsWith('/') || path[cookiePath.length] === '/'));
  }

  function parse(line, requestPath) {
    const [pair, ...attributes] = line.split(';');
    const separator = pair.indexOf('=');
    const name = pair.slice(0, separator).trim();
    if (separator < 1 || !name || line.length > MAX_SIZE) return null;

    const cookie = {
      name,
      value: pair.slice(separator + 1).trim(),
      path: requestPath.slice(0, requestPath.lastIndexOf('/')) || '/',
      expires: null
    };
    let maxAge = null;
    for (const attribute of attributes) {
      const [key, ...rest] = attribute.split('=');
      const value = rest.join('=').trim();
      switch (key.trim().toLowerCase()) {
        case 'path': if (value.startsWith('/')) cookie.path = value; break;
        case 'expires': cookie.expires = Date.parse(value) || null; break;
        case 'max-age': if (/^-?\d+$/.test(value)) maxAge = Number(value); break;
      }
    }
    if (maxAge !== null) cookie.expires = Date.now() + maxAge * 1000; // prioritaire sur Expires
    return cookie;
  }

  async function read() {
    const { cookies = [] } = await chrome.storage.session.get('cookies');
    return cookies.filter(({ expires }) => expires === null || expires > Date.now());
  }

  return {
    async header(path) {
      await queue;
      return (await read())
        .filter((cookie) => matches(cookie.path, path))
        .sort((a, b) => b.path.length - a.path.length)
        .map(({ name, value }) => `${name}=${value}`)
        .join('; ');
    },

    /** Une écriture à la fois : deux réponses simultanées ne s'écrasent pas. */
    store(lines, path) {
      const task = queue.then(async () => {
        let cookies = await read();
        for (const line of lines) {
          const cookie = parse(line, path);
          if (!cookie) continue;
          cookies = cookies.filter((old) => old.name !== cookie.name || old.path !== cookie.path);
          if (cookie.expires === null || cookie.expires > Date.now()) cookies.push(cookie);
        }
        await chrome.storage.session.set({ cookies: cookies.slice(-MAX_COOKIES) });
      });
      queue = task.catch(() => {});
      return task;
    }
  };
})();
