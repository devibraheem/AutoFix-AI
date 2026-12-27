// jest-expo replaces global.fetch with a mock. The API benchmark oracle needs real HTTP against the local mock server,
// so this setup file installs a small fetch built on node:http (method, headers, body, AbortSignal, json/text).
const http = require('node:http');

function realFetch(input, init = {}) {
  return new Promise((resolve, reject) => {
    const url = new URL(String(input));
    const signal = init.signal;
    const abortError = () => {
      const e = new Error('The operation was aborted');
      e.name = 'AbortError';
      return e;
    };
    if (signal && signal.aborted) return reject(abortError());
    const req = http.request(
      { hostname: url.hostname, port: url.port, path: url.pathname + url.search, method: init.method || 'GET', headers: init.headers || {}, agent: false },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          resolve({
            status: res.statusCode,
            ok: res.statusCode >= 200 && res.statusCode < 300,
            headers: res.headers,
            text: async () => text,
            json: async () => JSON.parse(text),
          });
        });
        res.on('error', reject);
      },
    );
    req.on('error', (e) => reject(signal && signal.aborted ? abortError() : e));
    if (signal) signal.addEventListener('abort', () => req.destroy(abortError()));
    if (init.body) req.write(init.body);
    req.end();
  });
}

global.fetch = realFetch;
