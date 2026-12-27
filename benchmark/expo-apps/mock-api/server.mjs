// Controlled mock backend for the "API" benchmark app (synthetic posts, no real data, loopback only).
//   node mock-api/server.mjs [--port 8787]           (--port 0 picks a free port; the chosen port is printed)
// Device/emulator access without exposing the machine on the network:  adb reverse tcp:8787 tcp:8787
//   GET  /posts                      -> response depends on the current mode
//   POST /__mode  {"mode": "..."}    -> ok | http500 | unauthorized | timeout | slow | malformed | wrongshape | empty | flaky
//   POST /__reset                    -> mode ok, counters 0
//   GET  /__state                    -> {mode, hits}
import http from 'node:http';

export const POSTS = [
  { id: 1, title: 'First benchmark post', body: 'Synthetic content one.' },
  { id: 2, title: 'Second benchmark post', body: 'Synthetic content two.' },
  { id: 3, title: 'Third benchmark post', body: 'Synthetic content three.' },
];
const MODES = ['ok', 'http500', 'unauthorized', 'timeout', 'slow', 'malformed', 'wrongshape', 'empty', 'flaky'];

export function createServer() {
  const state = { mode: 'ok', hits: 0, flakyFailed: false };
  const open = new Set();
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://localhost');
    const json = (code, body, type = 'application/json') => {
      res.writeHead(code, { 'content-type': type, 'cache-control': 'no-store' });
      res.end(typeof body === 'string' ? body : JSON.stringify(body));
    };
    if (url.pathname === '/__state') return json(200, { mode: state.mode, hits: state.hits });
    if (url.pathname === '/__reset' && req.method === 'POST') {
      Object.assign(state, { mode: 'ok', hits: 0, flakyFailed: false });
      return json(200, { ok: true });
    }
    if (url.pathname === '/__mode' && req.method === 'POST') {
      let raw = '';
      req.on('data', (c) => (raw += c));
      req.on('end', () => {
        try {
          const m = JSON.parse(raw).mode;
          if (!MODES.includes(m)) return json(400, { error: 'unknown mode', modes: MODES });
          Object.assign(state, { mode: m, flakyFailed: false });
          return json(200, { mode: m });
        } catch {
          return json(400, { error: 'bad json' });
        }
      });
      return undefined;
    }
    if (url.pathname === '/posts') {
      state.hits += 1;
      switch (state.mode) {
        case 'ok': return json(200, POSTS);
        case 'http500': return json(500, { error: 'internal server error' });
        case 'unauthorized': return json(401, { error: 'token expired' });
        case 'timeout': return undefined; // never answers
        case 'slow': return void setTimeout(() => json(200, POSTS), 1500);
        case 'malformed': return json(200, '<html><body>not json</body></html>');
        case 'wrongshape': return json(200, { data: 'oops', note: 'valid JSON but not a list of posts' });
        case 'empty': return json(200, []);
        case 'flaky':
          if (!state.flakyFailed) {
            state.flakyFailed = true;
            return json(503, { error: 'temporarily unavailable' });
          }
          return json(200, POSTS);
      }
    }
    return json(404, { error: 'not found' });
  });
  server.on('connection', (s) => {
    open.add(s);
    s.on('close', () => open.delete(s));
  });
  server.destroyOpen = () => open.forEach((s) => s.destroy());
  return server;
}

if (process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/').split('/').pop())) {
  const i = process.argv.indexOf('--port');
  const port = i > 0 ? Number(process.argv[i + 1]) : 8787;
  const server = createServer();
  server.listen(port, '127.0.0.1', () => console.log(`mock-api listening on 127.0.0.1:${server.address().port}`));
}
