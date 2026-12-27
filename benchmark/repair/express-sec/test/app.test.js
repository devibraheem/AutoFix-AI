const test = require('node:test');
const assert = require('node:assert');
const { createApp } = require('../src/app');

function withServer(fn) {
  return new Promise((resolve, reject) => {
    const server = createApp().listen(0, '127.0.0.1', async () => {
      try {
        await fn(`http://127.0.0.1:${server.address().port}`);
        server.close(() => resolve());
      } catch (e) {
        server.close(() => reject(e));
      }
    });
  });
}

test('home page is served and still sets the session cookie', () =>
  withServer(async (base) => {
    const r = await fetch(`${base}/`);
    assert.strictEqual(r.status, 200);
    assert.match(await r.text(), /Welcome to the demo portal/);
    assert.ok(r.headers.getSetCookie().some((c) => c.startsWith('session=')));
  }));

test('about page is served', () =>
  withServer(async (base) => {
    const r = await fetch(`${base}/about`);
    assert.strictEqual(r.status, 200);
    assert.match(await r.text(), /About this demo portal/);
  }));

test('account page is served and still sets the session cookie', () =>
  withServer(async (base) => {
    const r = await fetch(`${base}/account`);
    assert.strictEqual(r.status, 200);
    assert.ok(r.headers.getSetCookie().some((c) => c.startsWith('session=')));
  }));

test('health endpoint', () =>
  withServer(async (base) => {
    assert.strictEqual((await fetch(`${base}/health`)).status, 200);
  }));
