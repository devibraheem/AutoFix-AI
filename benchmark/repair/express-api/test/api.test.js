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

test('health endpoint answers ok', () =>
  withServer(async (base) => {
    const r = await fetch(`${base}/health`);
    assert.strictEqual(r.status, 200);
    assert.deepStrictEqual(await r.json(), { status: 'ok' });
  }));

test('profile of user 2 is Bob', () =>
  withServer(async (base) => {
    const r = await fetch(`${base}/api/profile?id=2`);
    assert.strictEqual(r.status, 200);
    assert.strictEqual((await r.json()).name, 'Bob Example');
  }));

test('profile of user 1 is Alice', () =>
  withServer(async (base) => {
    const r = await fetch(`${base}/api/profile?id=1`);
    assert.strictEqual((await r.json()).name, 'Alice Example');
  }));

test('orders list has two orders', () =>
  withServer(async (base) => {
    const r = await fetch(`${base}/api/orders`);
    assert.strictEqual((await r.json()).orders.length, 2);
  }));

test('users list', () =>
  withServer(async (base) => {
    const r = await fetch(`${base}/api/users`);
    assert.strictEqual((await r.json()).users.length, 2);
  }));
