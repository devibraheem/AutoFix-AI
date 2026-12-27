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

test('index page is served', () =>
  withServer(async (base) => {
    const r = await fetch(`${base}/`);
    assert.strictEqual(r.status, 200);
    assert.match(await r.text(), /Usage report/);
  }));

test('stylesheet keeps the table and note rules', () =>
  withServer(async (base) => {
    const css = await (await fetch(`${base}/styles.css`)).text();
    assert.match(css, /\.report-table/);
    assert.match(css, /\.note/);
  }));

test('health endpoint', () =>
  withServer(async (base) => {
    assert.strictEqual((await fetch(`${base}/health`)).status, 200);
  }));
