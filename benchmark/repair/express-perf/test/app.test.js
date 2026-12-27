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

test('report page is served with its heading, image and script', () =>
  withServer(async (base) => {
    const r = await fetch(`${base}/`);
    assert.strictEqual(r.status, 200);
    const html = await r.text();
    assert.match(html, /<h1>Regional report<\/h1>/);
    assert.match(html, /<img[^>]+src="\/hero\.svg"/);
    assert.match(html, /<script[^>]+src="\/app\.js"/);
    assert.match(html, /northern region/);
  }));

test('hero image and page script are still served', () =>
  withServer(async (base) => {
    const img = await fetch(`${base}/hero.svg`);
    assert.strictEqual(img.status, 200);
    assert.match(await img.text(), /<svg/);
    const js = await fetch(`${base}/app.js`);
    assert.strictEqual(js.status, 200);
    assert.match(await js.text(), /documentElement/);
  }));

test('stylesheet is served', () =>
  withServer(async (base) => {
    const css = await (await fetch(`${base}/styles.css`)).text();
    assert.match(css, /\.lead/);
  }));

test('health endpoint', () =>
  withServer(async (base) => {
    assert.strictEqual((await fetch(`${base}/health`)).status, 200);
  }));
