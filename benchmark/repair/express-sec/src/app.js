const express = require('express');

function page(title, body) {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${title}</title></head><body>
<h1>${title}</h1><nav><a href="/">Home</a> <a href="/about">About</a> <a href="/account">Account</a></nav>${body}</body></html>`;
}

function createApp() {
  const app = express();

  app.get('/health', (req, res) => res.json({ ok: true }));

  app.get('/', (req, res) => {
    res.cookie('session', 'demo-session-token', { path: '/' });
    res.type('html').send(page('Demo portal', '<p>Welcome to the demo portal.</p>'));
  });

  app.get('/about', (req, res) => {
    res.type('html').send(page('About', '<p>About this demo portal.</p>'));
  });

  app.get('/account', (req, res) => {
    res.cookie('session', 'demo-session-token', { path: '/' });
    res.type('html').send(page('Account', '<p>Account overview (demo data).</p>'));
  });

  return app;
}

module.exports = { createApp };
