const path = require('path');
const express = require('express');

const PUBLIC = path.join(__dirname, '..', 'public');

function createApp() {
  const app = express();

  app.get('/health', (req, res) => res.json({ ok: true }));

  // the hero image arrives late (slow image service)
  app.get('/hero.svg', (req, res) => {
    setTimeout(() => res.type('image/svg+xml').sendFile(path.join(PUBLIC, 'hero.svg')), 1500);
  });

  // the page script is served by a slow script host
  app.get('/app.js', (req, res) => {
    setTimeout(() => res.type('application/javascript').sendFile(path.join(PUBLIC, 'app.js')), 500);
  });

  app.use(express.static(PUBLIC));
  return app;
}

module.exports = { createApp };
