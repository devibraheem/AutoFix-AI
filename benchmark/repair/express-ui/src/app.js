const path = require('path');
const express = require('express');

function createApp() {
  const app = express();
  app.use(express.static(path.join(__dirname, '..', 'public')));
  app.get('/health', (req, res) => res.json({ status: 'ok' }));
  return app;
}

module.exports = { createApp };
