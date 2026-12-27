const express = require('express');
const profileRoutes = require('./routes/profile');
const orderRoutes = require('./routes/orders');

function createApp() {
  const app = express();
  app.get('/', (req, res) => res.type('html').send('<h1>Shop</h1><a href="/api/profile">My profile</a>'));
  app.get('/health', (req, res) => res.json({ status: 'ok' }));
  app.use('/api', profileRoutes);
  app.use('/api', orderRoutes);
  return app;
}

module.exports = { createApp };
