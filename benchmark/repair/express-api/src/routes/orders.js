const express = require('express');
const { listUsers } = require('../users');

const router = express.Router();

const orders = [
  { id: 101, userId: 1, total: 25.5 },
  { id: 102, userId: 2, total: 12 },
];

router.get('/orders', (req, res) => {
  res.json({ orders });
});

router.get('/users', (req, res) => {
  res.json({ users: listUsers() });
});

module.exports = router;
