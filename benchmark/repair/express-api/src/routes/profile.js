const express = require('express');
const { findUser } = require('../users');

const router = express.Router();

// GET /api/profile?id=<n>  -> the profile of a user
router.get('/profile', (req, res) => {
  const user = findUser(Number(req.query.id));
  res.json({ id: user.id, name: user.name, email: user.email });
});

module.exports = router;
