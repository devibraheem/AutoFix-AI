const test = require('node:test');
const assert = require('node:assert');
const React = require('react');
const { renderToString } = require('react-dom/server');
const { ProfileCard } = require('../src/ProfileCard');
const { UserList } = require('../src/UserList');

const full = { id: 1, name: 'Alice', address: { city: 'Paris' } };

test('card shows name and city', () => {
  const html = renderToString(React.createElement(ProfileCard, { user: full }));
  assert.match(html, /Alice/);
  assert.match(html, /Paris/);
});

test('list renders one card per user', () => {
  const html = renderToString(React.createElement(UserList, { users: [full, { ...full, id: 2, name: 'Bob' }] }));
  assert.strictEqual((html.match(/class="card"/g) || []).length, 2);
});
