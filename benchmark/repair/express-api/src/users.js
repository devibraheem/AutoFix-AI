const users = [
  { id: 1, name: 'Alice Example', email: 'alice@example.test' },
  { id: 2, name: 'Bob Example', email: 'bob@example.test' },
];

function findUser(id) {
  return users.find((u) => u.id === id);
}

function listUsers() {
  return users.map((u) => ({ id: u.id, name: u.name }));
}

module.exports = { findUser, listUsers };
