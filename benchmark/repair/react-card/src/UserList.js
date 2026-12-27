const React = require('react');
const { ProfileCard } = require('./ProfileCard');
const h = React.createElement;

function UserList({ users }) {
  return h('section', null, users.map((u) => h(ProfileCard, { key: u.id, user: u })));
}

module.exports = { UserList };
