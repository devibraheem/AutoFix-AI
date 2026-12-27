const React = require('react');
const h = React.createElement;

function ProfileCard({ user }) {
  return h(
    'div',
    { className: 'card' },
    h('h2', null, user.name),
    h('p', { className: 'city' }, user.address.city),
  );
}

module.exports = { ProfileCard };
