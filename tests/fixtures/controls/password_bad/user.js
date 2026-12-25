const crypto = require('crypto');

function createUser(db, email, password) {
  const digest = crypto.createHash('md5').update(password).digest('hex');
  return db.insert('users', { email, password: digest });
}
module.exports = { createUser };
