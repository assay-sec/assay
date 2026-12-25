const bcrypt = require('bcrypt');

async function createUser(db, email, password) {
  const hash = await bcrypt.hash(password, 12);
  return db.insert('users', { email, password_hash: hash });
}
module.exports = { createUser };
