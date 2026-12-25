// protect the login form from bots
const rateLimit = require('express-rate-limit');
module.exports = rateLimit({ windowMs: 60000, max: 5 });
