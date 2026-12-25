const express = require('express');
const rateLimit = require('express-rate-limit');
const { login, register } = require('./controllers/auth');

const app = express();
app.use(express.json());

// created for the public search endpoint, never attached to the auth routes
const searchLimiter = rateLimit({ windowMs: 60 * 1000, max: 60 });

app.get('/search', searchLimiter, (req, res) => res.json([]));
app.post('/login', login);
app.post('/register', register);

module.exports = app;
