const express = require('express');
const rateLimit = require('express-rate-limit');
const authRoutes = require('./routes/auth');

const app = express();
app.use(express.json());

const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 5 });

app.get('/health', (req, res) => res.json({ ok: true }));
app.use('/auth', loginLimiter);
app.use('/auth', authRoutes);

module.exports = app;
