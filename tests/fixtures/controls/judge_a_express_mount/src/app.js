const express = require('express');
const rateLimit = require('express-rate-limit');
const authRouter = require('./routes/auth');

const app = express();
const limiter = rateLimit({ windowMs: 60000, max: 20 });
app.use('/api', limiter);
app.use('/api/auth', authRouter);
module.exports = app;
