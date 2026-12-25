const express = require('express');
const rateLimit = require('express-rate-limit');
const authRouter = require('./routes/auth');

const app = express();
const searchRouter = express.Router();
searchRouter.use(rateLimit({ windowMs: 60000, max: 60 }));
app.use('/search', searchRouter);
app.use('/auth', authRouter);
