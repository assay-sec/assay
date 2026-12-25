const nodemailer = require('nodemailer');
const session = require('express-session');

const mail = nodemailer.createTransport({ host: 'smtp.internal', port: 25, secure: false });
app.use(session({
  secret: process.env.SESSION_SECRET,
  cookie: { secure: true, httpOnly: true, sameSite: 'lax' },
}));
