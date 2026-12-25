const express = require('express');
const app = express();

app.use(express.json());
app.post('/api/v1/auth/login', async (req, res) => {
  res.json({ token: 'x' });
});
app.post('/api/v1/auth/forgot-password', async (req, res) => {
  res.json({ sent: true });
});
app.listen(3000);
