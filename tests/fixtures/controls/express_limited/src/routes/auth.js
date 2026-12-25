const router = require('express').Router();
const { login, register } = require('../controllers/auth');

router.post('/auth/login', login);
router.post('/auth/register', register);

module.exports = router;
