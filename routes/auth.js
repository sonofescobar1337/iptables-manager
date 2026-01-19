const express = require('express');
const router = express.Router();
const jwt = require('jsonwebtoken');

router.get('/login', (req, res) => {
    // If already logged in, redirect to dashboard
    if (req.cookies.token) {
        try {
            jwt.verify(req.cookies.token, process.env.JWT_SECRET);
            return res.redirect('/');
        } catch (e) {
            // Invalid token, proceed to render login
        }
    }
    res.render('login', { error: null });
});

router.post('/login', (req, res) => {
    const { username, password } = req.body;
    const adminUser = process.env.ADMIN_USERNAME;
    const adminPass = process.env.ADMIN_PASSWORD;

    if (username === adminUser && password === adminPass) {
        const token = jwt.sign({ username: adminUser }, process.env.JWT_SECRET, { expiresIn: '1h' });
        res.cookie('token', token, { httpOnly: true, maxAge: 3600000 }); // 1 hour
        return res.redirect('/');
    } else {
        return res.render('login', { error: 'Invalid credentials' });
    }
});

router.get('/logout', (req, res) => {
    res.clearCookie('token');
    res.redirect('/login');
});

module.exports = router;
