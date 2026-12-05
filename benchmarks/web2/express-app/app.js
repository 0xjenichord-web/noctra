const express = require('express');
const app = express();

// ❌ VULNERABLE: No auth middleware on sensitive route
app.get('/admin/users', (req, res) => {
  res.json({ users: [] });
});

// ✅ SECURE: Has auth middleware
app.get('/admin/settings', authMiddleware, (req, res) => {
  res.json({ settings: {} });
});

// ❌ VULNERABLE: Sensitive route without auth
app.post('/user/profile', (req, res) => {
  res.json({ success: true });
});

// ✅ SECURE: Non-sensitive route
app.get('/public/info', (req, res) => {
  res.json({ info: 'public' });
});

function authMiddleware(req, res, next) { next(); }
app.listen(3000);
