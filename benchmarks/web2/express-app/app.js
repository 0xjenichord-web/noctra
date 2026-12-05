const express = require('express');
const app = express();

// ❌ VULNERABLE 1: No auth middleware
app.get('/admin/users', (req, res) => {
  res.json({ users: [] });
});

// ✅ SECURE: Has auth middleware
app.get('/admin/settings', authMiddleware, (req, res) => {
  res.json({ settings: {} });
});

// ❌ VULNERABLE 2: Hardcoded secret
const DB_PASSWORD = "super_secret_password_123";
const API_TOKEN = 'sk-live-1234567890abcdef';

// ✅ SECURE: Using process.env
const SAFE_API_KEY = process.env.API_KEY;

// ❌ VULNERABLE 3: Sensitive route without auth
app.post('/user/profile', (req, res) => {
  res.json({ success: true });
});

function authMiddleware(req, res, next) { next(); }
app.listen(3000);
