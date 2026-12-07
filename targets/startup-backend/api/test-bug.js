const express = require('express');
const app = express();

// FIXED: Ambil dari environment variable
const API_KEY = process.env.API_KEY;

app.get('/data', (req, res) => {
  res.json({ data: "test" });
});
