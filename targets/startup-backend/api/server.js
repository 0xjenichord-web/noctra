const express = require('express');
const app = express();

// ❌ BUG 1: Hardcoded Secret (Placeholder untuk testing SAST)
// GitHub Secret Scanning akan memblokir jika menggunakan format 'sk_test_...'
const STRIPE_SECRET = "YOUR_STRIPE_SECRET_KEY_HERE";

// ❌ BUG 2: Route admin tanpa middleware autentikasi
app.post('/api/v1/admin/delete-all-users', (req, res) => {
  res.status(200).json({ message: "Users deleted" });
});

app.listen(3000, () => console.log('Server running'));
