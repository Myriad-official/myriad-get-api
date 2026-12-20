const express = require('express');
const axios = require('axios');
const app = express();
app.get('/api/v2/orders', async (req, res) => {
  const r = await fetch('/api/v2/orders/summary');
  res.json({ count: 3 });
});
app.post('/api/v2/orders', (req, res) => res.json({ ok: true }));
const SECRET = process.env.SESSION_SECRET;
app.listen(3000);
