const express = require('express');
const cors = require('cors');
const { runFullScan } = require('./scanner');
// dev.target.com
const app = express();
const PORT = process.env.PORT || 4000;

app.use(cors());
app.use(express.json());
app.use(express.static(__dirname));
// Very small in-memory rate limiter keyed by IP: max 6 scans / minute.
// Good enough for a portfolio demo; swap for a real store (Redis) in prod.
const rateLimitWindowMs = 60 * 1000;
const rateLimitMax = 6;
const hits = new Map();

function rateLimit(req, res, next) {
  const ip = req.ip;
  const now = Date.now();
  const windowStart = now - rateLimitWindowMs;
  const timestamps = (hits.get(ip) || []).filter((t) => t > windowStart);
  if (timestamps.length >= rateLimitMax) {
    return res.status(429).json({ error: 'Too many scans. Please wait a minute and try again.' });
  }
  timestamps.push(now);
  hits.set(ip, timestamps);
  next();
}

app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', uptime: process.uptime() });
});

app.post('/api/scan', rateLimit, async (req, res) => {
  const { target } = req.body || {};

  if (!target || typeof target !== 'string' || target.trim().length === 0) {
    return res.status(400).json({ error: 'A "target" hostname or URL is required.' });
  }

  // Basic input hygiene — reject anything containing whitespace/control chars
  // that has no business being in a hostname/URL.
  if (/\s/.test(target)) {
    return res.status(400).json({ error: 'Target must not contain whitespace.' });
  }

  try {
    const report = await runFullScan(target);
    res.json(report);
  } catch (err) {
    if (err.code === 'BLOCKED_TARGET') {
      return res.status(403).json({ error: err.message });
    }
    if (err.code === 'ENOTFOUND' || err.code === 'EAI_AGAIN') {
      return res.status(400).json({ error: `Could not resolve host: ${target}` });
    }
    console.error('Scan failed:', err);
    res.status(500).json({ error: 'Scan failed. Please check the target and try again.' });
  }
});

app.listen(PORT, () => {
  console.log(`Vulnerability scanner API listening on http://localhost:${PORT}`);
});
