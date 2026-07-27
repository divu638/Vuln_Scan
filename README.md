# Sentry — Vulnerability Scanner

A small full-stack web app that runs external, non-intrusive checks against a
domain and reports common misconfigurations. Built as a portfolio /
educational project.

**Checks performed:**
- **HTTP security headers** — HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy
- **Cookie flags** — Secure, HttpOnly, SameSite
- **TLS/SSL** — certificate expiry, issuer, protocol version (flags TLS < 1.2)
- **Server banner** — flags disclosed, known end-of-life software versions (Server / X-Powered-By headers)
- **Open ports** — checks a fixed list of commonly-risky ports (FTP, Telnet, RDP, MySQL, Redis, MongoDB, etc.)

Findings are weighted by severity (critical/high/medium/low/info) into a 0–100
score and A–F grade.

> ⚠️ **Only scan hosts you own or are authorized to test.** Scanning systems
> without permission may be illegal in your jurisdiction. This tool also
> blocks scans of localhost / private IP ranges by default.

## Project structure

```
vuln-scanner/
├── server.js       # Express API (POST /api/scan, GET /api/health)
├── scanner.js      # All scanning/check logic
├── package.json
├── index.html      # Dashboard UI
├── style.css
└── script.js       # Calls the API, renders the report
```

> The backend serves the frontend as static files — there is no separate
> frontend server needed. Everything runs from the same process.

## Running it

```bash
npm install       # first time only
npm start         # → http://localhost:4000
```

For development (auto-restarts on file changes):

```bash
npm run dev
```

Then open **http://localhost:4000** in your browser.

If port `4000` is already in use, the server will automatically try `4001`,
`4002`, etc. — check the terminal output for the actual port.

## How it works

- `net.Socket` connections with a timeout implement the port scan.
- `https`/`http` requests fetch response headers, which are matched against a
  ruleset of expected security headers and cookie flags.
- `tls.connect` performs a raw TLS handshake to read the certificate and
  negotiated protocol version.
- A small static ruleset flags obviously end-of-life software versions found
  in the `Server` header (this is illustrative, not a real CVE feed — a
  production tool would call something like the NVD API).
- All findings are merged, weighted, and reduced to a score/grade.

## Extending it

Good next steps if you want to develop this further for a resume project:
- Swap the static "outdated server" ruleset for a real CVE lookup (e.g. the
  [NVD API](https://nvd.nist.gov/developers)).
- Add authentication + a scan-history table (Postgres/SQLite) so users can
  view past reports.
- Add a PDF/CSV export of the report.
- Rate-limit and queue scans with a job runner (e.g. BullMQ) so long scans
  don't block the request thread.
- Add subdomain enumeration or a basic crawler for multi-page header checks.
