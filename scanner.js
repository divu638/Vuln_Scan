const net = require('net');
const tls = require('tls');
const https = require('https');
const http = require('http');
const dns = require('dns').promises;

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

// A short list of commonly-probed TCP ports for the demo port scan.
// Keeping this list small keeps scans fast and keeps this a well-behaved
// "check my own stuff" tool rather than a heavy network scanner.
const COMMON_PORTS = [
  { port: 21, service: 'FTP' },
  { port: 22, service: 'SSH' },
  { port: 23, service: 'Telnet' },
  { port: 25, service: 'SMTP' },
  { port: 53, service: 'DNS' },
  { port: 80, service: 'HTTP' },
  { port: 110, service: 'POP3' },
  { port: 143, service: 'IMAP' },
  { port: 443, service: 'HTTPS' },
  { port: 3306, service: 'MySQL' },
  { port: 3389, service: 'RDP' },
  { port: 5432, service: 'PostgreSQL' },
  { port: 6379, service: 'Redis' },
  { port: 8080, service: 'HTTP-Alt' },
  { port: 27017, service: 'MongoDB' },
];

// Security headers we check for, with severity if missing.
const SECURITY_HEADERS = [
    {
        header: 'strict-transport-security',
        label: 'Strict-Transport-Security',
        severity: 'high',
        advice: 'Add "Strict-Transport-Security: max-age=63072000; includeSubDomains" to force HTTPS.',
        attacks: ['Man-in-the-Middle (MitM)', 'SSL Stripping', 'Session Hijacking']
    },
    {
        header: 'content-security-policy',
        label: 'Content-Security-Policy',
        severity: 'high',
        advice: 'Define a Content-Security-Policy to reduce the impact of XSS and injection attacks.',
        attacks: ['Cross-Site Scripting (XSS)', 'Data Exfiltration', 'Clickjacking']
    },
    {
        header: 'x-frame-options',
        label: 'X-Frame-Options',
        severity: 'medium',
        advice: 'Add "X-Frame-Options: DENY" or a frame-ancestors CSP directive to prevent clickjacking.',
        attacks: ['Clickjacking (UI Redressing)']
    },
    {
        header: 'x-content-type-options',
        label: 'X-Content-Type-Options',
        severity: 'medium',
        advice: 'Add "X-Content-Type-Options: nosniff" to stop MIME-type sniffing.',
        attacks: ['MIME-Sniffing Exploits', 'Drive-by Downloads']
    },
    {
        header: 'referrer-policy',
        label: 'Referrer-Policy',
        severity: 'low',
        advice: 'Add a Referrer-Policy header to limit referrer leakage.',
        attacks: ['Information Disclosure', 'Credential/Token Leakage']
    },
    {
        header: 'permissions-policy',
        label: 'Permissions-Policy',
        severity: 'low',
        advice: 'Add a Permissions-Policy header to restrict access to browser features.',
        attacks: ['Unauthorized Hardware Access', 'Malicious Script Abuse']
    }
];

// Very small, illustrative "known outdated" ruleset for the Server banner
// check. This is intentionally not a real CVE feed - it's a demo of how a
// banner matching rule engine would plug in.
const OUTDATED_SERVER_PATTERNS = [
    { pattern: /apache\/2\.2/i, label: 'Apache 2.2.x', severity: 'critical', note: 'Apache 2.2 is end-of-life and no longer receives security updates.' },
    { pattern: /apache\/2\.4\.[0-9]$/i, label: 'Old Apache 2.4.x', severity: 'medium', note: 'Older Apache 2.4 point release - confirm it is patched against known flaws.' },
    { pattern: /nginx\/1\.(0|[1-9][0-4])\./i, label: 'Old nginx 1.x', severity: 'medium', note: 'Older nginx release - confirm it is patched against known flaws.' },
    { pattern: /php\/5\./i, label: 'PHP 5.x', severity: 'critical', note: 'PHP 5 is end-of-life and no longer receives security patches.' },
    { pattern: /php\/7\.[0-3]\./i, label: 'PHP 7.0-7.3', severity: 'high', note: 'This PHP branch has reached end-of-life.' },
    { pattern: /iis\/6\.0/i, label: 'IIS 6.0', severity: 'critical', note: 'IIS 6.0 is end-of-life and no longer receives security patches.' }
];
const SEVERITY_WEIGHT = { critical: 40, high: 20, medium: 10, low: 4, info: 0 };
const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info'];

// ---------------------------------------------------------------------------
// Safety: block obviously internal / loopback / link-local targets so this
// demo tool can't be trivially used as an open SSRF proxy against internal
// infrastructure. This is a basic denylist, not a substitute for real
// network egress controls in a production deployment.
// ---------------------------------------------------------------------------
function isBlockedHost(hostname) {
  const blocked = [
    /^localhost$/i,
    /^127\./,
    /^0\.0\.0\.0$/,
    /^10\./,
    /^192\.168\./,
    /^172\.(1[6-9]|2[0-9]|3[0-1])\./,
    /^169\.254\./,
    /^::1$/,
    /^\[?::1\]?$/,
  ];
  return blocked.some((re) => re.test(hostname));
}

function normalizeTarget(rawInput) {
  let input = rawInput.trim();
  if (!/^https?:\/\//i.test(input)) {
    input = `https://${input}`;
  }
  const url = new URL(input);
  return url;
}

// ---------------------------------------------------------------------------
// Individual checks
// ---------------------------------------------------------------------------

function scanPort(host, port, timeoutMs = 1500) {
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let status = 'closed';

    socket.setTimeout(timeoutMs);
    socket.once('connect', () => {
      status = 'open';
      socket.destroy();
    });
    socket.once('timeout', () => {
      status = 'filtered';
      socket.destroy();
    });
    socket.once('error', () => {
      status = 'closed';
    });
    socket.once('close', () => resolve({ port, status }));

    socket.connect(port, host);
  });
}

async function scanPorts(host) {
  const results = await Promise.all(
    COMMON_PORTS.map(({ port, service }) =>
      scanPort(host, port).then((r) => ({ ...r, service }))
    )
  );
  return results.sort((a, b) => a.port - b.port);
}

function fetchHeaders(targetUrl) {
  return new Promise((resolve, reject) => {
    const lib = targetUrl.protocol === 'http:' ? http : https;
    const req = lib.request(
      targetUrl,
      { method: 'GET', timeout: 6000, headers: { 'User-Agent': 'PortfolioVulnScanner/1.0' } },
      (res) => {
        res.resume(); // discard body, we only need headers/status
        resolve({ statusCode: res.statusCode, headers: res.headers });
      }
    );
    req.on('timeout', () => req.destroy(new Error('Request timed out')));
    req.on('error', reject);
    req.end();
  });
}

function analyzeHeaders(headers) {
    const findings = [];
    for (const check of SECURITY_HEADERS) {
        if (!headers[check.header]) {
            findings.push({
                id: `header-${check.header}`,
                category: 'HTTP Security Headers',
                title: `Missing ${check.label}`,
                severity: check.severity,
                detail: check.advice,
                attacks: check.attacks || [] // <-- Added to capture the attack vectors
            });
        }
    }

    const cookies = headers['set-cookie'] || [];
    cookies.forEach((cookie, i) => {
        const lower = cookie.toLowerCase();
        
        // 1. Check for Missing Secure Flag
        if (!lower.includes('secure')) {
            findings.push({
                id: `cookie-secure-${i}`,
                category: 'Cookies',
                title: 'Cookie missing Secure flag',
                severity: 'medium',
                detail: 'Set the Secure attribute so cookies are only sent over HTTPS.',
                attacks: ['Session Hijacking (via Unencrypted HTTP)', 'Man-in-the-Middle (MitM) Packet Sniffing']
            });
        }

        // 2. Check for Missing HttpOnly Flag
        if (!lower.includes('httponly')) {
            findings.push({
                id: `cookie-httponly-${i}`,
                category: 'Cookies',
                title: 'Cookie missing HttpOnly flag',
                severity: 'medium',
                detail: 'Set the HttpOnly attribute so client-side scripts cannot read the cookie (mitigates XSS-based theft).',
                attacks: ['Cross-Site Scripting (XSS) Session Theft', 'Cookie Stealing via Malicious Scripts']
            });
        }

        // 3. Check for Missing SameSite Flag
        if (!lower.includes('samesite')) {
            findings.push({
                id: `cookie-samesite-${i}`,
                category: 'Cookies',
                title: 'Cookie missing SameSite flag',
                severity: 'low',
                detail: 'Set SameSite=Lax or Strict to reduce CSRF exposure.',
                attacks: ['Cross-Site Request Forgery (CSRF)', 'Session Riding Attacks']
            });
        }
    }); // This cleanly closes the cookies.forEach loop

    return findings;
}

function analyzeServerBanner(headers) {
  const findings = [];
  const server = headers['server'];
  const poweredBy = headers['x-powered-by'];

  if (server) {
    for (const rule of OUTDATED_SERVER_PATTERNS) {
      if (rule.pattern.test(server)) {
        findings.push({
          id: `banner-${rule.label}`,
          category: 'Server Banner',
          title: `Potentially outdated software: ${rule.label}`,
          severity: rule.severity,
          detail: rule.note,
        });
      }
    }
    findings.push({
      id: 'banner-server-disclosed',
      category: 'Server Banner',
      title: `Server header discloses software: "${server}"`,
      severity: 'info',
      detail: 'Consider suppressing or minimizing the Server header to reduce information disclosure.',
    });
  }

  if (poweredBy) {
    findings.push({
      id: 'banner-powered-by',
      category: 'Server Banner',
      title: `X-Powered-By header discloses stack: "${poweredBy}"`,
      severity: 'low',
      detail: 'Remove or mask the X-Powered-By header to reduce information disclosure.',
    });
  }

  return findings;
}

function checkTLS(hostname, port = 443, timeoutMs = 6000) {
  return new Promise((resolve) => {
    const socket = tls.connect(
      { host: hostname, port, servername: hostname, timeout: timeoutMs, rejectUnauthorized: false },
      () => {
        const cert = socket.getPeerCertificate();
        const protocol = socket.getProtocol();
        const findings = [];

        if (cert && cert.valid_to) {
          const daysLeft = Math.floor((new Date(cert.valid_to) - Date.now()) / (1000 * 60 * 60 * 24));
          if (daysLeft < 0) {
            findings.push({
              id: 'tls-expired',
              category: 'TLS / SSL',
              title: 'TLS certificate has expired',
              severity: 'critical',
              detail: `Certificate expired on ${cert.valid_to}.`,
            });
          } else if (daysLeft < 14) {
            findings.push({
              id: 'tls-expiring',
              category: 'TLS / SSL',
              title: `TLS certificate expires in ${daysLeft} day(s)`,
              severity: 'high',
              detail: `Renew soon — certificate expires on ${cert.valid_to}.`,
            });
          } else if (daysLeft < 30) {
            findings.push({
              id: 'tls-expiring-soon',
              category: 'TLS / SSL',
              title: `TLS certificate expires in ${daysLeft} day(s)`,
              severity: 'medium',
              detail: `Certificate expires on ${cert.valid_to}. Plan renewal.`,
            });
          }
        }

        if (protocol && ['TLSv1', 'TLSv1.1', 'SSLv3'].includes(protocol)) {
          findings.push({
            id: 'tls-old-protocol',
            category: 'TLS / SSL',
            title: `Outdated TLS protocol in use: ${protocol}`,
            severity: 'high',
            detail: 'Disable protocols older than TLS 1.2 (ideally require TLS 1.3).',
          });
        }

        resolve({
          ok: true,
          protocol,
          issuer: cert && cert.issuer ? cert.issuer.O || cert.issuer.CN : null,
          validFrom: cert ? cert.valid_from : null,
          validTo: cert ? cert.valid_to : null,
          findings,
        });
        socket.end();
      }
    );

    socket.once('error', (err) => {
      resolve({
        ok: false,
        error: err.message,
        findings: [
          {
            id: 'tls-connect-failed',
            category: 'TLS / SSL',
            title: 'Could not establish a TLS connection on port 443',
            severity: 'info',
            detail: 'Site may be HTTP-only, or the port is filtered. Consider serving all traffic over HTTPS.',
          },
        ],
      });
    });

    socket.once('timeout', () => {
      socket.destroy();
      resolve({ ok: false, error: 'TLS connection timed out', findings: [] });
    });
  });
}

function analyzePortFindings(ports) {
  const riskyIfOpen = {
    21: { severity: 'high', note: 'FTP transmits credentials in plaintext; prefer SFTP/FTPS.' },
    23: { severity: 'critical', note: 'Telnet is unencrypted; use SSH instead.' },
    3306: { severity: 'high', note: 'MySQL should generally not be exposed directly to the internet.' },
    3389: { severity: 'high', note: 'RDP exposed to the internet is a common ransomware entry point.' },
    5432: { severity: 'high', note: 'PostgreSQL should generally not be exposed directly to the internet.' },
    6379: { severity: 'critical', note: 'Redis has no auth by default and is frequently mass-exploited when exposed.' },
    27017: { severity: 'critical', note: 'MongoDB has been repeatedly targeted by mass-ransom scans when left open with no auth.' },
  };

  const findings = [];
  for (const p of ports) {
    if (p.status === 'open' && riskyIfOpen[p.port]) {
      const rule = riskyIfOpen[p.port];
      findings.push({
        id: `port-${p.port}`,
        category: 'Open Ports',
        title: `${p.service} (port ${p.port}) is open`,
        severity: rule.severity,
        detail: rule.note,
      });
    }
  }
  return findings;
}

function computeScore(findings) {
  let deduction = 0;
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) {
    counts[f.severity] = (counts[f.severity] || 0) + 1;
    deduction += SEVERITY_WEIGHT[f.severity] || 0;
  }
  const score = Math.max(0, 100 - deduction);
  let grade = 'A';
  if (score < 50) grade = 'F';
  else if (score < 65) grade = 'D';
  else if (score < 80) grade = 'C';
  else if (score < 90) grade = 'B';
  return { score, grade, counts };
}

async function checkDnsSecurity(host) {
    let results = { spf: 'Missing', dmarc: 'Missing' };
    
    try {
        const txtRecords = await dns.resolveTxt(host);
        const flattened = txtRecords.flat();
        if (flattened.some(record => record.includes('v=spf1'))) {
            results.spf = 'Found';
        }
    } catch (e) {
        results.spf = 'Missing';
    }

    try {
        const dmarcRecords = await dns.resolveTxt(`_dmarc.${host}`);
        const flattenedDmarc = dmarcRecords.flat();
        if (flattenedDmarc.some(record => record.includes('v=DMARC1'))) {
            results.dmarc = 'Found';
        }
    } catch (e) {
        results.dmarc = 'Missing';
    }

    return results;
}

function fetchGeoIP(hostname) {
  return new Promise((resolve) => {
    http.get(`http://ip-api.com/json/${hostname}?fields=status,country,city,isp,query`, (res) => {
      let data = '';
      res.on('data', (chunk) => data += chunk);
      res.on('end', () => {
        try {
          const parsed = JSON.parse(data);
          if (parsed.status === 'success') {
            resolve({
              ip: parsed.query,
              country: parsed.country,
              city: parsed.city,
              isp: parsed.isp
            });
          } else {
            resolve(null);
          }
        } catch { resolve(null); }
      });
    }).on('error', () => resolve(null));
  });
}

function detectWAF(headers) {
  const server = (headers['server'] || '').toLowerCase();
  
  if (headers['cf-ray'] || server.includes('cloudflare')) return { detected: true, name: 'Cloudflare' };
  if (headers['x-amz-cf-id'] || server.includes('awselb') || server.includes('amazon')) return { detected: true, name: 'AWS WAF / CloudFront' };
  if (server.includes('akamai')) return { detected: true, name: 'Akamai' };
  if (server.includes('sucuri')) return { detected: true, name: 'Sucuri' };
  if (server.includes('imperva') || server.includes('incapsula')) return { detected: true, name: 'Imperva Incapsula' };
  if (headers['x-fw-rule'] || headers['x-fw-blocked']) return { detected: true, name: 'Generic WAF' };
  
  return { detected: false, name: null };
}

// Orchestrator
// ---------------------------------------------------------------------------

async function runFullScan(rawInput) {
  const targetUrl = normalizeTarget(rawInput);
  const hostname = targetUrl.hostname;

  if (isBlockedHost(hostname)) {
    const err = new Error('Scanning internal/private/loopback addresses is not allowed in this demo.');
    err.code = 'BLOCKED_TARGET';
    throw err;
  }

  // Resolve DNS up front so we fail fast with a clear error on bad hosts.
  await dns.lookup(hostname);

  const [ports, headerResult, tlsResult, dnsSecurityResult, geoIpResult] = await Promise.all([
        scanPorts(hostname),
        fetchHeaders(targetUrl).catch((err) => ({ error: err.message, headers: {}, statusCode: null })),
        checkTLS(hostname),
        checkDnsSecurity(hostname), // <-- Adds our new function here
        fetchGeoIP(hostname) // <-- GeoIP fetch
    ]);

  const headerFindings = headerResult.headers ? analyzeHeaders(headerResult.headers) : [];
  const bannerFindings = headerResult.headers ? analyzeServerBanner(headerResult.headers) : [];
  const portFindings = analyzePortFindings(ports);
  const tlsFindings = tlsResult.findings || [];
const dnsFindings = dnsSecurityResult || { spf: 'Missing', dmarc: 'Missing' };
  const allFindings = [...tlsFindings, ...portFindings, ...headerFindings, ...bannerFindings].sort(
    (a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity)
  );

  const { score, grade, counts } = computeScore(allFindings);
  const wafResult = headerResult.headers ? detectWAF(headerResult.headers) : { detected: false, name: null };

  return {
    target: targetUrl.href,
    hostname,
        scannedAt: new Date().toISOString(),
        httpStatus: headerResult.statusCode || null,
        httpError: headerResult.error || null,
        score,
        grade,
        counts,
        findings: allFindings,
        dns: dnsFindings, 
        ports,
        geoIp: geoIpResult,
        waf: wafResult,
        tls: {
      ok: tlsResult.ok,
      protocol: tlsResult.protocol || null,
      issuer: tlsResult.issuer || null,
      validFrom: tlsResult.validFrom || null,
      validTo: tlsResult.validTo || null,
      error: tlsResult.error || null,
    },
   rawHeaders: headerResult.headers || {},
    }
}

module.exports = { runFullScan };
