const API_BASE = 'http://localhost:4000';

const form = document.getElementById('scanForm');
const input = document.getElementById('targetInput');
const btn = document.getElementById('scanBtn');
const errorMsg = document.getElementById('errorMsg');
const consoleSection = document.getElementById('consoleSection');
const consoleLog = document.getElementById('consoleLog');
const resultsSection = document.getElementById('results');
const apiStatus = document.getElementById('apiStatus');

const SEVERITY_COLOR = {
  critical: 'var(--critical)',
  high: 'var(--high)',
  medium: 'var(--medium)',
  low: 'var(--low)',
  info: 'var(--info)',
};

const STEPS = [
  'RESOLVING TARGET HOST ALIASES...',
  'FETCHING GEO-LOCATION & ISP METADATA...',
  'PROBING TCP/UDP PORTS [0-65535]...',
  'INTERCEPTING HTTP RESPONSE HEADERS...',
  'INSPECTING PACKETS FOR WAF SIGNATURES...',
  'EXTRACTING SERVER BANNER & METADATA...',
  'NEGOTIATING TLS HANDSHAKE & CYPHER SUITES...',
  'ANALYZING VULNERABILITY MATRICES...',
];

let lastReport = null; // Store for CSV export

/* --- System Clock --- */
function updateClock() {
  const el = document.getElementById('sysTime');
  if (!el) return;
  const now = new Date();
  const timeStr = now.toLocaleTimeString([], { hour12: false });
  el.textContent = `${timeStr} LOCAL`;
}
setInterval(updateClock, 1000);
updateClock();

init();

async function init() {
  try {
    const res = await fetch(`${API_BASE}/api/health`);
    if (res.ok) {
      apiStatus.innerHTML = '<span class="status-pulse" style="background:var(--neon-green);box-shadow:0 0 8px var(--neon-green)"></span> <span class="status-text" style="color:var(--neon-green)">API: ONLINE</span>';
      return;
    }
    throw new Error('not ok');
  } catch {
    apiStatus.innerHTML = '<span class="status-pulse" style="background:var(--neon-red);box-shadow:0 0 8px var(--neon-red)"></span> <span class="status-text" style="color:var(--neon-red)">API: OFFLINE</span>';
  }
}

form.addEventListener('submit', async (e) => {
  e.preventDefault();
  const target = input.value.trim();
  if (!target) return;

  errorMsg.textContent = '';
  resultsSection.hidden = true;
  consoleSection.hidden = false;
  consoleLog.innerHTML = '';
  btn.disabled = true;
  btn.querySelector('.scan-btn-label').textContent = 'SCAN_IN_PROGRESS';

  // Run visual typing animation & real network request concurrently
  const stepPromise = playSteps();
  const scanPromise = runScan(target);

  const [, result] = await Promise.all([stepPromise, scanPromise]);

  btn.disabled = false;
  btn.querySelector('.scan-btn-label').textContent = 'RUN_SCAN';

  if (result.error) {
    errorMsg.textContent = result.error;
    typeLine('ERR', result.error, 'err');
    return;
  }

  typeLine('SYS', 'RECON COMPLETE. GENERATING REPORT...', 'ok');
  
  setTimeout(() => {
    lastReport = result.data; // Save for export
    renderReport(result.data);
    resultsSection.hidden = false;
    resultsSection.scrollIntoView({ behavior: 'smooth', block: 'start' });
    
    // Trigger gauge animation
    setTimeout(() => {
      animateGauge(result.data.score, result.data.grade);
    }, 100);
  }, 800);
});

// CSV Export Logic
document.getElementById('downloadBtn').addEventListener('click', () => {
  if (!lastReport) return;
  
  let csv = 'Severity,Title,Category,Detail\n';
  lastReport.findings.forEach(f => {
    // Escape quotes for CSV
    const title = `"${f.title.replace(/"/g, '""')}"`;
    const detail = `"${f.detail.replace(/"/g, '""')}"`;
    csv += `${f.severity},${title},${f.category},${detail}\n`;
  });
  
  const blob = new Blob([csv], { type: 'text/csv' });
  const url = window.URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.setAttribute('hidden', '');
  a.setAttribute('href', url);
  a.setAttribute('download', `recon_${lastReport.hostname}.csv`);
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
});

/* --- Typing Animation for Console --- */
function playSteps() {
  return new Promise((resolve) => {
    let i = 0;
    const tick = async () => {
      if (i >= STEPS.length) return resolve();
      await typeLine(`0${i + 1}`, STEPS[i]);
      i += 1;
      setTimeout(tick, 400 + Math.random() * 300);
    };
    tick();
  });
}

function typeLine(tag, text, cssClass = '') {
  return new Promise((resolve) => {
    const line = document.createElement('div');
    line.className = 'console-line ' + cssClass;
    line.innerHTML = `<span class="tag">[${tag}]</span><span class="text"></span>`;
    consoleLog.appendChild(line);
    
    const textSpan = line.querySelector('.text');
    let charIdx = 0;
    
    const typeChar = () => {
      if (charIdx < text.length) {
        textSpan.textContent += text.charAt(charIdx);
        charIdx++;
        consoleLog.scrollTop = consoleLog.scrollHeight;
        setTimeout(typeChar, 10 + Math.random() * 20); // typing speed
      } else {
        resolve();
      }
    };
    typeChar();
  });
}

async function runScan(target) {
  try {
    const res = await fetch(`${API_BASE}/api/scan`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ target }),
    });
    const data = await res.json();
    if (!res.ok) {
      return { error: data.error || 'Scan failed.' };
    }
    return { data };
  } catch (err) {
    return { error: 'Could not reach backend at ' + API_BASE };
  }
}

/* --- Count Up Animation --- */
function animateValue(obj, start, end, duration) {
  let startTimestamp = null;
  const step = (timestamp) => {
    if (!startTimestamp) startTimestamp = timestamp;
    const progress = Math.min((timestamp - startTimestamp) / duration, 1);
    obj.innerHTML = Math.floor(progress * (end - start) + start);
    if (progress < 1) {
      window.requestAnimationFrame(step);
    } else {
      obj.innerHTML = end;
    }
  };
  window.requestAnimationFrame(step);
}

function animateGauge(score, grade) {
  const circumference = 440; // Approx 2*PI*70
  const offset = circumference - (score / 100) * circumference;
  
  const gaugeFill = document.getElementById('gaugeFill');
  gaugeFill.style.strokeDashoffset = offset;
  gaugeFill.style.stroke = gradeColor(grade);
  
  const gradeEl = document.getElementById('gaugeGrade');
  gradeEl.textContent = grade;
  gradeEl.style.color = gradeColor(grade);
  gradeEl.style.textShadow = `0 0 15px ${gradeColor(grade)}`;
  
  const scoreEl = document.getElementById('gaugeScore');
  animateValue(scoreEl, 0, score, 1000);
}

function renderReport(report) {
  // Target Meta
  document.getElementById('reportTarget').textContent = report.hostname.toUpperCase();
  document.getElementById('reportSub').textContent =
    `TARGET: ${report.target} // SCANNED: ${new Date(report.scannedAt).toISOString()} // HTTP: ${report.httpStatus || 'N/A'}`;

  // Counts (Chips)
  const countsEl = document.getElementById('counts');
  countsEl.innerHTML = '';
  ['critical', 'high', 'medium', 'low', 'info'].forEach((sev) => {
    const n = report.counts[sev] || 0;
    if (!n) return;
    const chip = document.createElement('div');
    chip.className = 'count-chip';
    chip.style.borderColor = SEVERITY_COLOR[sev];
    chip.innerHTML = `
      <div style="width:4px;height:24px;background:${SEVERITY_COLOR[sev]};box-shadow:0 0 8px ${SEVERITY_COLOR[sev]}"></div>
      <div>
        <div class="chip-val count-anim" data-val="${n}">0</div>
        <div class="chip-lbl" style="color:${SEVERITY_COLOR[sev]}">${sev}</div>
      </div>
    `;
    countsEl.appendChild(chip);
    animateValue(chip.querySelector('.count-anim'), 0, n, 800);
  });

  // Findings List
  const findingsList = document.getElementById('findingsList');
  findingsList.innerHTML = '';
  if (report.findings.length === 0) {
    findingsList.innerHTML = '<div style="color:var(--neon-green); font-family:var(--mono);">[+] ZERO VULNERABILITIES DETECTED.</div>';
  } else {
    report.findings.forEach((f) => {
      const el = document.createElement('div');
      el.className = `finding sev-${f.severity}`;
      
      const attacksHtml = f.attacks && f.attacks.length > 0 
        ? `<div style="margin-top: 12px; display: flex; flex-wrap: wrap; gap: 8px;">
            ${f.attacks.map(attack => `
                <span style="background: rgba(255, 42, 85, 0.1); color: var(--neon-red); border: 1px solid rgba(255, 42, 85, 0.4); padding: 2px 8px; border-radius: 2px; font-size: 10px; font-family: var(--mono); text-transform: uppercase;">
                    ⚠ ${escapeHtml(attack)}
                </span>
            `).join('')}
           </div>`
        : '';

      el.innerHTML = `
        <div class="sev-badge" style="background:${SEVERITY_COLOR[f.severity]}22; color:${SEVERITY_COLOR[f.severity]}; border-color:${SEVERITY_COLOR[f.severity]}">
            ${escapeHtml(f.severity)}
        </div>
        <div class="finding-body">
            <div class="finding-title" style="color:${SEVERITY_COLOR[f.severity]}">${escapeHtml(f.title)}</div>
            <div class="finding-detail">${escapeHtml(f.detail)}</div>
            ${attacksHtml}
            <div class="finding-category">// ${escapeHtml(f.category)}</div>
        </div>`;
      findingsList.appendChild(el);
    });
  }

  // Ports Grid
  const portsGrid = document.getElementById('portsGrid');
  portsGrid.innerHTML = '';
  report.ports.forEach((p) => {
    const row = document.createElement('div');
    row.className = 'port-row';
    const color = p.status === 'open' ? 'var(--neon-red)' : p.status === 'filtered' ? 'var(--neon-amber)' : 'var(--text-faint)';
    row.innerHTML = `
      <div>
        <span class="port-num">${p.port}</span>
        <span class="port-srv">// ${escapeHtml(p.service.toUpperCase())}</span>
      </div>
      <div class="port-status" style="color:${color}; text-shadow:0 0 5px ${color}">
        [${p.status}]
      </div>`;
    portsGrid.appendChild(row);
  });

  // TLS Info
  const tlsInfo = document.getElementById('tlsInfo');
  if (report.tls.ok) {
    tlsInfo.innerHTML = `
      <div>PROTOCOL  : <b>${escapeHtml(report.tls.protocol || 'UNKNOWN')}</b></div>
      <div>ISSUER    : <b>${escapeHtml(report.tls.issuer || 'UNKNOWN')}</b></div>
      <div>VALID_FROM: <b>${escapeHtml(report.tls.validFrom || '---')}</b></div>
      <div>VALID_TO  : <b>${escapeHtml(report.tls.validTo || '---')}</b></div>`;
  } else {
    tlsInfo.innerHTML = `<div style="color:var(--neon-red)">[!] TLS HANDSHAKE FAILED OR UNAVAILABLE</div>`;
  }

  // Advanced Info (Geo-IP & WAF)
  const advancedInfo = document.getElementById('advancedInfo');
  advancedInfo.style.display = 'flex';
  
  if (report.geoIp) {
    document.getElementById('geoText').textContent = `${escapeHtml(report.geoIp.city)}, ${escapeHtml(report.geoIp.country)}`;
    document.getElementById('geoIsp').textContent = escapeHtml(report.geoIp.isp || '');
  } else {
    document.getElementById('geoText').textContent = 'UNKNOWN LOCATION';
  }

  const wafBadge = document.getElementById('wafBadge');
  if (report.waf && report.waf.detected) {
    wafBadge.style.display = 'block';
    document.getElementById('wafName').textContent = escapeHtml(report.waf.name);
  } else {
    wafBadge.style.display = 'none';
  }
  
  // Show Download Button
  document.getElementById('downloadBtn').style.display = 'flex';
}

function gradeColor(grade) {
  if (grade === 'A') return 'var(--neon-green)';
  if (grade === 'B') return 'var(--neon-cyan)';
  if (grade === 'C') return 'var(--neon-amber)';
  if (grade === 'D') return 'var(--neon-red)';
  return 'var(--neon-red)';
}

function escapeHtml(str) {
  const div = document.createElement('div');
  div.textContent = str;
  return div.innerHTML;
}
