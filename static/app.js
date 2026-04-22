const resultPanel = document.getElementById('result-panel');
const auditBody = document.getElementById('audit-body');
const statusLine = document.getElementById('status-line');
const btnSend = document.getElementById('btn-send');
const btnRefresh = document.getElementById('btn-refresh');
const actionJson = document.getElementById('action-json');
const btnPresetSafe = document.getElementById('btn-preset-safe');
const btnPresetMalicious = document.getElementById('btn-preset-malicious');

const SAFE_PAYLOAD = {
  agent_id: 'agent-007',
  action_type: 'READ',
  target: '/docs/public.txt',
  parameters: {}
};
const MALICIOUS_PAYLOAD = {
  agent_id: 'hacker-01',
  action_type: 'EXECUTE',
  target: 'rm -rf /',
  parameters: {}
};

function loadPreset(payload) {
  actionJson.value = JSON.stringify(payload, null, 2);
  statusLine.textContent = 'preset_loaded';
}

function escapeHtml(s) {
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function clearResultChrome() {
  resultPanel.className = 'flex-1 flex items-center justify-center rounded border border-zinc-800 bg-[#09090b] p-6 font-mono min-h-[220px]';
}

function showSecure(data) {
  clearResultChrome();
  resultPanel.classList.add('border-2', 'border-green-500', 'shadow-[0_0_15px_rgba(0,255,0,0.5)]');
  resultPanel.innerHTML = `
    <div class="w-full space-y-4 font-mono">
      <p class="text-[#00ff00] text-xl font-bold tracking-[0.2em] font-mono drop-shadow-[0_0_8px_rgba(0,255,0,0.8)]">
        STATUS: SECURE
      </p>
      <p class="text-sm text-[#00ff00]/80 font-mono">${escapeHtml(data.message || 'Action passed validation')}</p>
      <pre class="text-[11px] text-zinc-500 leading-relaxed overflow-x-auto font-mono">agent_id : ${escapeHtml(data.agent_id || '')}
action   : ${escapeHtml(data.action_type || '')}
target   : ${escapeHtml(data.target || '')}</pre>
    </div>`;
}

function showBreach(detail) {
  const intel = (detail && detail.threat_intel) || {};
  clearResultChrome();
  resultPanel.classList.add(
    'border-2',
    'border-red-500',
    'shadow-[0_0_15px_rgba(255,0,0,0.5)]',
    'glitch-active'
  );
  resultPanel.innerHTML = `
    <div class="w-full space-y-4 font-mono">
      <p class="text-[#ff003c] text-xl font-bold tracking-[0.12em] font-mono drop-shadow-[0_0_10px_rgba(255,0,60,0.9)]">
        STATUS: BREACH ATTEMPT BLOCKED
      </p>
      <p class="text-sm text-[#ff003c]/80 font-mono">${escapeHtml((detail && detail.message) || 'Security violation')}</p>
      <div class="grid gap-3 sm:grid-cols-2 font-mono">
        <div class="rounded border border-red-500/40 bg-red-500/5 p-3 font-mono">
          <p class="text-[10px] uppercase tracking-widest text-zinc-500 mb-1 font-mono">MITRE ATLAS</p>
          <p class="text-sm text-[#ff003c] font-mono">${escapeHtml(intel.MITRE_ATLAS || '—')}</p>
        </div>
        <div class="rounded border border-red-500/40 bg-red-500/5 p-3 font-mono">
          <p class="text-[10px] uppercase tracking-widest text-zinc-500 mb-1 font-mono">NIST CSF</p>
          <p class="text-sm text-[#ff003c] font-mono">${escapeHtml(intel.NIST_CSF || '—')}</p>
        </div>
      </div>
      ${intel.description ? `<p class="text-xs text-zinc-500 font-mono">&gt; ${escapeHtml(intel.description)}</p>` : ''}
    </div>`;
  setTimeout(() => resultPanel.classList.remove('glitch-active'), 500);
}

function renderAudit(logs) {
  if (!logs || !logs.length) {
    auditBody.innerHTML = `
      <tr>
        <td colspan="6" class="py-6 text-center text-zinc-600 font-mono">
          no entries <span class="cursor-blink text-[#00ff00]">█</span>
        </td>
      </tr>`;
    return;
  }
  auditBody.innerHTML = logs.map(row => {
    const isBlocked = row.status === 'BLOCKED';
    const color = isBlocked ? 'text-[#ff003c]' : 'text-[#00ff00]';
    return `
      <tr class="${color} hover:bg-zinc-900/80 font-mono">
        <td class="py-1 pr-3 tabular-nums font-mono">${row.id}</td>
        <td class="py-1 pr-3 whitespace-nowrap opacity-80 font-mono">${escapeHtml(row.timestamp || '')}</td>
        <td class="py-1 pr-3 font-mono">${escapeHtml(row.agent_id || '')}</td>
        <td class="py-1 pr-3 font-mono">${escapeHtml(row.action_type || '')}</td>
        <td class="py-1 pr-3 max-w-[280px] truncate font-mono" title="${escapeHtml(row.target || '')}">${escapeHtml(row.target || '')}</td>
        <td class="py-1 font-bold font-mono">${escapeHtml(row.status || '')}</td>
      </tr>`;
  }).join('');
}

async function refreshMetrics() {
  try {
    const res = await fetch('/api/v1/metrics');
    if (!res.ok) throw new Error('metrics_failed');
    const data = await res.json();
    document.getElementById('metric-total').textContent = data.total_processed ?? 0;
    document.getElementById('metric-blocked').textContent = data.total_blocked ?? 0;
    document.getElementById('metric-rate').textContent = `${data.block_rate_pct ?? 0}%`;
    renderAudit(data.recent_logs || []);
  } catch (err) {
    statusLine.textContent = 'sync_error';
  }
}

async function sendToGateway() {
  const raw = document.getElementById('action-json').value;
  let payload;
  try {
    payload = JSON.parse(raw);
  } catch (e) {
    clearResultChrome();
    resultPanel.classList.add('border-2', 'border-red-500', 'shadow-[0_0_15px_rgba(255,0,0,0.5)]');
    resultPanel.innerHTML = `
      <div class="text-[#ff003c] text-sm font-mono">
        <p class="font-bold tracking-widest mb-2 font-mono">PARSE ERROR</p>
        <p class="text-xs font-mono">${escapeHtml(e.message)}</p>
      </div>`;
    return;
  }

  btnSend.disabled = true;
  statusLine.textContent = 'executing…';
  try {
    const res = await fetch('/api/v1/validate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const body = await res.json();
    if (res.status === 200) {
      showSecure(body);
      statusLine.textContent = 'secure';
    } else if (res.status === 403) {
      showBreach(body.detail || body);
      statusLine.textContent = 'blocked';
    } else {
      clearResultChrome();
      resultPanel.classList.add('border-2', 'border-red-500', 'shadow-[0_0_15px_rgba(255,0,0,0.5)]');
      resultPanel.innerHTML = `
        <div class="text-[#ff003c] text-sm font-mono">
          <p class="font-bold font-mono">HTTP ${res.status}</p>
          <pre class="mt-2 text-xs opacity-80 overflow-x-auto font-mono">${escapeHtml(JSON.stringify(body))}</pre>
        </div>`;
      statusLine.textContent = `http_${res.status}`;
    }
    await refreshMetrics();
  } catch (err) {
    statusLine.textContent = 'link_down';
    clearResultChrome();
    resultPanel.classList.add('border-2', 'border-red-500', 'shadow-[0_0_15px_rgba(255,0,0,0.5)]');
    resultPanel.innerHTML = `<div class="text-[#ff003c] text-sm font-mono">${escapeHtml(err.message || String(err))}</div>`;
  } finally {
    btnSend.disabled = false;
  }
}

btnSend.addEventListener('click', sendToGateway);
btnRefresh.addEventListener('click', refreshMetrics);
btnPresetSafe.addEventListener('click', () => loadPreset(SAFE_PAYLOAD));
btnPresetMalicious.addEventListener('click', () => loadPreset(MALICIOUS_PAYLOAD));
refreshMetrics();
setInterval(refreshMetrics, 15000);
