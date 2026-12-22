(function () {
  const cfg = document.getElementById('hash-config-panel');
  const startBtn = document.getElementById('hash-start-btn');
  const cancelBtn = document.getElementById('hm-cancel-btn');
  const msgBox = document.getElementById('hash-msg-box');

  function showMsg(text, isErr) {
    if (!msgBox) return;
    msgBox.textContent = text;
    msgBox.className = 'alert-box ' + (isErr ? 'alert-error' : 'alert-success');
    msgBox.hidden = false;
  }

  let activeJobRef = null;
  let pollTimer = null;

  async function pollJob(tabToken, jobRef) {
    const res = await fetch(`/api/examiner/hash/jobs/${jobRef}/status?tab=${encodeURIComponent(tabToken)}`);
    const data = await res.json();
    if (!res.ok) return;

    document.getElementById('hm-status').textContent = data.status;
    document.getElementById('hm-bar').style.width = `${data.percent}%`;
    document.getElementById('hm-bytes').textContent = `${data.processed_bytes.toLocaleString()} / ${data.total_bytes.toLocaleString()} bytes (${data.percent}%)`;
    document.getElementById('hm-speed').textContent = data.speed_mbps ? `${data.speed_mbps} MB/s` : '';

    if (data.status === 'Completed') {
      clearInterval(pollTimer);
      cancelBtn.hidden = true;
      startBtn.disabled = false;
      if (data.sha256_result) document.getElementById('val-sha256').textContent = data.sha256_result;
      if (data.sha512_result) document.getElementById('val-sha512').textContent = data.sha512_result;
      showMsg(`Hashing completed in ${data.duration_sec}s (${data.job_ref}).`, false);
    } else if (data.status === 'Failed' || data.status === 'Cancelled') {
      clearInterval(pollTimer);
      cancelBtn.hidden = true;
      startBtn.disabled = false;
      showMsg(data.error_message || `Hash job ${data.status}.`, true);
    }
  }

  if (cfg && startBtn) {
    const tabToken = cfg.getAttribute('data-tab-token');
    const evDbId = parseInt(cfg.getAttribute('data-ev-db-id'), 10);

    startBtn.addEventListener('click', async () => {
      startBtn.disabled = true;
      const res = await fetch(`/api/examiner/hash/start?tab=${encodeURIComponent(tabToken)}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          evidence_db_id: evDbId,
          algorithm: document.getElementById('hash-algo').value,
          operation_mode: document.getElementById('hash-mode').value,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        showMsg(data.error || 'Failed to start hashing.', true);
        startBtn.disabled = false;
        return;
      }
      activeJobRef = data.job_ref;
      cancelBtn.hidden = false;
      pollTimer = setInterval(() => pollJob(tabToken, activeJobRef), 400);
      pollJob(tabToken, activeJobRef);
    });

    if (cancelBtn) {
      cancelBtn.addEventListener('click', async () => {
        if (!activeJobRef) return;
        await fetch(`/api/examiner/hash/jobs/${activeJobRef}/cancel?tab=${encodeURIComponent(tabToken)}`, { method: 'POST' });
      });
    }
  }

  const cmpPanel = document.getElementById('hash-compare-panel');
  const cmpBtn = document.getElementById('cmp-run-btn');
  if (cmpPanel && cmpBtn) {
    const tabToken = cmpPanel.getAttribute('data-tab-token');
    cmpBtn.addEventListener('click', async () => {
      const box = document.getElementById('cmp-result-box');
      const res = await fetch(`/api/examiner/hash/compare?tab=${encodeURIComponent(tabToken)}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          evidence_db_id: parseInt(document.getElementById('cmp-ev-id').value, 10),
          expected_sha256: document.getElementById('cmp-sha256').value,
          expected_sha512: document.getElementById('cmp-sha512').value,
        }),
      });
      const data = await res.json();
      box.hidden = false;
      box.textContent = `${data.result}: ${data.detail || ''}`;
      box.className = 'alert-box ' + (data.result === 'MATCH' ? 'alert-success' : 'alert-error');
    });
  }
})();
