(function () {
  const root = document.getElementById('iv-root');
  if (!root) return;
  const tabToken = root.getAttribute('data-tab-token') || '';
  const alertBox = document.getElementById('iv-alert-box');

  function showAlert(msg, isErr) {
    if (!alertBox) return;
    alertBox.textContent = msg;
    alertBox.className = 'alert-box ' + (isErr ? 'alert-error' : 'alert-success');
    alertBox.hidden = false;
  }

  const modeSelect = document.getElementById('iv-mode-select');
  const copyGroup = document.getElementById('iv-copy-group');
  if (modeSelect && copyGroup) {
    modeSelect.addEventListener('change', () => {
      copyGroup.hidden = modeSelect.value !== 'MODE_02_COPY';
    });
  }

  function renderLiveResult(data) {
    const box = document.getElementById('iv-live-result');
    if (!box) return;
    box.hidden = false;
    const ok = data.overall_result === 'INTEGRITY_VERIFIED';
    box.innerHTML = `
      <div class="ws-panel" style="border-color:${ok ? '#10B981' : '#EF4444'};">
        <h3 style="color:${ok ? '#10B981' : '#F59E0B'}; margin-bottom:6px;">${data.overall_result} — ${data.verification_ref}</h3>
        <p style="font-size:0.84rem; margin-bottom:8px;">${data.result_summary}</p>
        <div style="font-size:0.8rem; font-family:var(--font-mono); word-break:break-all;">
          Original SHA-256: ${data.original_sha256 || '—'}<br>
          Recalculated SHA-256: ${data.recalculated_sha256 || '—'}<br>
          On-Chain Commitment: ${data.on_chain_commitment || '—'}
        </div>
        <div style="margin-top:10px; display:flex; gap:8px;">
          <a href="?tab=${encodeURIComponent(tabToken)}&vtab=comparison" class="btn ws-btn-role">Open Three-Way Comparison</a>
        </div>
      </div>`;
  }

  const form = document.getElementById('iv-run-form');
  if (form) {
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const chk = document.getElementById('iv-confirm-chk');
      if (!chk || !chk.checked) {
        showAlert('Please confirm read-only streaming verification before starting.', true);
        return;
      }
      const evId = parseInt(document.getElementById('iv-ev-select').value, 10);
      const mode = modeSelect.value;
      const net = document.getElementById('iv-net-select').value;
      const purpose = document.getElementById('iv-purpose').value;
      const btn = document.getElementById('iv-start-btn');
      btn.disabled = true;

      try {
        let res;
        if (mode === 'MODE_02_COPY') {
          const fileInput = document.getElementById('iv-copy-file');
          if (!fileInput.files.length) {
            showAlert('Select an independent E01/DD copy file.', true);
            btn.disabled = false;
            return;
          }
          const fd = new FormData();
          fd.append('evidence_db_id', String(evId));
          fd.append('mode', mode);
          fd.append('network', net);
          fd.append('purpose', purpose);
          fd.append('copy_file', fileInput.files[0]);
          res = await fetch(`/api/integrity/verify?tab=${encodeURIComponent(tabToken)}`, { method: 'POST', body: fd });
        } else {
          res = await fetch(`/api/integrity/verify?tab=${encodeURIComponent(tabToken)}`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ evidence_db_id: evId, mode, network: net, purpose, synchronous: true }),
          });
        }
        const data = await res.json();
        if (!res.ok) {
          showAlert(data.error || 'Verification failed.', true);
          btn.disabled = false;
          return;
        }
        renderLiveResult(data);
        showAlert(`Verification ${data.verification_ref} finished: ${data.overall_result}`, data.overall_result !== 'INTEGRITY_VERIFIED');
      } catch (err) {
        showAlert('Verification request failed.', true);
      } finally {
        btn.disabled = false;
      }
    });
  }

  // Demo Scenarios A/B/C
  [
    ['iv-demo-valid', 'valid'],
    ['iv-demo-mismatch', 'mismatch'],
    ['iv-demo-unavail', 'unavailable'],
  ].forEach(([id, scen]) => {
    const el = document.getElementById(id);
    if (!el) return;
    el.addEventListener('click', async () => {
      el.disabled = true;
      const res = await fetch(`/api/integrity/demo/${scen}?tab=${encodeURIComponent(tabToken)}`, { method: 'POST' });
      const data = await res.json();
      el.disabled = false;
      if (!res.ok) { showAlert(data.error || 'Demo failed.', true); return; }
      window.location.href = `?tab=${encodeURIComponent(tabToken)}&vtab=comparison&evidence_id=${encodeURIComponent(data.evidence_id)}`;
    });
  });

  // Verification PDF Generation
  document.querySelectorAll('.iv-gen-report-btn').forEach(btn => {
    btn.addEventListener('click', async () => {
      const vref = btn.getAttribute('data-vref');
      btn.disabled = true;
      const res = await fetch(`/api/integrity/report?tab=${encodeURIComponent(tabToken)}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ verification_ref: vref }),
      });
      const data = await res.json();
      btn.disabled = false;
      if (!res.ok) { showAlert(data.error || 'Report generation failed.', true); return; }
      showAlert(`Verification Report ${data.report_id} (${data.version_label}) generated with QR ref ${data.verification_ref}.`, false);
    });
  });
})();
