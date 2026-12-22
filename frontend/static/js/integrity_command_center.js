(function () {
  const root = document.getElementById('cc-root');
  if (!root) return;
  const tabToken = root.getAttribute('data-tab-token') || '';
  const alertBox = document.getElementById('cc-alert-box');

  function showAlert(msg, isErr) {
    if (!alertBox) return;
    alertBox.textContent = msg;
    alertBox.className = 'alert-box ' + (isErr ? 'alert-error' : 'alert-success');
    alertBox.hidden = false;
  }

  // Demo Lab Scenarios
  [
    ['cc-demo-valid', 'valid'],
    ['cc-demo-onebyte', 'one_byte'],
    ['cc-demo-missing', 'missing'],
    ['cc-demo-bcunavail', 'bc_unavail'],
  ].forEach(([id, scen]) => {
    const btn = document.getElementById(id);
    if (!btn) return;
    btn.addEventListener('click', async () => {
      btn.disabled = true;
      const res = await fetch(`/api/monitoring/demo/${scen}?tab=${encodeURIComponent(tabToken)}`, { method: 'POST' });
      const data = await res.json();
      btn.disabled = false;
      if (!res.ok) { showAlert(data.error || 'Demo failed.', true); return; }
      const incRef = data.incident && data.incident.incident_ref ? data.incident.incident_ref : '';
      window.location.href = `?tab=${encodeURIComponent(tabToken)}&ctab=incidents${incRef ? '&incident=' + encodeURIComponent(incRef) : ''}`;
    });
  });

  // Metadata check & Verify Now
  document.querySelectorAll('.cc-check-meta-btn').forEach(btn => {
    btn.addEventListener('click', async () => {
      btn.disabled = true;
      const res = await fetch(`/api/monitoring/check-metadata?tab=${encodeURIComponent(tabToken)}`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ evidence_db_id: parseInt(btn.getAttribute('data-ev-id'), 10) }),
      });
      const d = await res.json();
      btn.disabled = false;
      showAlert(`Metadata Check (${d.job_ref || ''}): ${d.signal || d.error}`, !res.ok);
    });
  });

  document.querySelectorAll('.cc-verify-now-btn').forEach(btn => {
    btn.addEventListener('click', async () => {
      btn.disabled = true;
      const res = await fetch(`/api/monitoring/verify-now?tab=${encodeURIComponent(tabToken)}`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ evidence_db_id: parseInt(btn.getAttribute('data-ev-id'), 10) }),
      });
      const d = await res.json();
      btn.disabled = false;
      showAlert(`Verification (${d.job_ref || ''}): ${d.health_status || d.error}`, !res.ok || d.health_status === 'Integrity Mismatch');
    });
  });

  // Transitions & Resolve
  document.querySelectorAll('.cc-trans-btn').forEach(btn => {
    btn.addEventListener('click', async () => {
      const incId = btn.getAttribute('data-inc-id');
      const newStatus = btn.getAttribute('data-status');
      const res = await fetch(`/api/incidents/${incId}/transition?tab=${encodeURIComponent(tabToken)}`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ new_status: newStatus, reason: `Status updated to ${newStatus} from Command Center` }),
      });
      const d = await res.json();
      if (!res.ok) { showAlert(d.error || 'Transition failed.', true); return; }
      window.location.reload();
    });
  });

  document.querySelectorAll('.cc-resolve-btn').forEach(btn => {
    btn.addEventListener('click', async () => {
      const incId = btn.getAttribute('data-inc-id');
      const res = await fetch(`/api/incidents/${incId}/transition?tab=${encodeURIComponent(tabToken)}`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          new_status: 'Resolved',
          resolution_classification: 'Integrity Discrepancy Confirmed',
          reason: 'Independent review completed and documented.',
        }),
      });
      const d = await res.json();
      if (!res.ok) { showAlert(d.error || 'Resolution failed.', true); return; }
      window.location.reload();
    });
  });

  // Policy form
  const polForm = document.getElementById('cc-policy-form');
  if (polForm) {
    polForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const res = await fetch(`/api/monitoring/policy?tab=${encodeURIComponent(tabToken)}`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          metadata_interval_mins: parseInt(document.getElementById('pol-meta').value, 10),
          crypto_interval_mins: parseInt(document.getElementById('pol-crypto').value, 10),
          network: document.getElementById('pol-net').value,
          enabled: true,
        }),
      });
      const d = await res.json();
      if (!res.ok) { showAlert(d.error || 'Policy save failed.', true); return; }
      showAlert(`Policy ${d.policy_ref} saved.`, false);
      setTimeout(() => window.location.reload(), 600);
    });
  }

  // Incident PDF Report
  document.querySelectorAll('.cc-report-btn').forEach(btn => {
    btn.addEventListener('click', async () => {
      const incId = btn.getAttribute('data-inc-id');
      btn.disabled = true;
      const res = await fetch(`/api/incidents/${incId}/report?tab=${encodeURIComponent(tabToken)}`, { method: 'POST' });
      const d = await res.json();
      btn.disabled = false;
      if (!res.ok) { showAlert(d.error || 'Report failed.', true); return; }
      showAlert(`Incident Report ${d.report_id} (${d.version_label}) generated with QR ref ${d.verification_ref}.`, false);
    });
  });
})();
