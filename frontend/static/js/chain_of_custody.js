(function () {
  const root = document.getElementById('coc-root');
  if (!root) return;
  const tabToken = root.getAttribute('data-tab-token') || '';
  const alertBox = document.getElementById('coc-alert-box');

  function showAlert(msg, isErr) {
    if (!alertBox) return;
    alertBox.textContent = msg;
    alertBox.className = 'alert-box ' + (isErr ? 'alert-error' : 'alert-success');
    alertBox.hidden = false;
  }

  const trfForm = document.getElementById('coc-transfer-form');
  if (trfForm) {
    trfForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const res = await fetch(`/api/custody/transfer?tab=${encodeURIComponent(tabToken)}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          evidence_db_id: parseInt(document.getElementById('coc-ev-select').value, 10),
          to_user_id: parseInt(document.getElementById('coc-to-select').value, 10),
          purpose: document.getElementById('coc-purpose').value,
          transfer_type: document.getElementById('coc-type').value,
          condition_at_send: document.getElementById('coc-cond').value,
          destination_location: document.getElementById('coc-loc').value,
          location: document.getElementById('coc-loc').value,
          require_integrity_check: document.getElementById('coc-preverify-chk').checked,
        }),
      });
      const d = await res.json();
      if (!res.ok) { showAlert(d.error || 'Transfer failed.', true); return; }
      showAlert(`Transfer ${d.transfer_ref} requested (Pre-check: ${d.pre_verification_status}).`, false);
      setTimeout(() => window.location.reload(), 600);
    });
  }

  document.querySelectorAll('.coc-accept-btn').forEach(btn => {
    btn.addEventListener('click', async () => {
      const id = btn.getAttribute('data-trf-id');
      const res = await fetch(`/api/custody/transfer/${id}/accept?tab=${encodeURIComponent(tabToken)}`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ acceptance_condition: 'Intact', acceptance_remarks: 'Accepted via Chain of Custody workspace' }),
      });
      const d = await res.json();
      if (!res.ok) { showAlert(d.error || 'Accept failed.', true); return; }
      window.location.reload();
    });
  });

  document.querySelectorAll('.coc-reject-btn').forEach(btn => {
    btn.addEventListener('click', async () => {
      const id = btn.getAttribute('data-trf-id');
      const reason = prompt('Enter rejection reason:') || 'Condition discrepancy';
      const res = await fetch(`/api/custody/transfer/${id}/reject?tab=${encodeURIComponent(tabToken)}`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ rejection_reason: reason }),
      });
      const d = await res.json();
      if (!res.ok) { showAlert(d.error || 'Reject failed.', true); return; }
      window.location.reload();
    });
  });

  document.querySelectorAll('.coc-cancel-btn').forEach(btn => {
    btn.addEventListener('click', async () => {
      const id = btn.getAttribute('data-trf-id');
      const res = await fetch(`/api/custody/transfer/${id}/cancel?tab=${encodeURIComponent(tabToken)}`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ reason: 'Cancelled by sender' }),
      });
      const d = await res.json();
      if (!res.ok) { showAlert(d.error || 'Cancel failed.', true); return; }
      window.location.reload();
    });
  });

  const syncBtn = document.getElementById('coc-sync-outbox-btn');
  if (syncBtn) {
    syncBtn.addEventListener('click', async () => {
      syncBtn.disabled = true;
      const res = await fetch(`/api/custody/sync-outbox?tab=${encodeURIComponent(tabToken)}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
      const d = await res.json();
      syncBtn.disabled = false;
      showAlert(`Outbox sync: ${d.synced || 0} confirmed, ${d.pending || 0} pending (RPC available: ${d.network_available}).`, false);
    });
  }

  document.querySelectorAll('.coc-verify-ev-btn').forEach(btn => {
    btn.addEventListener('click', async () => {
      const evStr = btn.getAttribute('data-ev-str');
      const res = await fetch(`/api/custody/verify-event/${encodeURIComponent(evStr)}?tab=${encodeURIComponent(tabToken)}`);
      const d = await res.json();
      showAlert(d.verified ? `On-Chain Verified: Seq #${d.seq_no} on Chain ${d.chain_id} (${d.commitment.slice(0, 18)}...)` : `Status: ${d.status || 'Not Anchored'}`, !d.verified);
    });
  });

  document.querySelectorAll('.coc-cert-btn').forEach(btn => {
    btn.addEventListener('click', async () => {
      const evId = parseInt(btn.getAttribute('data-ev-id'), 10);
      btn.disabled = true;
      const res = await fetch(`/api/custody/certificate?tab=${encodeURIComponent(tabToken)}`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ evidence_db_id: evId }),
      });
      const d = await res.json();
      btn.disabled = false;
      if (!res.ok) { showAlert(d.error || 'Certificate generation failed.', true); return; }
      showAlert(`FORENSIC CHAIN OF CUSTODY CERTIFICATE ${d.report_id} generated (QR ref: ${d.verification_ref}).`, false);
    });
  });

  const dspForm = document.getElementById('coc-dispute-form');
  if (dspForm) {
    dspForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const res = await fetch(`/api/custody/dispute?tab=${encodeURIComponent(tabToken)}`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          evidence_db_id: parseInt(document.getElementById('dsp-ev').value, 10),
          category: document.getElementById('dsp-cat').value,
          description: document.getElementById('dsp-desc').value,
        }),
      });
      const d = await res.json();
      if (!res.ok) { showAlert(d.error || 'Dispute failed.', true); return; }
      window.location.reload();
    });
  }

  document.querySelectorAll('.coc-resolve-dsp-btn').forEach(btn => {
    btn.addEventListener('click', async () => {
      const id = btn.getAttribute('data-dsp-id');
      const res = await fetch(`/api/custody/dispute/${id}/resolve?tab=${encodeURIComponent(tabToken)}`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ resolution_remarks: 'Reviewed and resolved by Administrator' }),
      });
      if (!res.ok) { showAlert('Resolve failed.', true); return; }
      window.location.reload();
    });
  });

  // Unified Timeline & Current Responsibility Panel
  function esc(s) {
    const d = document.createElement('div');
    d.textContent = s == null ? '' : String(s);
    return d.innerHTML;
  }

  function bindTimelineCardActions() {
    document.querySelectorAll('.tl-toggle-det-btn').forEach(btn => {
      btn.onclick = () => {
        const card = btn.closest('.tl-event-card');
        const det = card && card.querySelector('.tl-event-details');
        if (det) det.style.display = det.style.display === 'none' ? 'block' : 'none';
      };
    });
    document.querySelectorAll('.tl-copy-ref-btn').forEach(btn => {
      btn.onclick = async () => {
        const ref = btn.getAttribute('data-ref') || '';
        try { await navigator.clipboard.writeText(ref); showAlert(`Copied reference ID: ${ref}`, false); }
        catch (_) { showAlert(`Reference ID: ${ref}`, false); }
      };
    });
  }
  bindTimelineCardActions();

  const expandBtn = document.getElementById('tl-expand-btn');
  const collapseBtn = document.getElementById('tl-collapse-btn');
  if (expandBtn) expandBtn.onclick = () => document.querySelectorAll('.tl-event-details').forEach(el => { el.style.display = 'block'; });
  if (collapseBtn) collapseBtn.onclick = () => document.querySelectorAll('.tl-event-details').forEach(el => { el.style.display = 'none'; });

  const sortBtn = document.getElementById('tl-sort-btn');
  const tlList = document.getElementById('tl-vertical-list');

  async function refreshTimeline() {
    if (!tlList) return;
    const params = new URLSearchParams({
      tab: tabToken,
      category: (document.getElementById('tl-cat') || {}).value || 'ALL',
      case_id: (document.getElementById('tl-case') || {}).value || '',
      evidence_id: (document.getElementById('tl-ev') || {}).value || '',
      officer: (document.getElementById('tl-officer') || {}).value || '',
      role: (document.getElementById('tl-role') || {}).value || '',
      network: (document.getElementById('tl-network') || {}).value || '',
      search: (document.getElementById('tl-search') || {}).value || '',
      sort: sortBtn ? sortBtn.getAttribute('data-sort') : 'desc',
    });
    const res = await fetch(`/api/timeline/events?${params.toString()}`);
    if (!res.ok) return;
    const data = await res.json();
    const events = data.events || [];
    if (!events.length) {
      tlList.innerHTML = '<div class="ws-empty-mini">No timeline events match the current filter.</div>';
      return;
    }
    tlList.innerHTML = events.map(e => {
      const col = e.category === 'EVIDENCE_CUSTODY' ? '#8B5CF6' : (e.category === 'CASE_RESPONSIBILITY' ? '#22D3EE' : '#3B82F6');
      const pillCls = (e.blockchain_status || '').includes('Confirmed') ? 'status-active' : 'status-pending';
      return `
        <div class="tl-event-card" data-event-uid="${esc(e.event_uid)}" style="position:relative; padding:12px 14px; margin-bottom:12px; background:#0A1428; border:1px solid #263A59; border-left:4px solid ${col}; border-radius:8px;">
          <span style="position:absolute; left:-35px; top:14px; width:16px; height:16px; border-radius:50%; background:${col}; border:3px solid #070F1F;"></span>
          <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px;">
            <div>
              <strong style="color:#22D3EE;">#${e.seq_number} &bull; ${esc(e.event_type)}</strong>
              <span style="font-size:0.72rem; padding:2px 7px; border-radius:999px; background:#1E293B; color:#CBD5E1; margin-left:6px;">${esc((e.category || '').replace('_', ' '))}</span>
              <span style="font-family:var(--font-mono); font-size:0.76rem; color:var(--ws-text-muted); margin-left:6px;">${esc(e.case_id)}${e.evidence_id ? ' &bull; ' + esc(e.evidence_id) : ''}</span>
            </div>
            <div style="display:flex; gap:6px; align-items:center; flex-wrap:wrap;">
              <span class="status-pill ${pillCls}">${esc(e.blockchain_status)}</span>
              ${e.reference_id ? `<button type="button" class="btn btn-ghost tl-copy-ref-btn" data-ref="${esc(e.reference_id)}" style="padding:3px 8px; font-size:0.72rem;">Copy Ref</button>` : ''}
              <button type="button" class="btn btn-ghost tl-toggle-det-btn" style="padding:3px 8px; font-size:0.72rem;">Details</button>
            </div>
          </div>
          <div style="font-size:0.8rem; color:#CBD5E1; margin-top:6px;">
            <strong>${esc(e.actor_name)}</strong> (${esc(e.actor_role)}${e.actor_department ? ' &bull; ' + esc(e.actor_department) : ''}) &bull; ${esc(e.pkt_time)}
          </div>
          <div class="tl-event-details" style="display:none; margin-top:8px; padding-top:8px; border-top:1px solid #1E293B; font-size:0.76rem; color:#94A3B8; word-break:break-all;">
            <div>${esc(e.description)}</div>
            ${e.reference_id ? `<div>Reference: <span style="font-family:var(--font-mono); color:#E2E8F0;">${esc(e.reference_id)}</span></div>` : ''}
            ${e.sha256_hash ? `<div>SHA-256: <span style="font-family:var(--font-mono); color:#E2E8F0;">${esc(e.sha256_hash)}</span></div>` : ''}
            ${e.tx_hash ? `<div>Tx (${esc(e.network_name || 'Chain')} #${e.block_number || '—'}): <span style="font-family:var(--font-mono); color:#E2E8F0;">${esc(e.tx_hash)}</span></div>` : ''}
            <div>Signature: ${esc(e.signature_status)}${e.is_historical ? ' &bull; Reconstructed Historical Record' : ''}</div>
          </div>
        </div>
      `;
    }).join('');
    bindTimelineCardActions();
  }

  ['tl-cat', 'tl-case', 'tl-ev', 'tl-officer', 'tl-role', 'tl-network'].forEach(id => {
    const el = document.getElementById(id);
    if (el) el.addEventListener('change', refreshTimeline);
  });
  const tlSearch = document.getElementById('tl-search');
  if (tlSearch) tlSearch.addEventListener('input', refreshTimeline);
  if (sortBtn) {
    sortBtn.addEventListener('click', () => {
      const next = sortBtn.getAttribute('data-sort') === 'desc' ? 'asc' : 'desc';
      sortBtn.setAttribute('data-sort', next);
      sortBtn.textContent = next === 'desc' ? 'Newest First' : 'Oldest First';
      refreshTimeline();
    });
  }
  const resetBtn = document.getElementById('tl-reset-btn');
  if (resetBtn) {
    resetBtn.addEventListener('click', () => {
      ['tl-cat', 'tl-case', 'tl-ev', 'tl-officer', 'tl-role', 'tl-network', 'tl-search'].forEach(id => {
        const el = document.getElementById(id);
        if (!el) return;
        el.value = id === 'tl-cat' ? 'ALL' : '';
      });
      refreshTimeline();
    });
  }

  const caseSwitcher = document.getElementById('coc-case-switcher');
  if (caseSwitcher) {
    caseSwitcher.addEventListener('change', async () => {
      const cid = caseSwitcher.value;
      const pdfBtn = document.getElementById('coc-case-pdf-btn');
      if (pdfBtn) pdfBtn.href = `/api/timeline/case-pdf/${cid}?tab=${encodeURIComponent(tabToken)}`;
      const res = await fetch(`/api/timeline/responsibility/${cid}?tab=${encodeURIComponent(tabToken)}`);
      if (res.ok) {
        const rp = await res.json();
        if (rp && rp.case_id) {
          const setTxt = (id, v) => { const e = document.getElementById(id); if (e) e.textContent = v || '—'; };
          setTxt('rp-case-id', rp.case_id);
          setTxt('rp-case-title', rp.title);
          setTxt('rp-case-status', rp.status);
          setTxt('rp-officer-name', rp.current_officer && rp.current_officer.full_name);
          setTxt('rp-officer-meta', rp.current_officer ? `${rp.current_officer.role}${rp.current_officer.department ? ' • ' + rp.current_officer.department : ''}` : '');
          setTxt('rp-stage', rp.current_stage);
          setTxt('rp-pending', rp.pending_action);
          setTxt('rp-prev', rp.previous_officer ? rp.previous_officer.full_name : '—');
          setTxt('rp-time', rp.time_in_stage);
          setTxt('rp-next', rp.next_expected_stage);
          setTxt('rp-assigned', rp.assigned_at);
          setTxt('rp-accepted', rp.accepted_at);
          setTxt('rp-deadline', rp.deadline);
        }
      }
      const tlCase = document.getElementById('tl-case');
      if (tlCase) { tlCase.value = cid; refreshTimeline(); }
    });
  }

  if (tlList) {
    setInterval(refreshTimeline, 15000);
  }
})();
