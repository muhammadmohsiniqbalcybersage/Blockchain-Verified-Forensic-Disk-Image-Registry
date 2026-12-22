(function () {
  const root = document.getElementById('vt-root');
  if (!root) return;

  const tabToken = root.getAttribute('data-tab-token') || '';
  const scopeCase = root.getAttribute('data-scope-case') || '';
  const scopeEv = root.getAttribute('data-scope-ev') || '';
  const canReverify = root.getAttribute('data-can-reverify') === '1';

  const listEl = document.getElementById('vt-timeline-list');
  const feedbackEl = document.getElementById('vt-feedback');
  const filtersPanel = document.getElementById('vt-filters-panel');
  const sortBtn = document.getElementById('vt-sort-btn');
  const pdfBtn = document.getElementById('vt-export-pdf-btn');

  let activeStatus = 'all';
  const expandedRefs = new Set();
  const knownRefs = new Set(
    Array.from(document.querySelectorAll('.vt-item')).map(el => el.getAttribute('data-vref')).filter(Boolean)
  );

  function esc(s) {
    const d = document.createElement('div');
    d.textContent = s == null ? '' : String(s);
    return d.innerHTML;
  }

  function showFeedback(msg, isErr) {
    if (!feedbackEl) return;
    feedbackEl.textContent = msg;
    feedbackEl.className = 'alert-box ' + (isErr ? 'alert-error' : 'alert-success');
    feedbackEl.hidden = false;
  }

  function buildParams() {
    const val = (id) => {
      const el = document.getElementById(id);
      return el ? el.value.trim() : '';
    };
    const p = new URLSearchParams({
      tab: tabToken,
      status: activeStatus,
      case_id: val('vt-f-case') || scopeCase,
      evidence_id: val('vt-f-ev') || scopeEv,
      officer: val('vt-f-officer'),
      network: val('vt-f-net'),
      algorithm: val('vt-f-alg'),
      mode: val('vt-f-mode'),
      date_from: val('vt-f-from'),
      date_to: val('vt-f-to'),
      search: val('vt-f-search'),
      sort: sortBtn ? sortBtn.getAttribute('data-sort') : 'desc',
    });
    return p;
  }

  function nodeIcon(statusKey) {
    if (statusKey === 'verified') {
      return '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><polyline points="20 6 9 17 4 12"/></svg>';
    }
    if (statusKey === 'file_mismatch' || statusKey === 'blockchain_mismatch' || statusKey === 'commitment_mismatch') {
      return '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>';
    }
    if (statusKey === 'unavailable') {
      return '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><rect x="2" y="2" width="20" height="8" rx="2"/><rect x="2" y="14" width="20" height="8" rx="2"/><line x1="6" y1="6" x2="6.01" y2="6"/><line x1="6" y1="18" x2="6.01" y2="18"/></svg>';
    }
    return '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>';
  }

  function indClass(st) {
    return 'vt-ind-' + String(st || '').toLowerCase().replace(/\s+/g, '-');
  }

  function renderRecord(r, isNew) {
    const c = r.comparison || {};
    const isExp = expandedRefs.has(r.verification_ref);
    const av = r.verifier_avatar_url
      ? `<img src="${esc(r.verifier_avatar_url)}" alt="${esc(r.verifier_name)}">`
      : esc((r.verifier_name || 'FO').slice(0, 2).toUpperCase());
    const txAction = r.explorer_url && r.network.includes('sepolia')
      ? `<a href="${esc(r.explorer_url)}" target="_blank" rel="noopener" class="btn btn-ghost vt-btn-xs">View on Etherscan</a>`
      : (r.tx_hash ? `<button type="button" class="btn btn-ghost vt-btn-xs vt-copy-btn" data-copy="${esc(r.tx_hash)}" data-label="Transaction Hash">Copy Tx Hash</button>` : '');
    const reverifyBtn = canReverify
      ? `<button type="button" class="btn btn-ghost vt-btn-xs vt-reverify-btn" data-ev-id="${r.evidence_db_id}" data-mode="${esc(r.mode)}" data-net="${esc(r.network)}">Reverify Evidence</button>`
      : '';

    return `
      <article class="vt-item vt-status-${esc(r.status_key)} ${isNew ? 'vt-new-entry' : ''}" data-vref="${esc(r.verification_ref)}" data-ev-id="${r.evidence_db_id}">
        <div class="vt-col-time">
          <div class="vt-date">${esc(r.date_pkt)}</div>
          <div class="vt-time">${esc(r.time_pkt)}</div>
          <div class="vt-tz">${esc(r.tz_label)}</div>
        </div>
        <div class="vt-col-axis">
          <div class="vt-node vt-node-${esc(r.status_key)}">${nodeIcon(r.status_key)}</div>
          <div class="vt-connector"></div>
        </div>
        <div class="vt-col-card">
          <div class="vt-card vt-card-${esc(r.status_key)}">
            <div class="vt-card-top">
              <div class="vt-card-ids">
                <span class="vt-ref">${esc(r.verification_ref)}</span>
                <span class="vt-meta-chip">${esc(r.ev_code)}</span>
                <span class="vt-meta-chip">${esc(r.case_id)}</span>
                <span class="vt-badge vt-badge-${esc(r.status_key)}">${esc(r.status_label)}</span>
              </div>
              <div class="vt-card-submeta">
                <span>${esc(r.mode_label)}</span> &bull; <span>${esc(r.network_label)}</span> &bull; <span>${r.duration_ms} ms</span>
              </div>
            </div>
            <div class="vt-card-mid">
              <div class="vt-officer">
                <div class="vt-avatar">${av}</div>
                <div>
                  <div class="vt-officer-name">${esc(r.verifier_name)} <span class="vt-officer-role">(${esc(r.verifier_role)})</span></div>
                  <div class="vt-filename">${esc(r.filename)} &bull; ${esc(r.purpose)}</div>
                </div>
              </div>
            </div>
            <div class="vt-explanation">${esc(r.explanation)}</div>
            <div class="vt-card-actions">
              <button type="button" class="btn btn-ghost vt-btn-xs vt-toggle-details-btn">${isExp ? 'Hide Technical Details' : 'View Technical Details'}</button>
              <a href="/cases/${encodeURIComponent(r.case_id)}?tab=${encodeURIComponent(tabToken)}&ctab=evidence" class="btn btn-ghost vt-btn-xs">View Evidence</a>
              ${txAction}
              <button type="button" class="btn btn-secondary vt-btn-xs iv-gen-report-btn" data-vref="${esc(r.verification_ref)}">Generate Verification PDF</button>
              ${reverifyBtn}
              <button type="button" class="btn btn-ghost vt-btn-xs vt-copy-btn" data-copy="${esc(r.verification_ref)}" data-label="Verification ID">Copy Verification ID</button>
            </div>
            <div class="vt-details" ${isExp ? '' : 'hidden'}>
              <div class="vt-raw-code-row">
                <span>Technical Result Code: <code>${esc(r.overall_result)}</code></span>
                <span>Summary: ${esc(r.result_summary)}</span>
              </div>
              <div class="vt-compare-grid">
                <div class="vt-compare-col">
                  <h4>Column A &bull; Original Registered Evidence</h4>
                  <div class="vt-kv"><span>File Size</span><code>${c.size_orig || 0} bytes</code></div>
                  <div class="vt-kv"><span>Hash Scope</span><code>${esc(c.scope_orig || 'RAW_FILE_BYTES')}</code></div>
                  <div class="vt-kv">
                    <span>SHA-256 <em class="vt-ind ${indClass(c.sha256_status)}">${esc(c.sha256_status)}</em></span>
                    <div class="vt-hash-row">
                      <code class="vt-hash-val">${esc(c.sha256_orig || 'Not Selected')}</code>
                      ${c.sha256_orig ? `<button type="button" class="vt-mini-btn vt-copy-btn" data-copy="${esc(c.sha256_orig)}" data-label="Original SHA-256">Copy</button>` : ''}
                    </div>
                  </div>
                  <div class="vt-kv">
                    <span>SHA-512 <em class="vt-ind ${indClass(c.sha512_status)}">${esc(c.sha512_status)}</em></span>
                    <div class="vt-hash-row">
                      <code class="vt-hash-val vt-hash-trunc">${esc(c.sha512_orig || 'Not Selected')}</code>
                      ${c.sha512_orig ? `<button type="button" class="vt-mini-btn vt-show-full-btn">Full</button><button type="button" class="vt-mini-btn vt-copy-btn" data-copy="${esc(c.sha512_orig)}" data-label="Original SHA-512">Copy</button>` : ''}
                    </div>
                  </div>
                  <div class="vt-kv"><span>Original Commitment</span><code class="vt-hash-val">${esc(c.comm_orig || 'Not Available')}</code></div>
                </div>
                <div class="vt-compare-col">
                  <h4>Column B &bull; Independently Recalculated</h4>
                  <div class="vt-kv"><span>File Size <em class="vt-ind ${indClass(c.size_status)}">${esc(c.size_status)}</em></span><code>${c.size_recalc || 0} bytes</code></div>
                  <div class="vt-kv"><span>Hash Scope</span><code>${esc(c.scope_recalc || 'RAW_FILE_BYTES')}</code></div>
                  <div class="vt-kv">
                    <span>Recalculated SHA-256</span>
                    <div class="vt-hash-row">
                      <code class="vt-hash-val">${esc(c.sha256_recalc || 'Not Available')}</code>
                      ${c.sha256_recalc ? `<button type="button" class="vt-mini-btn vt-copy-btn" data-copy="${esc(c.sha256_recalc)}" data-label="Recalculated SHA-256">Copy</button>` : ''}
                    </div>
                  </div>
                  <div class="vt-kv">
                    <span>Recalculated SHA-512</span>
                    <div class="vt-hash-row">
                      <code class="vt-hash-val vt-hash-trunc">${esc(c.sha512_recalc || 'Not Available')}</code>
                      ${c.sha512_recalc ? `<button type="button" class="vt-mini-btn vt-show-full-btn">Full</button><button type="button" class="vt-mini-btn vt-copy-btn" data-copy="${esc(c.sha512_recalc)}" data-label="Recalculated SHA-512">Copy</button>` : ''}
                    </div>
                  </div>
                  <div class="vt-kv"><span>Reconstructed Commitment <em class="vt-ind ${indClass(c.comm_status)}">${esc(c.comm_status)}</em></span><code class="vt-hash-val">${esc(c.comm_recalc || 'Not Available')}</code></div>
                </div>
                <div class="vt-compare-col">
                  <h4>Column C &bull; Blockchain Proof</h4>
                  <div class="vt-kv"><span>Network</span><code>${esc(r.network_label)} (Chain ${r.chain_id || '—'})</code></div>
                  <div class="vt-kv"><span>Block Number</span><code>${r.block_number ? '#' + r.block_number : 'Not Available'}</code></div>
                  <div class="vt-kv"><span>Contract Address</span><code class="vt-hash-val">${esc(r.contract_address || 'Not Available')}</code></div>
                  <div class="vt-kv">
                    <span>Transaction Hash</span>
                    <div class="vt-hash-row">
                      <code class="vt-hash-val">${esc(r.tx_hash || 'Not Available')}</code>
                      ${r.tx_hash ? `<button type="button" class="vt-mini-btn vt-copy-btn" data-copy="${esc(r.tx_hash)}" data-label="Tx Hash">Copy</button>` : ''}
                    </div>
                  </div>
                  <div class="vt-kv"><span>Blockchain Commitment <em class="vt-ind ${indClass(c.chain_status)}">${esc(c.chain_status)}</em></span><code class="vt-hash-val">${esc(c.comm_chain || 'Not Verified')}</code></div>
                </div>
              </div>
            </div>
          </div>
        </div>
      </article>
    `;
  }

  function bindCardEvents() {
    listEl.querySelectorAll('.vt-toggle-details-btn').forEach(btn => {
      btn.onclick = () => {
        const item = btn.closest('.vt-item');
        const vref = item && item.getAttribute('data-vref');
        const det = item && item.querySelector('.vt-details');
        if (!det) return;
        const willShow = det.hidden;
        det.hidden = !willShow;
        btn.textContent = willShow ? 'Hide Technical Details' : 'View Technical Details';
        if (vref) {
          if (willShow) expandedRefs.add(vref);
          else expandedRefs.delete(vref);
        }
      };
    });

    listEl.querySelectorAll('.vt-show-full-btn').forEach(btn => {
      btn.onclick = () => {
        const code = btn.closest('.vt-hash-row').querySelector('.vt-hash-val');
        if (!code) return;
        code.classList.toggle('vt-hash-trunc');
        btn.textContent = code.classList.contains('vt-hash-trunc') ? 'Full' : 'Compact';
      };
    });

    listEl.querySelectorAll('.vt-copy-btn').forEach(btn => {
      btn.onclick = async () => {
        const txt = btn.getAttribute('data-copy') || '';
        const lbl = btn.getAttribute('data-label') || 'Value';
        try {
          await navigator.clipboard.writeText(txt);
          showFeedback(`${lbl} copied to clipboard.`, false);
        } catch (_) {
          showFeedback(`${lbl}: ${txt}`, false);
        }
      };
    });

    listEl.querySelectorAll('.vt-reverify-btn').forEach(btn => {
      btn.onclick = async () => {
        const evId = parseInt(btn.getAttribute('data-ev-id'), 10);
        const mode = btn.getAttribute('data-mode') || 'MODE_04_THREE_WAY';
        const net = btn.getAttribute('data-net') || 'ganache';
        btn.disabled = true;
        btn.textContent = 'Reverifying...';
        try {
          const res = await fetch(`/api/verification-timeline/reverify?tab=${encodeURIComponent(tabToken)}`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ evidence_db_id: evId, mode, network: net }),
          });
          const d = await res.json();
          if (!res.ok) {
            showFeedback(d.error || 'Reverification failed.', true);
          } else {
            showFeedback(`New verification ${d.verification_ref} completed (${d.overall_result}).`, false);
            await refreshTimeline();
          }
        } catch (_) {
          showFeedback('Network error during reverification.', true);
        } finally {
          btn.disabled = false;
          btn.textContent = 'Reverify Evidence';
        }
      };
    });
  }

  async function refreshTimeline() {
    if (!listEl) return;
    const params = buildParams();
    if (pdfBtn) pdfBtn.href = `/api/verification-timeline/pdf?${params.toString()}`;
    const res = await fetch(`/api/verification-timeline/events?${params.toString()}`);
    if (!res.ok) return;
    const data = await res.json();
    const s = data.summary || {};
    const setStat = (id, v) => { const el = document.getElementById(id); if (el) el.textContent = v ?? 0; };
    setStat('vt-stat-total', s.total);
    setStat('vt-stat-verified', s.verified);
    setStat('vt-stat-mismatches', s.mismatches);
    setStat('vt-stat-incomplete', s.incomplete);

    const recs = data.records || [];
    if (!recs.length) {
      listEl.innerHTML = '<div class="ws-empty-mini">No verification timeline records match the selected criteria.</div>';
      return;
    }
    listEl.innerHTML = recs.map(r => {
      const isNew = !knownRefs.has(r.verification_ref);
      knownRefs.add(r.verification_ref);
      return renderRecord(r, isNew);
    }).join('');
    bindCardEvents();
  }

  // Bind controls
  bindCardEvents();

  const toggleFiltersBtn = document.getElementById('vt-toggle-filters-btn');
  if (toggleFiltersBtn && filtersPanel) {
    toggleFiltersBtn.onclick = () => filtersPanel.classList.toggle('vt-collapsed');
  }

  const refreshBtn = document.getElementById('vt-refresh-btn');
  if (refreshBtn) refreshBtn.onclick = refreshTimeline;

  const expAll = document.getElementById('vt-expand-all-btn');
  const colAll = document.getElementById('vt-collapse-all-btn');
  if (expAll) expAll.onclick = () => {
    listEl.querySelectorAll('.vt-item').forEach(item => {
      const det = item.querySelector('.vt-details');
      const btn = item.querySelector('.vt-toggle-details-btn');
      if (det) det.hidden = false;
      if (btn) btn.textContent = 'Hide Technical Details';
      const vref = item.getAttribute('data-vref');
      if (vref) expandedRefs.add(vref);
    });
  };
  if (colAll) colAll.onclick = () => {
    listEl.querySelectorAll('.vt-item').forEach(item => {
      const det = item.querySelector('.vt-details');
      const btn = item.querySelector('.vt-toggle-details-btn');
      if (det) det.hidden = true;
      if (btn) btn.textContent = 'View Technical Details';
    });
    expandedRefs.clear();
  };

  document.querySelectorAll('.vt-pill[data-vt-status]').forEach(pill => {
    pill.onclick = () => {
      document.querySelectorAll('.vt-pill').forEach(p => p.classList.remove('active'));
      pill.classList.add('active');
      activeStatus = pill.getAttribute('data-vt-status') || 'all';
      refreshTimeline();
    };
  });

  document.querySelectorAll('.vt-stat-card[data-status-jump]').forEach(card => {
    card.onclick = () => {
      const st = card.getAttribute('data-status-jump') || 'all';
      activeStatus = st;
      document.querySelectorAll('.vt-pill').forEach(p => {
        p.classList.toggle('active', p.getAttribute('data-vt-status') === st);
      });
      refreshTimeline();
    };
  });

  ['vt-f-case', 'vt-f-ev', 'vt-f-officer', 'vt-f-net', 'vt-f-alg', 'vt-f-mode', 'vt-f-from', 'vt-f-to'].forEach(id => {
    const el = document.getElementById(id);
    if (el) el.addEventListener('change', refreshTimeline);
  });
  const searchEl = document.getElementById('vt-f-search');
  if (searchEl) searchEl.addEventListener('input', refreshTimeline);

  if (sortBtn) {
    sortBtn.onclick = () => {
      const next = sortBtn.getAttribute('data-sort') === 'desc' ? 'asc' : 'desc';
      sortBtn.setAttribute('data-sort', next);
      sortBtn.textContent = next === 'desc' ? 'Newest First' : 'Oldest First';
      refreshTimeline();
    };
  }

  const resetBtn = document.getElementById('vt-reset-btn');
  if (resetBtn) {
    resetBtn.onclick = () => {
      activeStatus = 'all';
      document.querySelectorAll('.vt-pill').forEach(p => p.classList.toggle('active', p.getAttribute('data-vt-status') === 'all'));
      ['vt-f-search', 'vt-f-case', 'vt-f-ev', 'vt-f-officer', 'vt-f-net', 'vt-f-alg', 'vt-f-mode', 'vt-f-from', 'vt-f-to'].forEach(id => {
        const el = document.getElementById(id);
        if (el) el.value = '';
      });
      refreshTimeline();
    };
  }

  setInterval(refreshTimeline, 12000);
})();
