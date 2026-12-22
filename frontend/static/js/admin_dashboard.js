/**
 * Live Blockchain Monitor polling (every 15s when tab is visible) + manual refresh + copy contract.
 */
(function () {
  const panel = document.getElementById('blockchain-monitor-panel');
  if (!panel) return;

  const pollUrl = panel.getAttribute('data-poll-url');
  const refreshBtn = document.getElementById('bm-refresh-btn');
  const copyBtn = document.getElementById('bm-copy-contract');
  const contractAddrEl = document.getElementById('bm-contract-addr');

  function updateUI(data) {
    const badge = document.getElementById('bm-conn-badge');
    const netName = document.getElementById('bm-network-name');
    const chainIds = document.getElementById('bm-chain-ids');
    const blockNum = document.getElementById('bm-block-num');
    const contractStatus = document.getElementById('bm-contract-status');
    const latency = document.getElementById('bm-latency');
    const txCounts = document.getElementById('bm-tx-counts');
    const lastSync = document.getElementById('bm-last-sync');

    if (netName) netName.textContent = data.network_name || 'Not Configured';
    if (badge) {
      badge.textContent = data.connection_status;
      badge.className = 'status-pill ' + (
        data.connection_status === 'Connected' ? 'status-active' :
        (data.connection_status === 'Not Configured' || data.connection_status === 'Wrong Network') ? 'status-pending' :
        'status-rejected'
      );
    }
    if (chainIds) chainIds.textContent = (data.expected_chain_id || '—') + ' / ' + (data.actual_chain_id || '—');
    if (blockNum) blockNum.textContent = data.latest_block_number !== null && data.latest_block_number !== undefined ? data.latest_block_number : 'Unavailable';
    if (contractStatus) contractStatus.textContent = data.contract_status || 'Contract Not Deployed';
    if (latency) latency.textContent = data.rpc_latency_ms !== null && data.rpc_latency_ms !== undefined ? data.rpc_latency_ms + ' ms' : '—';
    if (txCounts) txCounts.textContent = data.confirmed_txs + ' / ' + data.pending_txs + ' / ' + data.failed_txs;
    if (lastSync && data.last_sync) lastSync.textContent = data.last_sync.slice(0, 19).replace('T', ' ');
  }

  function fetchStatus(force) {
    if (!pollUrl) return;
    const url = pollUrl + (force ? '&force=1' : '');
    if (refreshBtn && force) {
      refreshBtn.disabled = true;
      refreshBtn.textContent = 'Refreshing...';
    }
    fetch(url)
      .then(function (r) { return r.json(); })
      .then(updateUI)
      .catch(function () {})
      .finally(function () {
        if (refreshBtn) {
          refreshBtn.disabled = false;
          refreshBtn.textContent = 'Refresh Connection';
        }
      });
  }

  if (refreshBtn) {
    refreshBtn.addEventListener('click', function () {
      fetchStatus(true);
    });
  }

  if (copyBtn && contractAddrEl && navigator.clipboard) {
    copyBtn.addEventListener('click', function () {
      navigator.clipboard.writeText(contractAddrEl.textContent.trim()).then(function () {
        copyBtn.textContent = 'Copied';
        setTimeout(function () { copyBtn.textContent = 'Copy'; }, 1500);
      });
    });
  }

  // Poll every 15 seconds only when tab is visible
  setInterval(function () {
    if (document.visibilityState === 'visible') {
      fetchStatus(false);
    }
  }, 15000);
})();
