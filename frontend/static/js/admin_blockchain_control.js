(function () {
  const root = document.getElementById('bcc-root');
  if (!root) return;
  const tabToken = root.getAttribute('data-tab-token') || '';
  const selectedNet = root.getAttribute('data-net') || 'ganache';
  const alertBox = document.getElementById('bcc-alert');
  let connectedWallet = '';

  function showAlert(msg, isErr) {
    if (!alertBox) return;
    alertBox.textContent = msg;
    alertBox.className = 'alert-box ' + (isErr ? 'alert-error' : 'alert-success');
    alertBox.hidden = false;
  }

  async function detectWallet() {
    if (!window.ethereum) return;
    try {
      const accs = await window.ethereum.request({ method: 'eth_accounts' });
      connectedWallet = accs && accs[0] ? accs[0] : '';
      const el = document.getElementById('bcc-mm-wallet');
      if (el) el.textContent = connectedWallet || 'Not Connected';
    } catch (_) {}
  }
  detectWallet();

  const mmBtn = document.getElementById('bcc-connect-mm-btn');
  if (mmBtn) {
    mmBtn.onclick = async () => {
      if (!window.ethereum) { showAlert('MetaMask extension not detected.', true); return; }
      try {
        const accs = await window.ethereum.request({ method: 'eth_requestAccounts' });
        connectedWallet = accs && accs[0] ? accs[0] : '';
        const el = document.getElementById('bcc-mm-wallet');
        if (el) el.textContent = connectedWallet || 'Not Connected';
        showAlert(`MetaMask connected: ${connectedWallet}`, false);
      } catch (e) {
        showAlert(e.message || 'MetaMask connection rejected.', true);
      }
    };
  }

  const netSelect = document.getElementById('bcc-net-select');
  if (netSelect) {
    netSelect.onchange = () => {
      const u = new URL(window.location.href);
      u.searchParams.set('net', netSelect.value);
      window.location.href = u.toString();
    };
  }

  const actBtn = document.getElementById('bcc-activate-net-btn');
  if (actBtn) {
    actBtn.onclick = async () => {
      const net = actBtn.getAttribute('data-net') || selectedNet;
      actBtn.disabled = true;
      try {
        const res = await fetch(`/api/admin/settings/blockchain/activate?tab=${encodeURIComponent(tabToken)}`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ network_key: net }),
        });
        const d = await res.json();
        if (!res.ok) showAlert(d.error || 'Failed to activate network.', true);
        else {
          showAlert(`Global active network switched to ${net.toUpperCase()}.`, false);
          setTimeout(() => window.location.reload(), 600);
        }
      } finally {
        actBtn.disabled = false;
      }
    };
  }

  document.querySelectorAll('.bcc-copy-btn').forEach(btn => {
    btn.onclick = async () => {
      const txt = btn.getAttribute('data-copy') || '';
      try { await navigator.clipboard.writeText(txt); showAlert(`Copied: ${txt}`, false); }
      catch (_) { showAlert(txt, false); }
    };
  });

  // Search & role filter on Registrar Permissions matrix
  const pSearch = document.getElementById('bcc-perm-search');
  const pRole = document.getElementById('bcc-perm-role');
  function filterMatrix() {
    const q = (pSearch ? pSearch.value : '').trim().toLowerCase();
    const r = (pRole ? pRole.value : '').trim().toLowerCase();
    document.querySelectorAll('#bcc-perm-table tbody tr').forEach(tr => {
      const mQ = !q || (tr.getAttribute('data-name') || '').includes(q) || (tr.getAttribute('data-wallet') || '').includes(q);
      const mR = !r || (tr.getAttribute('data-role') || '') === r;
      tr.style.display = (mQ && mR) ? '' : 'none';
    });
  }
  if (pSearch) pSearch.addEventListener('input', filterMatrix);
  if (pRole) pRole.addEventListener('change', filterMatrix);

  // Grant / Revoke registrar permission via MetaMask
  document.querySelectorAll('.bcc-perm-btn').forEach(btn => {
    btn.onclick = async () => {
      if (!window.ethereum) { showAlert('MetaMask is required to sign registrar permission transactions.', true); return; }
      if (!connectedWallet) {
        const accs = await window.ethereum.request({ method: 'eth_requestAccounts' });
        connectedWallet = accs && accs[0] ? accs[0] : '';
      }
      const uid = parseInt(btn.getAttribute('data-uid'), 10);
      const contractName = btn.getAttribute('data-contract');
      const action = btn.getAttribute('data-action');
      btn.disabled = true;
      try {
        const prep = await fetch(`/api/admin/blockchain/permission/prepare?tab=${encodeURIComponent(tabToken)}`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            target_user_id: uid,
            contract_name: contractName,
            network_key: selectedNet,
            action,
            admin_wallet: connectedWallet,
          }),
        });
        const pd = await prep.json();
        if (!prep.ok) { showAlert(pd.error || 'Permission preparation failed.', true); return; }

        if (!window.confirm(`${action.toUpperCase()} ${contractName} registrar for ${pd.target_wallet}?\nEstimated Gas: ${pd.estimated_gas} (~${pd.estimated_fee_eth} ETH)`)) {
          return;
        }
        const txHash = await window.ethereum.request({ method: 'eth_sendTransaction', params: [pd.tx] });
        showAlert(`Transaction submitted (${txHash}). Waiting for on-chain confirmation...`, false);

        const conf = await fetch(`/api/admin/blockchain/permission/confirm?tab=${encodeURIComponent(tabToken)}`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            target_user_id: uid,
            contract_name: contractName,
            network_key: selectedNet,
            action,
            tx_hash: txHash,
            reason: `Admin ${action} via Blockchain Control Center`,
          }),
        });
        const cd = await conf.json();
        if (!conf.ok) { showAlert(cd.error || 'Confirmation failed.', true); return; }
        showAlert(`Permission ${action}ed & verified on-chain (Audit: ${cd.audit_ref}).`, false);
        setTimeout(() => window.location.reload(), 800);
      } catch (e) {
        showAlert(e.message || 'MetaMask transaction rejected.', true);
      } finally {
        btn.disabled = false;
      }
    };
  });

  // Revocation Confirmation Modal Flow
  const revModal = document.getElementById('bcc-revoke-modal');
  let revState = null;
  if (revModal) {
    revModal.style.display = 'none';
    document.querySelectorAll('.bcc-revoke-open-btn').forEach(btn => {
      btn.onclick = () => {
        revState = {
          uid: parseInt(btn.getAttribute('data-uid'), 10),
          contract: btn.getAttribute('data-contract'),
          wallet: btn.getAttribute('data-wallet'),
        };
        document.getElementById('rev-officer-name').textContent = btn.getAttribute('data-name') || '';
        document.getElementById('rev-officer-role').textContent = btn.getAttribute('data-role') || '';
        document.getElementById('rev-target-wallet').textContent = revState.wallet || '';
        document.getElementById('rev-contract-name').textContent = revState.contract || '';
        document.getElementById('rev-contract-addr').textContent = btn.getAttribute('data-caddr') || '—';
        document.getElementById('rev-network').textContent = selectedNet.toUpperCase();
        document.getElementById('rev-reason').value = '';
        document.getElementById('rev-admin-pw').value = '';
        revModal.hidden = false;
        revModal.style.display = 'flex';
      };
    });
    const revCancel = document.getElementById('rev-cancel-btn');
    if (revCancel) revCancel.onclick = () => { revModal.hidden = true; revModal.style.display = 'none'; };

    const revConfirm = document.getElementById('rev-confirm-btn');
    if (revConfirm) {
      revConfirm.onclick = async () => {
        if (!revState) return;
        const reason = document.getElementById('rev-reason').value.trim();
        const adminPw = document.getElementById('rev-admin-pw').value;
        if (!reason) { showAlert('Mandatory revocation reason is required.', true); return; }
        if (!adminPw) { showAlert('Administrator password reauthentication is required.', true); return; }
        if (!window.ethereum) { showAlert('MetaMask is required to sign the revocation transaction.', true); return; }
        if (!connectedWallet) {
          const accs = await window.ethereum.request({ method: 'eth_requestAccounts' });
          connectedWallet = accs && accs[0] ? accs[0] : '';
        }
        revConfirm.disabled = true;
        try {
          const prep = await fetch(`/api/admin/blockchain/permission/prepare?tab=${encodeURIComponent(tabToken)}`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              target_user_id: revState.uid,
              contract_name: revState.contract,
              network_key: selectedNet,
              action: 'revoke',
              admin_wallet: connectedWallet,
              reason,
              admin_password: adminPw,
            }),
          });
          const pd = await prep.json();
          if (!prep.ok) { showAlert(pd.error || 'Revocation preparation failed.', true); return; }

          const txHash = await window.ethereum.request({ method: 'eth_sendTransaction', params: [pd.tx] });
          showAlert(`Revocation submitted (${txHash}). Waiting for on-chain confirmation...`, false);

          const conf = await fetch(`/api/admin/blockchain/permission/confirm?tab=${encodeURIComponent(tabToken)}`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              target_user_id: revState.uid,
              contract_name: revState.contract,
              network_key: selectedNet,
              action: 'revoke',
              tx_hash: txHash,
              reason,
            }),
          });
          const cd = await conf.json();
          if (!conf.ok) { showAlert(cd.error || 'Revocation confirmation failed.', true); return; }
          revModal.hidden = true;
          revModal.style.display = 'none';
          showAlert(`Registrar permission revoked & confirmed on-chain (Audit: ${cd.audit_ref}).`, false);
          setTimeout(() => window.location.reload(), 800);
        } catch (e) {
          showAlert(e.message || 'MetaMask transaction rejected.', true);
        } finally {
          revConfirm.disabled = false;
        }
      };
    }
  }

  // Smart Contract Deployment Confirmation Modal
  const depModal = document.getElementById('bcc-deploy-modal');
  let depPrepared = null;
  if (depModal) {
    document.querySelectorAll('.bcc-deploy-open-btn').forEach(btn => {
      btn.onclick = async () => {
        if (!window.ethereum) { showAlert('MetaMask extension is required to deploy contracts.', true); return; }
        if (!connectedWallet) {
          try {
            const accs = await window.ethereum.request({ method: 'eth_requestAccounts' });
            connectedWallet = accs && accs[0] ? accs[0] : '';
          } catch (e) {
            showAlert(e.message || 'MetaMask connection rejected.', true);
            return;
          }
        }
        const cname = btn.getAttribute('data-contract');
        btn.disabled = true;
        try {
          const res = await fetch(`/api/admin/blockchain/contract/prepare-deploy?tab=${encodeURIComponent(tabToken)}`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ contract_name: cname, network_key: selectedNet, admin_wallet: connectedWallet }),
          });
          const d = await res.json();
          if (!res.ok) { showAlert(d.error || 'Deployment preparation failed.', true); return; }
          depPrepared = d;
          document.getElementById('dep-contract-name').textContent = d.contract_name;
          document.getElementById('dep-contract-ver').textContent = 'v' + d.contract_version;
          document.getElementById('dep-network-name').textContent = d.network_name;
          document.getElementById('dep-wallet').textContent = d.deploying_wallet;
          document.getElementById('dep-balance').textContent = d.available_balance_eth;
          document.getElementById('dep-gas').textContent = d.estimated_gas;
          document.getElementById('dep-gwei').textContent = d.gas_price_gwei;
          document.getElementById('dep-fee').textContent = d.estimated_fee_eth;
          document.getElementById('dep-max').textContent = d.max_cost_eth;
          document.getElementById('dep-rem').textContent = d.estimated_remaining_eth;
          depModal.hidden = false;
          depModal.style.display = 'flex';
        } finally {
          btn.disabled = false;
        }
      };
    });

    const depCancel = document.getElementById('dep-cancel-btn');
    if (depCancel) depCancel.onclick = () => { depModal.hidden = true; depModal.style.display = 'none'; };

    const depConfirm = document.getElementById('dep-confirm-btn');
    if (depConfirm) {
      depConfirm.onclick = async () => {
        if (!depPrepared) return;
        depConfirm.disabled = true;
        try {
          const txHash = await window.ethereum.request({ method: 'eth_sendTransaction', params: [depPrepared.tx] });
          showAlert(`Deployment transaction submitted (${txHash}). Waiting for receipt...`, false);
          const conf = await fetch(`/api/admin/blockchain/contract/confirm-deploy?tab=${encodeURIComponent(tabToken)}`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ contract_name: depPrepared.contract_name, network_key: depPrepared.network_key, tx_hash: txHash }),
          });
          const cd = await conf.json();
          if (!conf.ok) { showAlert(cd.error || 'Deployment verification failed.', true); return; }
          depModal.hidden = true;
          depModal.style.display = 'none';
          showAlert(`${cd.contract_name} deployed & verified at ${cd.contract_address} (Block #${cd.block_number}).`, false);
          setTimeout(() => window.location.reload(), 900);
        } catch (e) {
          showAlert(e.message || 'MetaMask deployment rejected.', true);
        } finally {
          depConfirm.disabled = false;
        }
      };
    }
  }
})();
