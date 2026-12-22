(function () {
  const root = document.getElementById('dh-root');
  if (!root) return;
  const tabToken = root.getAttribute('data-tab-token') || '';
  const regWallet = (root.getAttribute('data-reg-wallet') || '').toLowerCase();
  const alertBox = document.getElementById('dh-alert-box');
  let connectedAccount = '';

  function showAlert(msg, isErr) {
    if (!alertBox) return;
    alertBox.textContent = msg;
    alertBox.className = 'alert-box ' + (isErr ? 'alert-error' : 'alert-success');
    alertBox.hidden = false;
  }

  function updateWalletUI(acct) {
    connectedAccount = (acct || '').toLowerCase();
    const connEl = document.getElementById('dh-conn-wallet');
    const stEl = document.getElementById('dh-wallet-state');
    const warnEl = document.getElementById('dh-wallet-warning');
    if (connEl) connEl.textContent = acct || 'Not Connected';
    if (!window.ethereum) {
      if (stEl) stEl.textContent = 'MetaMask Not Installed';
      return;
    }
    if (!acct) {
      if (stEl) { stEl.textContent = 'Disconnected'; stEl.className = 'status-pill status-pending'; }
      if (warnEl) warnEl.hidden = true;
      return;
    }
    if (regWallet && connectedAccount !== regWallet) {
      if (stEl) { stEl.textContent = 'Wallet Mismatch'; stEl.className = 'status-pill status-rejected'; }
      if (warnEl) warnEl.hidden = false;
    } else {
      if (stEl) { stEl.textContent = 'Verified Wallet'; stEl.className = 'status-pill status-active'; }
      if (warnEl) warnEl.hidden = true;
    }
  }

  if (window.ethereum) {
    window.ethereum.request({ method: 'eth_accounts' }).then(accts => updateWalletUI(accts[0] || '')).catch(() => {});
    window.ethereum.on?.('accountsChanged', (accts) => updateWalletUI(accts[0] || ''));
    window.ethereum.on?.('chainChanged', () => window.location.reload());
  } else {
    updateWalletUI('');
  }

  document.getElementById('dh-connect-wallet-btn')?.addEventListener('click', async () => {
    if (!window.ethereum) { showAlert('MetaMask extension is not installed.', true); return; }
    try {
      const accts = await window.ethereum.request({ method: 'eth_requestAccounts' });
      updateWalletUI(accts[0] || '');
    } catch (e) {
      showAlert('MetaMask connection was cancelled.', true);
    }
  });

  const createForm = document.getElementById('dh-create-form');
  if (createForm) {
    createForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      if (!document.getElementById('dh-auth-chk').checked) {
        showAlert('Please confirm release authorization before creating the handover.', true);
        return;
      }
      const res = await fetch(`/api/handovers/create?tab=${encodeURIComponent(tabToken)}`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          evidence_db_id: parseInt(document.getElementById('dh-ev').value, 10),
          receiver_user_id: parseInt(document.getElementById('dh-rec').value, 10),
          purpose: document.getElementById('dh-purpose').value,
          destination_location: document.getElementById('dh-dest').value,
          require_integrity_check: document.getElementById('dh-verify-chk').checked,
        }),
      });
      const d = await res.json();
      if (!res.ok) { showAlert(d.error || 'Failed to create handover.', true); return; }
      window.location.href = `?tab=${encodeURIComponent(tabToken)}&htab=overview`;
    });
  }

  document.querySelectorAll('.dh-sign-btn').forEach(btn => {
    btn.addEventListener('click', async () => {
      if (!window.ethereum) { showAlert('MetaMask is required to sign.', true); return; }
      const accts = await window.ethereum.request({ method: 'eth_requestAccounts' });
      const acct = accts[0] || '';
      updateWalletUI(acct);
      if (regWallet && acct.toLowerCase() !== regWallet) {
        showAlert('Connected wallet does not match your registered wallet. Please select the correct MetaMask account to continue.', true);
        return;
      }
      const hoId = btn.getAttribute('data-ho-id');
      const actionType = btn.getAttribute('data-action');
      const chRes = await fetch(`/api/handovers/${hoId}/challenge?tab=${encodeURIComponent(tabToken)}`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action_type: actionType, connected_wallet: acct }),
      });
      const ch = await chRes.json();
      if (!chRes.ok) { showAlert(ch.error || 'Challenge creation failed.', true); return; }

      try {
        const sig = await window.ethereum.request({
          method: 'eth_signTypedData_v4',
          params: [acct, JSON.stringify(ch.typed_data)],
        });
        const subRes = await fetch(`/api/handovers/${hoId}/sign?tab=${encodeURIComponent(tabToken)}`, {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ challenge_reference: ch.challenge_reference, signature: sig }),
        });
        const sub = await subRes.json();
        if (!subRes.ok) { showAlert(sub.error || 'Signature verification failed.', true); return; }
        window.location.reload();
      } catch (err) {
        showAlert('MetaMask signature cancelled. Handover remains intact.', true);
      }
    });
  });

  document.querySelectorAll('.dh-reject-btn').forEach(btn => {
    btn.addEventListener('click', async () => {
      const hoId = btn.getAttribute('data-ho-id');
      const reason = prompt('Enter formal handover rejection reason:') || 'Receipt rejected';
      const res = await fetch(`/api/handovers/${hoId}/reject?tab=${encodeURIComponent(tabToken)}`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ reason }),
      });
      if (!res.ok) { showAlert('Rejection failed.', true); return; }
      window.location.reload();
    });
  });

  document.querySelectorAll('.dh-reverify-btn').forEach(btn => {
    btn.addEventListener('click', async () => {
      const sigId = btn.getAttribute('data-sig-id');
      const res = await fetch(`/api/handovers/signature/${sigId}/verify?tab=${encodeURIComponent(tabToken)}`, { method: 'POST' });
      const d = await res.json();
      showAlert(`${d.result}: ${d.signature_type} (${d.recovered_wallet})`, d.result !== 'Valid Signature');
    });
  });

  document.querySelectorAll('.dh-cert-btn').forEach(btn => {
    btn.addEventListener('click', async () => {
      const hoId = btn.getAttribute('data-ho-id');
      btn.disabled = true;
      const res = await fetch(`/api/handovers/${hoId}/certificate?tab=${encodeURIComponent(tabToken)}`, { method: 'POST' });
      const d = await res.json();
      btn.disabled = false;
      if (!res.ok) { showAlert(d.error || 'Certificate generation failed.', true); return; }
      showAlert(`DIGITALLY SIGNED FORENSIC EVIDENCE HANDOVER CERTIFICATE ${d.report_id} generated (QR ref: ${d.verification_ref}).`, false);
    });
  });
})();
