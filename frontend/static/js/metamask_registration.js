/**
 * Real MetaMask (EIP-1193 & EIP-6963) wallet connection and EIP-4361 signature verification.
 * Never auto-prompts on page load; requires explicit user interaction.
 */
(function () {
  const root = document.getElementById('wallet-verification-app');
  if (!root) return;

  const mode = root.getAttribute('data-mode') || 'registration';
  const draftRef = root.getAttribute('data-draft-ref') || '';
  const tabId = root.getAttribute('data-tab-id') || '';
  const challengeUrl = root.getAttribute('data-challenge-url');
  const verifyUrl = root.getAttribute('data-verify-url');

  const connectBtn = document.getElementById('btn-connect-metamask');
  const changeWalletBtn = document.getElementById('btn-change-wallet');
  const signBtn = document.getElementById('btn-sign-verify');
  const copyBtn = document.getElementById('btn-copy-wallet');
  const retryBtn = document.getElementById('btn-retry-wallet');
  const submitBtn = document.getElementById('btn-request-access');

  const missingBox = document.getElementById('metamask-missing-box');
  const errorBox = document.getElementById('wallet-error-box');
  const errorText = document.getElementById('wallet-error-text');
  const statusPill = document.getElementById('wallet-status-pill');
  const statusLabel = document.getElementById('wallet-status-label');
  const connectedPanel = document.getElementById('wallet-connected-panel');
  const verifiedPanel = document.getElementById('wallet-verified-panel');
  const addressDisplay = document.getElementById('wallet-address-display');
  const networkDisplay = document.getElementById('wallet-network-display');
  const verifiedTimeEl = document.getElementById('wallet-verified-timestamp');
  const adminPasswordInput = document.getElementById('admin-current-password');

  let activeProvider = null;
  let connectedAddress = null;
  let currentChainId = 1;
  let isVerified = root.getAttribute('data-initial-verified') === 'true';

  const NETWORK_NAMES = {
    1: 'Ethereum Mainnet (1)',
    11155111: 'Ethereum Sepolia Testnet (11155111)',
    1337: 'Ganache Local (1337)',
    31337: 'Hardhat Local (31337)',
    5: 'Goerli Testnet (5)',
  };

  // Discover EIP-6963 MetaMask provider if available, fallback to window.ethereum
  let eip6963MetaMask = null;
  window.addEventListener('eip6963:announceProvider', function (event) {
    if (event.detail && event.detail.info && event.detail.info.rdns === 'io.metamask') {
      eip6963MetaMask = event.detail.provider;
    }
  });
  window.dispatchEvent(new Event('eip6963:requestProvider'));

  function getProvider() {
    if (eip6963MetaMask) return eip6963MetaMask;
    if (window.ethereum) {
      if (Array.isArray(window.ethereum.providers)) {
        const mm = window.ethereum.providers.find(function (p) { return p.isMetaMask; });
        if (mm) return mm;
      }
      if (window.ethereum.isMetaMask) return window.ethereum;
      return window.ethereum;
    }
    return null;
  }

  function showError(message) {
    if (!errorBox || !errorText) return;
    errorText.textContent = message;
    errorBox.hidden = false;
  }

  function clearError() {
    if (errorBox) errorBox.hidden = true;
  }

  function resetVerificationState(reason) {
    isVerified = false;
    if (verifiedPanel) verifiedPanel.hidden = true;
    if (submitBtn) submitBtn.disabled = true;
    if (reason) showError(reason);
  }

  function updateConnectedUI(address, chainIdHex) {
    connectedAddress = address;
    currentChainId = parseInt(chainIdHex, 16) || 1;
    if (missingBox) missingBox.hidden = true;
    if (connectedPanel) connectedPanel.hidden = false;
    if (connectBtn) connectBtn.hidden = true;
    if (statusPill) statusPill.classList.add('is-connected');
    if (statusLabel) statusLabel.textContent = 'Connected';
    if (addressDisplay) addressDisplay.textContent = address;
    if (networkDisplay) {
      networkDisplay.textContent = NETWORK_NAMES[currentChainId] || ('Chain ID ' + currentChainId);
    }
  }

  function mapProviderError(err) {
    if (!err) return 'An unexpected wallet error occurred.';
    if (err.code === 4001) {
      return 'Request rejected in MetaMask. Please approve the prompt to continue.';
    }
    if (err.code === -32002) {
      return 'MetaMask already has a pending request. Open the MetaMask extension to unlock or respond.';
    }
    if (err.message && err.message.toLowerCase().includes('locked')) {
      return 'Your MetaMask wallet is locked. Please unlock MetaMask and retry.';
    }
    return err.message || 'Could not communicate with MetaMask.';
  }

  async function connectMetaMask() {
    clearError();
    const provider = getProvider();
    if (!provider) {
      if (missingBox) missingBox.hidden = false;
      if (connectBtn) connectBtn.hidden = true;
      return;
    }
    activeProvider = provider;

    try {
      const accounts = await provider.request({ method: 'eth_requestAccounts' });
      if (!accounts || accounts.length === 0) {
        showError('No Ethereum account selected. Please unlock MetaMask and select an account.');
        return;
      }
      const chainHex = await provider.request({ method: 'eth_chainId' });
      updateConnectedUI(accounts[0], chainHex);
      bindProviderEvents(provider);
    } catch (err) {
      showError(mapProviderError(err));
    }
  }

  async function changeWalletAccount() {
    clearError();
    const provider = activeProvider || getProvider();
    if (!provider) return;
    try {
      await provider.request({
        method: 'wallet_requestPermissions',
        params: [{ eth_accounts: {} }],
      });
      const accounts = await provider.request({ method: 'eth_accounts' });
      const chainHex = await provider.request({ method: 'eth_chainId' });
      if (accounts && accounts.length > 0) {
        if (connectedAddress && accounts[0].toLowerCase() !== connectedAddress.toLowerCase()) {
          resetVerificationState('Wallet account changed. Please sign a new verification message.');
        }
        updateConnectedUI(accounts[0], chainHex);
      }
    } catch (err) {
      showError(mapProviderError(err));
    }
  }

  let eventsBound = false;
  function bindProviderEvents(provider) {
    if (eventsBound || !provider || typeof provider.on !== 'function') return;
    eventsBound = true;

    provider.on('accountsChanged', function (accounts) {
      if (!accounts || accounts.length === 0) {
        connectedAddress = null;
        if (connectedPanel) connectedPanel.hidden = true;
        if (connectBtn) connectBtn.hidden = false;
        if (statusPill) statusPill.classList.remove('is-connected');
        if (statusLabel) statusLabel.textContent = 'Disconnected';
        resetVerificationState('MetaMask was disconnected or locked. Please reconnect.');
        return;
      }
      if (connectedAddress && accounts[0].toLowerCase() !== connectedAddress.toLowerCase()) {
        resetVerificationState('Selected MetaMask account changed. A fresh signature verification is required.');
      }
      updateConnectedUI(accounts[0], '0x' + currentChainId.toString(16));
    });

    provider.on('chainChanged', function (chainHex) {
      currentChainId = parseInt(chainHex, 16) || 1;
      if (networkDisplay) {
        networkDisplay.textContent = NETWORK_NAMES[currentChainId] || ('Chain ID ' + currentChainId);
      }
    });

    provider.on('disconnect', function () {
      resetVerificationState('Wallet provider disconnected.');
    });
  }

  async function signAndVerify() {
    clearError();
    const provider = activeProvider || getProvider();
    if (!provider || !connectedAddress) {
      showError('Please connect MetaMask before signing.');
      return;
    }

    if (mode === 'admin_link' && adminPasswordInput && !adminPasswordInput.value) {
      showError('Please enter your current Administrator password before verifying.');
      adminPasswordInput.focus();
      return;
    }

    if (signBtn) {
      signBtn.disabled = true;
      signBtn.textContent = 'Requesting Signature...';
    }

    try {
      const challengePayload = {
        registration_reference: draftRef,
        tab_binding_id: tabId,
        wallet_address: connectedAddress,
        chain_id: currentChainId,
      };
      if (mode === 'admin_link' && adminPasswordInput) {
        challengePayload.current_password = adminPasswordInput.value;
      }

      const chResp = await fetch(challengeUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Tab-Session': tabId },
        body: JSON.stringify(challengePayload),
      });
      const chData = await chResp.json();
      if (!chResp.ok) {
        throw new Error(chData.message || 'Failed to generate verification challenge.');
      }

      const signature = await provider.request({
        method: 'personal_sign',
        params: [chData.message, connectedAddress],
      });

      if (signBtn) signBtn.textContent = 'Verifying Signature...';

      const verResp = await fetch(verifyUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Tab-Session': tabId },
        body: JSON.stringify({
          registration_reference: draftRef,
          tab_binding_id: tabId,
          challenge_reference: chData.challenge_reference,
          wallet_address: connectedAddress,
          signature: signature,
        }),
      });
      const verData = await verResp.json();
      if (!verResp.ok) {
        throw new Error(verData.message || 'Signature verification failed.');
      }

      isVerified = true;
      if (verifiedPanel) verifiedPanel.hidden = false;
      if (verifiedTimeEl) verifiedTimeEl.textContent = verData.verified_at;
      if (submitBtn) submitBtn.disabled = false;
      if (statusLabel) statusLabel.textContent = 'Signature Verified';
    } catch (err) {
      resetVerificationState(mapProviderError(err));
    } finally {
      if (signBtn) {
        signBtn.disabled = false;
        signBtn.textContent = isVerified ? 'Re-Verify Signature' : 'Sign & Verify';
      }
    }
  }

  if (connectBtn) connectBtn.addEventListener('click', connectMetaMask);
  if (retryBtn) retryBtn.addEventListener('click', connectMetaMask);
  if (changeWalletBtn) changeWalletBtn.addEventListener('click', changeWalletAccount);
  if (signBtn) signBtn.addEventListener('click', signAndVerify);

  if (copyBtn) {
    copyBtn.addEventListener('click', function () {
      if (!connectedAddress || !navigator.clipboard) return;
      navigator.clipboard.writeText(connectedAddress).then(function () {
        copyBtn.textContent = 'Copied';
        setTimeout(function () { copyBtn.textContent = 'Copy'; }, 1500);
      });
    });
  }
})();
