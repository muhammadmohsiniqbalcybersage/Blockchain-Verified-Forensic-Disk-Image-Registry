/* Live MetaMask Wallet Monitoring, BigInt Gas Estimation & Sepolia Deployment Verification */
(function () {
  "use strict";

  const SEPOLIA_CHAIN_ID = 11155111;
  const SEPOLIA_CHAIN_HEX = "0xaa36a7";
  const WEI_PER_ETH = 1000000000000000000n;
  const WEI_PER_GWEI = 1000000000n;
  const POLL_INTERVAL_MS = 15000;

  const _state = {
    installed: false,
    connectedAccount: "",
    authorizedAccounts: [],
    manuallyDisconnected: false,
    chainIdNum: null,
    balanceWei: null,
    registeredWallet: "",
    adminName: "",
    adminEmail: "",
    liveOwnershipVerified: false,
    liveOwnershipVerifiedAt: "",
    adminAuthorized: false,
    rpcConnected: false,
    selectedContract: "EvidenceRegistry",
    contracts: {},
    artifacts: {},
    estimatesByContract: {},
    baseFeeWei: null,
    priorityFeeWei: null,
    maxFeePerGasWei: null,
    gasPriceWei: null,
    gasError: "",
    lastUpdated: "",
    listenersAttached: false,
    pollTimer: null,
    refreshInFlight: false,
    deployInFlight: false,
    panelVisible: false,
  };

  function _tabToken() {
    return new URLSearchParams(window.location.search).get("tab") || "";
  }

  function _esc(s) {
    return String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  }

  function _toBigInt(val, fallback = 0n) {
    if (typeof val === "bigint") return val;
    if (val === null || val === undefined || val === "") return fallback;
    try {
      return BigInt(val);
    } catch {
      return fallback;
    }
  }

  function formatWeiToEth(wei, decimals = 6) {
    if (wei === null || wei === undefined) return "--";
    const w = _toBigInt(wei);
    const neg = w < 0n ? "-" : "";
    const abs = w < 0n ? -w : w;
    const whole = abs / WEI_PER_ETH;
    const rem = abs % WEI_PER_ETH;
    const fracStr = rem.toString().padStart(18, "0").slice(0, decimals).replace(/0+$/, "");
    return fracStr ? `${neg}${whole}.${fracStr}` : `${neg}${whole}`;
  }

  function formatWeiToGwei(wei, decimals = 3) {
    if (wei === null || wei === undefined) return "--";
    const w = _toBigInt(wei);
    const whole = w / WEI_PER_GWEI;
    const rem = w % WEI_PER_GWEI;
    const fracStr = rem.toString().padStart(9, "0").slice(0, decimals).replace(/0+$/, "");
    return fracStr ? `${whole}.${fracStr}` : `${whole}`;
  }

  function _getChainName(chainId) {
    const names = {
      1: "Ethereum Mainnet",
      11155111: "Ethereum Sepolia Testnet",
      1337: "Local Ganache / Dev",
      5: "Goerli Testnet",
      17000: "Holesky Testnet",
      137: "Polygon Mainnet",
    };
    return names[chainId] || (chainId ? `Chain #${chainId}` : "Unknown Network");
  }

  function _shortAddr(addr) {
    if (!addr || addr.length < 12) return addr || "--";
    return `${addr.slice(0, 8)}...${addr.slice(-6)}`;
  }

  function _setText(id, txt) {
    const el = document.getElementById(id);
    if (el) el.textContent = txt;
  }

  function _attachMetaMaskListeners() {
    if (_state.listenersAttached || !window.ethereum || typeof window.ethereum.on !== "function") return;
    _state.listenersAttached = true;

    window.ethereum.on("accountsChanged", (accounts) => {
      const next = Array.isArray(accounts) && accounts.length ? String(accounts[0]) : "";
      _state.connectedAccount = next;
      _state.estimatesByContract = {};
      _state.balanceWei = null;
      _state.gasError = "";
      mmRefreshWalletAndGas({ estimateAll: true });
    });

    window.ethereum.on("chainChanged", (chainHex) => {
      _state.chainIdNum = chainHex ? parseInt(chainHex, 16) : null;
      _state.estimatesByContract = {};
      _state.balanceWei = null;
      _state.baseFeeWei = null;
      _state.priorityFeeWei = null;
      _state.maxFeePerGasWei = null;
      _state.gasPriceWei = null;
      _state.gasError = "";
      mmRefreshWalletAndGas({ estimateAll: true });
    });

    window.ethereum.on("connect", () => {
      mmRefreshWalletAndGas({ estimateAll: false });
    });

    window.ethereum.on("disconnect", () => {
      _state.connectedAccount = "";
      _state.balanceWei = null;
      _state.estimatesByContract = {};
      _renderAll();
    });
  }

  async function _fetchWalletContext() {
    const resp = await fetch(`/api/admin/settings/blockchain/sepolia-wallet-context?tab=${encodeURIComponent(_tabToken())}`);
    const data = await resp.json();
    if (!resp.ok || !data.ok) {
      throw new Error(data.error || "Failed to load administrator wallet context.");
    }
    _state.adminAuthorized = Boolean(data.administrator_authorized);
    _state.adminName = (data.user && data.user.full_name) || "";
    _state.adminEmail = (data.user && data.user.email) || "";
    _state.registeredWallet = data.admin_wallet ? data.admin_wallet.display_wallet_address : "";
    const cmap = {};
    (data.contracts || []).forEach((c) => {
      cmap[c.contract_name] = c;
    });
    _state.contracts = cmap;
    return data;
  }

  async function _fetchArtifact(contractName) {
    if (_state.artifacts[contractName]) return _state.artifacts[contractName];
    const resp = await fetch(`/api/admin/settings/blockchain/sepolia-artifact?contract=${encodeURIComponent(contractName)}&tab=${encodeURIComponent(_tabToken())}`);
    const data = await resp.json();
    if (!resp.ok || !data.ok) {
      throw new Error(data.error || `Failed to load ${contractName} artifact.`);
    }
    _state.artifacts[contractName] = data;
    return data;
  }

  async function _fetchLiveFeesFromProvider(provider) {
    let baseFeeWei = 0n;
    let priorityFeeWei = 0n;
    let gasPriceWei = 0n;

    try {
      const gpHex = await provider.request({ method: "eth_gasPrice" });
      gasPriceWei = _toBigInt(gpHex, 0n);
    } catch {
      gasPriceWei = 0n;
    }

    try {
      const fh = await provider.request({ method: "eth_feeHistory", params: ["0x1", "latest", [50]] });
      if (fh && Array.isArray(fh.baseFeePerGas) && fh.baseFeePerGas.length) {
        baseFeeWei = _toBigInt(fh.baseFeePerGas[fh.baseFeePerGas.length - 1], 0n);
      }
      if (fh && Array.isArray(fh.reward) && fh.reward.length && fh.reward[0].length) {
        priorityFeeWei = _toBigInt(fh.reward[0][0], 0n);
      }
    } catch {
      // Fallback below
    }

    if (priorityFeeWei <= 0n) {
      try {
        const mpHex = await provider.request({ method: "eth_maxPriorityFeePerGas" });
        priorityFeeWei = _toBigInt(mpHex, 0n);
      } catch {
        priorityFeeWei = gasPriceWei > 0n && gasPriceWei < 1500000000n ? gasPriceWei : 1500000000n;
      }
    }

    const maxFeePerGasWei = baseFeeWei > 0n ? (baseFeeWei * 2n + priorityFeeWei) : (gasPriceWei > 0n ? gasPriceWei : priorityFeeWei);
    return { baseFeeWei, priorityFeeWei, maxFeePerGasWei, gasPriceWei };
  }

  async function _estimateSingleContract(contractName, fromAddr, fees) {
    const art = await _fetchArtifact(contractName);
    if (!art.bytecode || art.bytecode.length <= 2) {
      throw new Error(`Compiled bytecode missing for ${contractName}.`);
    }
    const estHex = await window.ethereum.request({
      method: "eth_estimateGas",
      params: [{ from: fromAddr, data: art.bytecode, value: "0x0" }],
    });
    const estimatedGas = _toBigInt(estHex, 0n);
    if (estimatedGas <= 0n) throw new Error(`Invalid gas estimate returned for ${contractName}.`);
    // 20% safety buffer for gasLimit
    const gasLimit = (estimatedGas * 120n) / 100n;
    const effPrice = fees.baseFeeWei > 0n ? (fees.baseFeeWei + fees.priorityFeeWei) : fees.maxFeePerGasWei;
    const estFeeWei = estimatedGas * effPrice;
    const maxCostWei = gasLimit * fees.maxFeePerGasWei;
    return {
      contractName,
      estimatedGas,
      gasLimit,
      estFeeWei,
      maxCostWei,
      bytecodeAvailable: true,
    };
  }

  async function mmRefreshWalletAndGas(opts = {}) {
    const estimateAll = Boolean(opts.estimateAll);
    if (_state.refreshInFlight) return;
    _state.refreshInFlight = true;
    try {
      await _fetchWalletContext();
      _state.installed = Boolean(window.ethereum);
      if (!_state.installed) {
        _state.connectedAccount = "";
        _state.chainIdNum = null;
        _state.balanceWei = null;
        _state.estimatesByContract = {};
        _state.gasError = "";
        try {
          const rpcInput = (document.getElementById("bc-rpc-sepolia")?.value || "").trim();
          const rpcResp = await fetch(`/api/admin/settings/blockchain/sepolia-rpc-fees?tab=${encodeURIComponent(_tabToken())}`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ rpc_url: rpcInput, contract_name: _state.selectedContract }),
          });
          const rpcData = await rpcResp.json();
          _state.rpcConnected = Boolean(rpcResp.ok && rpcData.ok);
          if (_state.rpcConnected) {
            _state.baseFeeWei = _toBigInt(rpcData.base_fee_wei, 0n);
            _state.priorityFeeWei = _toBigInt(rpcData.priority_fee_wei, 0n);
            _state.maxFeePerGasWei = _toBigInt(rpcData.max_fee_per_gas_wei, 0n);
            _state.gasPriceWei = _toBigInt(rpcData.gas_price_wei, 0n);
          }
        } catch {
          _state.rpcConnected = false;
        }
        _state.lastUpdated = new Date().toLocaleTimeString();
        _renderAll();
        return;
      }

      _attachMetaMaskListeners();
      const accounts = _state.manuallyDisconnected ? [] : await window.ethereum.request({ method: "eth_accounts" });
      _state.authorizedAccounts = Array.isArray(accounts) ? accounts.map(String) : [];
      // Select registered wallet if MetaMask returned it among authorized accounts, otherwise first active account; never assume accounts[0] is authorized.
      const regLower = (_state.registeredWallet || "").toLowerCase();
      const matchedInList = regLower ? _state.authorizedAccounts.find((a) => a.toLowerCase() === regLower) : null;
      _state.connectedAccount = matchedInList || (_state.authorizedAccounts.length ? _state.authorizedAccounts[0] : "");
      if (!_state.connectedAccount || _state.connectedAccount.toLowerCase() !== regLower) {
        _state.liveOwnershipVerified = false;
      }
      const chainHex = await window.ethereum.request({ method: "eth_chainId" });
      _state.chainIdNum = chainHex ? parseInt(chainHex, 16) : null;

      if (_state.connectedAccount && _state.chainIdNum === SEPOLIA_CHAIN_ID) {
        try {
          const balHex = await window.ethereum.request({
            method: "eth_getBalance",
            params: [_state.connectedAccount, "latest"],
          });
          _state.balanceWei = _toBigInt(balHex, 0n);
          _state.rpcConnected = true;
        } catch (balErr) {
          _state.balanceWei = null;
          _state.rpcConnected = false;
          _state.gasError = balErr && balErr.message ? balErr.message : "Failed to fetch Sepolia balance.";
        }

        try {
          const fees = await _fetchLiveFeesFromProvider(window.ethereum);
          _state.baseFeeWei = fees.baseFeeWei;
          _state.priorityFeeWei = fees.priorityFeeWei;
          _state.maxFeePerGasWei = fees.maxFeePerGasWei;
          _state.gasPriceWei = fees.gasPriceWei;
          _state.rpcConnected = true;
          _state.gasError = "";

          const targets = estimateAll
            ? ["EvidenceRegistry", "CustodyRegistry", "DocumentRegistry"]
            : [_state.selectedContract];
          for (const cname of targets) {
            try {
              const est = await _estimateSingleContract(cname, _state.connectedAccount, fees);
              _state.estimatesByContract[cname] = est;
            } catch (estErr) {
              if (cname === _state.selectedContract) {
                _state.gasError = estErr && estErr.message ? estErr.message : `Gas estimation failed for ${cname}.`;
              }
            }
          }
        } catch (feeErr) {
          _state.gasError = feeErr && feeErr.message ? feeErr.message : "Failed to query live Sepolia gas fees.";
        }
      } else {
        // Clear stale Sepolia balance & fees when disconnected or on wrong network
        _state.balanceWei = null;
        _state.baseFeeWei = null;
        _state.priorityFeeWei = null;
        _state.maxFeePerGasWei = null;
        _state.gasPriceWei = null;
        _state.estimatesByContract = {};
        _state.gasError = "";
        // Still check configured Sepolia RPC connectivity in background
        try {
          const rpcInput = (document.getElementById("bc-rpc-sepolia")?.value || "").trim();
          const rpcResp = await fetch(`/api/admin/settings/blockchain/sepolia-rpc-fees?tab=${encodeURIComponent(_tabToken())}`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ rpc_url: rpcInput, contract_name: _state.selectedContract }),
          });
          const rpcData = await rpcResp.json();
          _state.rpcConnected = Boolean(rpcResp.ok && rpcData.ok);
        } catch {
          _state.rpcConnected = false;
        }
      }

      _state.lastUpdated = new Date().toLocaleTimeString();
      _renderAll();
    } catch (err) {
      _state.gasError = err && err.message ? err.message : "Wallet monitoring error.";
      _renderAll();
    } finally {
      _state.refreshInFlight = false;
    }
  }

  function _computeReadiness() {
    const installed = _state.installed;
    const connected = Boolean(_state.connectedAccount);
    const matched = Boolean(
      connected &&
      _state.registeredWallet &&
      _state.connectedAccount.toLowerCase() === _state.registeredWallet.toLowerCase()
    );
    const sepolia = _state.chainIdNum === SEPOLIA_CHAIN_ID;
    const rpc = _state.rpcConnected;
    const cInfo = _state.contracts[_state.selectedContract] || {};
    const alreadyDeployed = Boolean(cInfo.deployed && cInfo.contract_address);
    const bytecode = cInfo.artifact_available !== false;
    const est = _state.estimatesByContract[_state.selectedContract];
    const estimated = Boolean(est && est.estimatedGas > 0n && !_state.gasError);
    const hasBalance = _state.balanceWei !== null;
    const sufficient = Boolean(hasBalance && estimated && _state.balanceWei >= est.maxCostWei);
    const admin = _state.adminAuthorized;

    const allReady = Boolean(
      installed && connected && matched && sepolia && rpc && bytecode && estimated && sufficient && admin && !alreadyDeployed
    );

    return {
      installed,
      connected,
      matched,
      sepolia,
      rpc,
      bytecode,
      estimated,
      balance: sufficient,
      admin,
      alreadyDeployed,
      allReady,
      est,
    };
  }

  function _renderAll() {
    const r = _computeReadiness();

    // Update Contract Cards
    let combinedWei = 0n;
    let combinedCount = 0;
    ["EvidenceRegistry", "CustodyRegistry", "DocumentRegistry"].forEach((cname) => {
      const card = document.querySelector(`.mm-contract-opt[data-contract="${cname}"]`);
      if (card) card.classList.toggle("selected", cname === _state.selectedContract);
      const ci = _state.contracts[cname] || {};
      const statEl = document.getElementById(`mm-cstat-${cname}`);
      const addrEl = document.getElementById(`mm-caddr-${cname}`);
      const feeEl = document.getElementById(`mm-cfee-${cname}`);
      if (statEl) {
        statEl.className = `badge ${ci.deployed ? "badge-success" : "badge-warning"}`;
        statEl.textContent = ci.deployed ? "Deployed" : "Undeployed";
      }
      if (addrEl) {
        addrEl.textContent = ci.deployed ? _shortAddr(ci.contract_address) : "Not deployed on Sepolia";
      }
      const est = _state.estimatesByContract[cname];
      if (feeEl) {
        feeEl.textContent = est ? `Est: ${formatWeiToEth(est.estFeeWei, 6)} ETH` : (ci.deployed ? "Already deployed" : "Est. fee: Click Estimate");
      }
      if (!ci.deployed && est) {
        combinedWei += est.maxCostWei;
        combinedCount += 1;
      }
    });
    _setText(
      "mm-combined-cost",
      combinedCount > 0
        ? `Combined undeployed max cost (${combinedCount}): ${formatWeiToEth(combinedWei, 6)} ETH`
        : "Combined undeployed est.: --"
    );

    // Install & Connection
    const cardInstall = document.getElementById("mm-card-install");
    if (!_state.installed) {
      if (cardInstall) cardInstall.className = "mm-kpi-card accent-grey";
      _setText("mm-install-status", "MetaMask Not Installed");
      _setText("mm-conn-status", "Install MetaMask browser extension");
    } else if (!_state.connectedAccount) {
      if (cardInstall) cardInstall.className = "mm-kpi-card accent-amber";
      _setText("mm-install-status", "MetaMask Installed");
      _setText("mm-conn-status", "Wallet Not Connected");
    } else {
      if (cardInstall) cardInstall.className = "mm-kpi-card accent-green";
      _setText("mm-install-status", "MetaMask Installed & Connected");
      _setText("mm-conn-status", `Authorized account active`);
    }

    // Ownership Verification
    const cardVerify = document.getElementById("mm-card-verify");
    if (!_state.installed) {
      if (cardVerify) cardVerify.className = "mm-kpi-card accent-grey";
      _setText("mm-verify-status", "MetaMask Not Installed");
    } else if (!_state.connectedAccount) {
      if (cardVerify) cardVerify.className = "mm-kpi-card accent-amber";
      _setText("mm-verify-status", "Wallet Not Connected");
    } else if (r.matched) {
      if (cardVerify) cardVerify.className = "mm-kpi-card accent-green";
      _setText("mm-verify-status", "Registered Wallet Matched");
    } else {
      if (cardVerify) cardVerify.className = "mm-kpi-card accent-red";
      _setText("mm-verify-status", "Different Wallet Connected");
    }
    _setText(
      "mm-network-info",
      _state.chainIdNum !== null
        ? `${_getChainName(_state.chainIdNum)} (Chain ID ${_state.chainIdNum})`
        : "Network: Not Detected"
    );

    _setText("mm-admin-name", _state.adminName || "--");
    _setText("mm-admin-email", _state.adminEmail || "--");
    _setText("mm-connected-addr", _state.connectedAccount || "Not Connected");
    _setText("mm-registered-addr", _state.registeredWallet || "No Registered Admin Wallet in SQLite");

    const mismatchBanner = document.getElementById("mm-mismatch-banner");
    if (mismatchBanner) {
      if (_state.connectedAccount && !r.matched) {
        mismatchBanner.style.display = "block";
        _setText(
          "mm-mismatch-details",
          `Expected Registered Wallet: ${_state.registeredWallet || "None"} · Currently Connected: ${_state.connectedAccount}`
        );
      } else {
        mismatchBanner.style.display = "none";
      }
    }

    const ownBadge = document.getElementById("mm-ownership-badge");
    const ownSub = document.getElementById("mm-ownership-sub");
    if (ownBadge && ownSub) {
      if (_state.liveOwnershipVerified && r.matched) {
        ownBadge.textContent = "Cryptographically Verified";
        ownBadge.style.color = "#10B981";
        ownSub.textContent = `EIP-4361 signed ${_state.liveOwnershipVerifiedAt || "just now"}`;
      } else if (r.matched) {
        ownBadge.textContent = "Matched (Ready to Sign)";
        ownBadge.style.color = "#22D3EE";
        ownSub.textContent = "Click Verify Wallet Ownership to re-sign";
      } else if (_state.connectedAccount) {
        ownBadge.textContent = "Mismatch / Unverified";
        ownBadge.style.color = "#EF4444";
        ownSub.textContent = "Switch to registered wallet in MetaMask";
      } else {
        ownBadge.textContent = "Wallet Not Connected";
        ownBadge.style.color = "#F59E0B";
        ownSub.textContent = "Connect MetaMask to verify ownership";
      }
    }

    try {
      window.dispatchEvent(new CustomEvent("forensic:walletChanged", {
        detail: {
          connectedAccount: _state.connectedAccount,
          registeredWallet: _state.registeredWallet,
          matched: r.matched,
          chainId: _state.chainIdNum,
          balanceWei: _state.balanceWei !== null ? _state.balanceWei.toString() : null,
        },
      }));
    } catch {}

    // Etherscan button link
    const ethBtn = document.getElementById("mm-btn-etherscan");
    if (ethBtn) {
      const targetAddr = _state.connectedAccount || _state.registeredWallet;
      ethBtn.href = targetAddr ? `https://sepolia.etherscan.io/address/${targetAddr}` : "https://sepolia.etherscan.io";
    }

    // Balance
    if (_state.balanceWei !== null) {
      _setText("mm-balance-eth", `${formatWeiToEth(_state.balanceWei, 6)} ETH`);
      _setText("mm-balance-wei", `${_state.balanceWei.toString()} Wei`);
    } else {
      _setText("mm-balance-eth", "-- ETH");
      _setText("mm-balance-wei", _state.chainIdNum && _state.chainIdNum !== SEPOLIA_CHAIN_ID ? "Switch to Sepolia (11155111)" : "-- Wei");
    }

    // Gas Fees
    if (_state.maxFeePerGasWei !== null) {
      _setText("mm-gas-price-gwei", `${formatWeiToGwei(_state.gasPriceWei || _state.maxFeePerGasWei, 3)} Gwei`);
      _setText(
        "mm-fee-breakdown",
        `Base: ${formatWeiToGwei(_state.baseFeeWei, 2)} · Priority: ${formatWeiToGwei(_state.priorityFeeWei, 2)} · Max: ${formatWeiToGwei(_state.maxFeePerGasWei, 2)} Gwei`
      );
    } else {
      _setText("mm-gas-price-gwei", "-- Gwei");
      _setText("mm-fee-breakdown", "Base: -- · Priority: -- · Max: --");
    }

    // Deployment Cost & Remaining
    const est = r.est;
    const cardMax = document.getElementById("mm-card-maxcost");
    const insuffBanner = document.getElementById("mm-insufficient-banner");
    if (est) {
      _setText("mm-est-fee-eth", `${formatWeiToEth(est.estFeeWei, 6)} ETH`);
      _setText("mm-est-gas-units", `Gas Est: ${est.estimatedGas.toString()} · Limit: ${est.gasLimit.toString()}`);
      _setText("mm-max-cost-eth", `Max: ${formatWeiToEth(est.maxCostWei, 6)} ETH`);

      if (_state.balanceWei !== null) {
        if (_state.balanceWei >= est.maxCostWei) {
          const rem = _state.balanceWei - est.maxCostWei;
          if (cardMax) cardMax.className = "mm-kpi-card accent-green";
          _setText("mm-remaining-eth", `Remaining: ${formatWeiToEth(rem, 6)} ETH · Needed: 0 ETH`);
          if (insuffBanner) insuffBanner.style.display = "none";
        } else {
          const needed = est.maxCostWei - _state.balanceWei;
          if (cardMax) cardMax.className = "mm-kpi-card accent-red";
          _setText("mm-remaining-eth", `Remaining: 0 ETH · Needed: ${formatWeiToEth(needed, 6)} ETH`);
          if (insuffBanner) {
            insuffBanner.style.display = "block";
            _setText(
              "mm-insufficient-details",
              `Available Balance: ${formatWeiToEth(_state.balanceWei, 6)} ETH · Required Maximum Cost: ${formatWeiToEth(est.maxCostWei, 6)} ETH · Additional ETH Required: ${formatWeiToEth(needed, 6)} ETH`
            );
          }
        }
      } else {
        if (cardMax) cardMax.className = "mm-kpi-card accent-amber";
        _setText("mm-remaining-eth", "Remaining: -- · Needed: --");
        if (insuffBanner) insuffBanner.style.display = "none";
      }
    } else {
      _setText("mm-est-fee-eth", "-- ETH");
      _setText("mm-est-gas-units", "Gas Est: -- · Limit: --");
      _setText("mm-max-cost-eth", "-- ETH");
      _setText("mm-remaining-eth", "Remaining: -- · Needed: --");
      if (insuffBanner) insuffBanner.style.display = "none";
    }

    // Gas Error
    const gasErrEl = document.getElementById("mm-gas-error");
    if (gasErrEl) {
      if (_state.gasError) {
        gasErrEl.style.display = "block";
        gasErrEl.textContent = `Gas / RPC Notice: ${_state.gasError}`;
      } else {
        gasErrEl.style.display = "none";
      }
    }

    // Checklist
    const checksMap = {
      installed: r.installed,
      connected: r.connected,
      matched: r.matched,
      sepolia: r.sepolia,
      rpc: r.rpc,
      bytecode: r.bytecode,
      estimated: r.estimated,
      balance: r.balance,
      admin: r.admin,
    };
    Object.entries(checksMap).forEach(([key, ok]) => {
      const item = document.querySelector(`#mm-checklist .mm-check-item[data-check="${key}"]`);
      if (!item) return;
      item.className = `mm-check-item ${ok ? "pass" : "fail"}`;
      const icon = item.querySelector("span");
      if (icon) icon.textContent = ok ? "✓" : "✕";
    });

    // Readiness Badge & Deploy Button
    const rBadge = document.getElementById("mm-readiness-badge");
    const deployBtn = document.getElementById("bc-deploy-sepolia-btn");
    if (r.alreadyDeployed) {
      if (rBadge) { rBadge.className = "badge badge-success"; rBadge.textContent = `${_state.selectedContract} Deployed`; }
      if (deployBtn) { deployBtn.disabled = true; deployBtn.textContent = "Already Deployed"; }
    } else if (r.allReady) {
      if (rBadge) { rBadge.className = "badge badge-success"; rBadge.textContent = "READY TO DEPLOY"; }
      if (deployBtn) { deployBtn.disabled = false; deployBtn.textContent = `Deploy ${_state.selectedContract}`; }
    } else if (_state.balanceWei !== null && est && !r.balance) {
      if (rBadge) { rBadge.className = "badge badge-danger"; rBadge.textContent = "Insufficient Sepolia ETH"; }
      if (deployBtn) { deployBtn.disabled = true; deployBtn.textContent = "Deploy Contract"; }
    } else {
      if (rBadge) { rBadge.className = "badge badge-warning"; rBadge.textContent = "Action Required"; }
      if (deployBtn) { deployBtn.disabled = true; deployBtn.textContent = "Deploy Contract"; }
    }

    _setText("mm-last-updated", `Updated: ${_state.lastUpdated || "--"}`);
    if (_state.balanceWei !== null && _state.balanceWei === 0n && r.matched && est) {
      const insuffBannerEl = document.getElementById("mm-insufficient-banner");
      if (insuffBannerEl) {
        insuffBannerEl.style.display = "block";
      }
    }
  }

  window.mmSelectContract = function (contractName) {
    _state.selectedContract = contractName;
    mmRefreshWalletAndGas({ estimateAll: false });
  };

  window.mmConnectWallet = async function () {
    if (!window.ethereum) {
      ssAlert("MetaMask extension is not installed in this browser.", "error");
      return;
    }
    try {
      _state.manuallyDisconnected = false;
      const accounts = await window.ethereum.request({ method: "eth_requestAccounts" });
      _state.authorizedAccounts = Array.isArray(accounts) ? accounts.map(String) : [];
      _state.connectedAccount = _state.authorizedAccounts.length ? _state.authorizedAccounts[0] : "";
      await mmRefreshWalletAndGas({ estimateAll: true });
    } catch (err) {
      ssAlert(err && err.message ? err.message : "Wallet connection rejected.", "error");
    }
  };

  window.mmChangeConnectedWallet = async function () {
    if (!window.ethereum) {
      ssAlert("MetaMask extension is not installed in this browser.", "error");
      return;
    }
    try {
      _state.manuallyDisconnected = false;
      await window.ethereum.request({
        method: "wallet_requestPermissions",
        params: [{ eth_accounts: {} }],
      });
      const accounts = await window.ethereum.request({ method: "eth_accounts" });
      _state.authorizedAccounts = Array.isArray(accounts) ? accounts.map(String) : [];
      _state.connectedAccount = _state.authorizedAccounts.length ? _state.authorizedAccounts[0] : "";
      await mmRefreshWalletAndGas({ estimateAll: true });
    } catch (err) {
      ssAlert(err && err.message ? err.message : "Account selection cancelled.", "error");
    }
  };

  window.mmReconnectRegisteredWallet = async function () {
    if (!window.ethereum) {
      ssAlert("MetaMask extension is not installed in this browser.", "error");
      return;
    }
    await _fetchWalletContext();
    if (!_state.registeredWallet) {
      ssAlert("No registered Administrator wallet is stored in SQLite.", "error");
      return;
    }
    try {
      _state.manuallyDisconnected = false;
      ssAlert(`Please select your registered Administrator wallet (${_state.registeredWallet}) inside MetaMask.`, "info");
      await window.ethereum.request({
        method: "wallet_requestPermissions",
        params: [{ eth_accounts: {} }],
      });
      const accounts = await window.ethereum.request({ method: "eth_accounts" });
      _state.authorizedAccounts = Array.isArray(accounts) ? accounts.map(String) : [];
      const regLower = _state.registeredWallet.toLowerCase();
      const matched = _state.authorizedAccounts.find((a) => a.toLowerCase() === regLower);
      _state.connectedAccount = matched || (_state.authorizedAccounts.length ? _state.authorizedAccounts[0] : "");
      await mmRefreshWalletAndGas({ estimateAll: true });
      if (!matched) {
        ssAlert(`MetaMask returned ${_state.connectedAccount || "no account"}, which does not match ${_state.registeredWallet}. Switch MetaMask to ${_state.registeredWallet}, or click "Change Registered Wallet" to replace it with ${_state.connectedAccount || "your new wallet"}.`, "error");
      } else {
        ssAlert(`Reconnected registered Administrator wallet ${matched}.`, "success");
      }
    } catch (err) {
      ssAlert(err && err.message ? err.message : "Reconnect cancelled.", "error");
    }
  };

  window.mmDisconnectWallet = async function () {
    _state.manuallyDisconnected = true;
    _state.connectedAccount = "";
    _state.authorizedAccounts = [];
    _state.balanceWei = null;
    _state.estimatesByContract = {};
    _state.liveOwnershipVerified = false;
    _state.liveOwnershipVerifiedAt = "";
    if (window.ethereum) {
      try {
        await window.ethereum.request({
          method: "wallet_revokePermissions",
          params: [{ eth_accounts: {} }],
        });
      } catch {
        // Older MetaMask versions may not support wallet_revokePermissions
      }
    }
    _renderAll();
    ssAlert("Disconnected MetaMask session from this panel. Your registered wallet in SQLite remains preserved.", "info");
  };

  window.mmVerifyWalletOwnership = async function () {
    if (!window.ethereum) {
      ssAlert("MetaMask extension is not installed in this browser.", "error");
      return;
    }
    if (!_state.connectedAccount) {
      ssAlert("Connect MetaMask first before verifying wallet ownership.", "error");
      return;
    }
    try {
      const chResp = await fetch(`/api/admin/settings/blockchain/wallet-ownership/challenge?tab=${encodeURIComponent(_tabToken())}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          wallet_address: _state.connectedAccount,
          chain_id: _state.chainIdNum || SEPOLIA_CHAIN_ID,
        }),
      });
      const ch = await chResp.json();
      if (!chResp.ok || !ch.ok) {
        throw new Error(ch.error || "Failed to create ownership challenge.");
      }
      const sig = await window.ethereum.request({
        method: "personal_sign",
        params: [ch.message, _state.connectedAccount],
      });
      const verResp = await fetch(`/api/admin/settings/blockchain/wallet-ownership/verify?tab=${encodeURIComponent(_tabToken())}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          challenge_reference: ch.challenge_reference,
          wallet_address: _state.connectedAccount,
          signature: sig,
        }),
      });
      const ver = await verResp.json();
      if (!verResp.ok || !ver.ok) {
        throw new Error(ver.error || "Ownership verification failed.");
      }
      _state.liveOwnershipVerified = true;
      _state.liveOwnershipVerifiedAt = ver.verified_at || new Date().toLocaleTimeString();
      _renderAll();
      ssAlert(`Wallet ownership cryptographically verified for ${ver.verified_wallet}.`, "success");
    } catch (err) {
      _state.liveOwnershipVerified = false;
      _renderAll();
      ssAlert(err && err.message ? err.message : "Wallet ownership verification failed.", "error");
    }
  };

  let _pendingRegChallenge = null;

  window.mmOpenChangeRegisteredModal = function () {
    _pendingRegChallenge = null;
    const modal = document.getElementById("mm-change-reg-modal");
    const errEl = document.getElementById("mm-creg-error");
    const pwEl = document.getElementById("mm-creg-password");
    const cbEl = document.getElementById("mm-creg-confirm-cb");
    const wEl = document.getElementById("mm-creg-wallet");
    const subBtn = document.getElementById("mm-creg-submit");
    if (errEl) { errEl.style.display = "none"; errEl.textContent = ""; }
    if (pwEl) pwEl.value = "";
    if (cbEl) cbEl.checked = false;
    if (wEl) wEl.value = _state.connectedAccount || "";
    _setText("mm-creg-prev-wallet", _state.registeredWallet || "None Registered");
    _setText("mm-creg-curr-wallet", _state.connectedAccount || "Not Connected");
    if (subBtn) subBtn.disabled = true;
    if (modal) modal.classList.add("open");
  };

  window.mmCloseChangeRegisteredModal = function () {
    _pendingRegChallenge = null;
    const modal = document.getElementById("mm-change-reg-modal");
    if (modal) modal.classList.remove("open");
  };

  window.mmPickNewRegisteredWallet = async function () {
    _pendingRegChallenge = null;
    const subBtn = document.getElementById("mm-creg-submit");
    if (subBtn) subBtn.disabled = true;
    if (!window.ethereum) {
      ssAlert("MetaMask extension is not installed.", "error");
      return;
    }
    try {
      await window.ethereum.request({ method: "wallet_requestPermissions", params: [{ eth_accounts: {} }] });
      const accounts = await window.ethereum.request({ method: "eth_accounts" });
      const picked = Array.isArray(accounts) && accounts.length ? String(accounts[0]) : "";
      const wEl = document.getElementById("mm-creg-wallet");
      if (wEl) wEl.value = picked;
    } catch (err) {
      const errEl = document.getElementById("mm-creg-error");
      if (errEl) { errEl.style.display = "block"; errEl.textContent = err.message || "Wallet selection cancelled."; }
    }
  };

  window.mmVerifyNewRegisteredWallet = async function () {
    const pw = document.getElementById("mm-creg-password")?.value || "";
    const newWallet = (document.getElementById("mm-creg-wallet")?.value || "").trim();
    const errEl = document.getElementById("mm-creg-error");
    const vBtn = document.getElementById("mm-creg-verify-btn");
    const subBtn = document.getElementById("mm-creg-submit");
    if (errEl) { errEl.style.display = "none"; errEl.textContent = ""; }
    _pendingRegChallenge = null;
    if (subBtn) subBtn.disabled = true;
    try {
      if (!window.ethereum) throw new Error("MetaMask extension is required.");
      if (!pw) throw new Error("Current password confirmation is required.");
      const liveAccs = await window.ethereum.request({ method: "eth_accounts" });
      const liveActive = Array.isArray(liveAccs) && liveAccs.length ? String(liveAccs[0]) : "";
      if (liveActive && (!newWallet || liveActive.toLowerCase() !== newWallet.toLowerCase())) {
        const wEl = document.getElementById("mm-creg-wallet");
        if (wEl) wEl.value = liveActive;
      }
      const targetWallet = liveActive || newWallet;
      if (!targetWallet) throw new Error("Select a new MetaMask wallet address first.");
      if (vBtn) { vBtn.disabled = true; vBtn.textContent = "Verifying Password & Nonce..."; }

      const cid = _state.chainIdNum || SEPOLIA_CHAIN_ID;
      const chResp = await fetch(`/api/admin/settings/blockchain/change-registered-wallet/challenge?tab=${encodeURIComponent(_tabToken())}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ current_password: pw, wallet_address: targetWallet, chain_id: cid }),
      });
      const ch = await chResp.json();
      if (!chResp.ok || !ch.ok) throw new Error(ch.error || "Challenge creation failed.");

      if (vBtn) vBtn.textContent = "Waiting for MetaMask Signature...";
      const sig = await window.ethereum.request({ method: "personal_sign", params: [ch.message, targetWallet] });

      const verResp = await fetch(`/api/admin/settings/blockchain/change-registered-wallet/verify-signature?tab=${encodeURIComponent(_tabToken())}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          challenge_reference: ch.challenge_reference,
          wallet_address: targetWallet,
          signature: sig,
          chain_id: cid,
        }),
      });
      const ver = await verResp.json();
      if (!verResp.ok || !ver.ok) throw new Error(ver.error || "Digital signature verification failed.");

      _pendingRegChallenge = { challenge_reference: ch.challenge_reference, wallet_address: targetWallet, signature: sig };
      if (subBtn) subBtn.disabled = false;
      if (errEl) {
        errEl.style.display = "block";
        errEl.style.color = "#34D399";
        errEl.textContent = `Digital signature verified off-chain for ${ver.recovered_signer}. Check confirmation and click Confirm Wallet Replacement.`;
      }
    } catch (err) {
      if (errEl) { errEl.style.display = "block"; errEl.style.color = "#FCA5A5"; errEl.textContent = err.message || "Verification failed."; }
    } finally {
      if (vBtn) { vBtn.disabled = false; vBtn.textContent = "Verify New Wallet"; }
    }
  };

  window.mmSubmitChangeRegisteredWallet = async function () {
    const confirmed = Boolean(document.getElementById("mm-creg-confirm-cb")?.checked);
    const errEl = document.getElementById("mm-creg-error");
    const btn = document.getElementById("mm-creg-submit");
    if (errEl) { errEl.style.display = "none"; errEl.textContent = ""; }
    try {
      if (!_pendingRegChallenge) throw new Error("Click Verify New Wallet and sign in MetaMask first.");
      if (!confirmed) throw new Error("Please check the explicit confirmation box.");
      if (btn) { btn.disabled = true; btn.textContent = "Confirming Replacement..."; }

      const confResp = await fetch(`/api/admin/settings/blockchain/change-registered-wallet/confirm?tab=${encodeURIComponent(_tabToken())}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          challenge_reference: _pendingRegChallenge.challenge_reference,
          wallet_address: _pendingRegChallenge.wallet_address,
          signature: _pendingRegChallenge.signature,
          explicit_confirm: true,
        }),
      });
      const conf = await confResp.json();
      if (!confResp.ok || !conf.ok) throw new Error(conf.error || "Failed to update registered wallet.");

      _pendingRegChallenge = null;
      _state.estimatesByContract = {};
      _state.balanceWei = null;
      _state.liveOwnershipVerified = false;
      _state.liveOwnershipVerifiedAt = "";
      window.mmCloseChangeRegisteredModal();
      await mmRefreshWalletAndGas({ estimateAll: true });
      if (typeof window.ssTestNetwork === "function") {
        await window.ssTestNetwork("sepolia");
      }
      if (_state.balanceWei !== null && _state.balanceWei === 0n) {
        ssAlert("Wallet successfully verified. Insufficient Sepolia ETH for deployment.", "info");
      } else {
        ssAlert(`Registered Administrator wallet updated to ${conf.wallet_address}.`, "success");
      }
    } catch (err) {
      if (errEl) { errEl.style.display = "block"; errEl.style.color = "#FCA5A5"; errEl.textContent = err.message || "Update failed."; }
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = "Confirm Wallet Replacement"; }
    }
  };

  window.mmSwitchToSepolia = async function () {
    if (!window.ethereum) {
      ssAlert("MetaMask extension is not installed in this browser.", "error");
      return;
    }
    try {
      await window.ethereum.request({
        method: "wallet_switchEthereumChain",
        params: [{ chainId: SEPOLIA_CHAIN_HEX }],
      });
    } catch (switchErr) {
      if (switchErr && switchErr.code === 4902) {
        const rpcVal = (document.getElementById("bc-rpc-sepolia")?.value || "https://ethereum-sepolia-rpc.publicnode.com").trim();
        await window.ethereum.request({
          method: "wallet_addEthereumChain",
          params: [{
            chainId: SEPOLIA_CHAIN_HEX,
            chainName: "Ethereum Sepolia Testnet",
            nativeCurrency: { name: "SepoliaETH", symbol: "ETH", decimals: 18 },
            rpcUrls: [rpcVal],
            blockExplorerUrls: ["https://sepolia.etherscan.io"],
          }],
        });
      } else {
        ssAlert(switchErr && switchErr.message ? switchErr.message : "Network switch rejected.", "error");
        return;
      }
    }
    await mmRefreshWalletAndGas({ estimateAll: true });
  };

  window.mmCopyWalletAddress = async function () {
    const addr = _state.connectedAccount || _state.registeredWallet;
    if (!addr) {
      ssAlert("No wallet address available to copy.", "error");
      return;
    }
    try {
      await navigator.clipboard.writeText(addr);
      ssAlert(`Copied wallet address: ${addr}`, "success");
    } catch {
      ssAlert(`Wallet address: ${addr}`, "info");
    }
  };

  window.mmRefreshWalletAndGas = mmRefreshWalletAndGas;

  window.ssDeploySepoliaMetaMask = async function () {
    await mmRefreshWalletAndGas({ estimateAll: false });
    const r = _computeReadiness();
    if (!r.allReady) {
      ssAlert("All 9 deployment readiness checks must pass before deploying.", "error");
      return;
    }
    const est = r.est;
    const rem = _state.balanceWei - est.maxCostWei;
    _setText("mm-mod-contract", _state.selectedContract);
    _setText("mm-mod-network", "Ethereum Sepolia Testnet (11155111)");
    _setText("mm-mod-sender", _state.connectedAccount);
    _setText("mm-mod-balance", `${formatWeiToEth(_state.balanceWei, 6)} ETH`);
    _setText("mm-mod-estfee", `${formatWeiToEth(est.estFeeWei, 6)} ETH (${est.estimatedGas.toString()} gas)`);
    _setText("mm-mod-maxcost", `${formatWeiToEth(est.maxCostWei, 6)} ETH (limit ${est.gasLimit.toString()})`);
    _setText("mm-mod-remaining", `${formatWeiToEth(rem, 6)} ETH`);
    const modErr = document.getElementById("mm-mod-error");
    if (modErr) { modErr.style.display = "none"; modErr.textContent = ""; }
    const modal = document.getElementById("mm-deploy-modal");
    if (modal) modal.classList.add("open");
  };

  window.mmCloseDeployModal = function () {
    if (_state.deployInFlight) return;
    const modal = document.getElementById("mm-deploy-modal");
    if (modal) modal.classList.remove("open");
  };

  window.mmExecuteConfirmedDeployment = async function () {
    if (_state.deployInFlight) return;
    _state.deployInFlight = true;
    const confirmBtn = document.getElementById("mm-mod-confirm");
    const cancelBtn = document.getElementById("mm-mod-cancel");
    const modErr = document.getElementById("mm-mod-error");
    const out = document.getElementById("bc-status-sepolia");
    if (confirmBtn) { confirmBtn.disabled = true; confirmBtn.textContent = "Re-verifying Prerequisites..."; }
    if (cancelBtn) cancelBtn.disabled = true;
    if (modErr) { modErr.style.display = "none"; modErr.textContent = ""; }

    try {
      // Immediate pre-submission recheck of account, network, balance, gas estimate, and permissions
      await mmRefreshWalletAndGas({ estimateAll: false });
      const r = _computeReadiness();
      if (!r.allReady) {
        throw new Error("Deployment prerequisites changed or failed re-verification. Transaction was NOT opened.");
      }

      const art = await _fetchArtifact(_state.selectedContract);
      const est = r.est;

      if (confirmBtn) confirmBtn.textContent = "Waiting for MetaMask Approval...";
      const txParams = {
        from: _state.connectedAccount,
        data: art.bytecode,
        gas: "0x" + est.gasLimit.toString(16),
      };
      if (_state.baseFeeWei > 0n && _state.maxFeePerGasWei > 0n) {
        txParams.maxPriorityFeePerGas = "0x" + _state.priorityFeeWei.toString(16);
        txParams.maxFeePerGas = "0x" + _state.maxFeePerGasWei.toString(16);
      }

      const txHash = await window.ethereum.request({
        method: "eth_sendTransaction",
        params: [txParams],
      });

      if (confirmBtn) confirmBtn.textContent = "Confirming on Sepolia...";
      if (out) out.textContent = `Confirming ${_state.selectedContract} (${txHash.slice(0, 14)}...)...`;

      let receipt = null;
      for (let i = 0; i < 45; i++) {
        receipt = await window.ethereum.request({ method: "eth_getTransactionReceipt", params: [txHash] });
        if (receipt) break;
        await new Promise((res) => setTimeout(res, 3000));
      }
      if (!receipt) throw new Error("Deployment confirmation timed out waiting for receipt.");
      if (receipt.status !== "0x1" && receipt.status !== 1) {
        throw new Error("On-chain deployment transaction reverted (status != 0x1).");
      }
      if (!receipt.contractAddress) {
        throw new Error("Transaction receipt did not contain a deployed contractAddress.");
      }

      const gasUsed = _toBigInt(receipt.gasUsed, 0n);
      const effPrice = _toBigInt(receipt.effectiveGasPrice || _state.gasPriceWei, 0n);
      const actualFeeWei = gasUsed * effPrice;

      const saveResp = await fetch(`/api/admin/settings/blockchain/save-deployment?tab=${encodeURIComponent(_tabToken())}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          contract_name: _state.selectedContract,
          rpc_url: (document.getElementById("bc-rpc-sepolia")?.value || "").trim(),
          tx_hash: txHash,
          contract_address: receipt.contractAddress,
          deployer_address: _state.connectedAccount,
        }),
      });
      const saved = await saveResp.json();
      if (!saveResp.ok || !saved.ok) {
        throw new Error(saved.error || "Failed to verify and persist Sepolia deployment.");
      }

      if (_state.selectedContract === "EvidenceRegistry") {
        const cInput = document.getElementById("bc-contract-sepolia");
        if (cInput) cInput.value = receipt.contractAddress;
      }
      if (saved.header_badge && typeof window._bcSyncHeaderBadge === "function") {
        window._bcSyncHeaderBadge(saved.header_badge);
      }

      _state.deployInFlight = false;
      window.mmCloseDeployModal();
      ssAlert(
        `${_state.selectedContract} deployed at ${receipt.contractAddress} (Block #${parseInt(receipt.blockNumber, 16)}, Actual Fee: ${formatWeiToEth(actualFeeWei, 6)} ETH).`,
        "success"
      );
      await mmRefreshWalletAndGas({ estimateAll: false });
      if (typeof window.ssTestNetwork === "function") {
        await window.ssTestNetwork("sepolia");
      }
    } catch (err) {
      const msg = err && err.message ? err.message : "Deployment failed.";
      if (modErr) { modErr.style.display = "block"; modErr.textContent = msg; }
      if (out) out.innerHTML = `<span style="color:#EF4444;">${_esc(msg)}</span>`;
    } finally {
      _state.deployInFlight = false;
      if (confirmBtn) { confirmBtn.disabled = false; confirmBtn.textContent = "Confirm & Open MetaMask"; }
      if (cancelBtn) cancelBtn.disabled = false;
    }
  };

  window.mmOnBlockchainTabVisible = function (visible) {
    _state.panelVisible = Boolean(visible);
    if (_state.panelVisible) {
      mmRefreshWalletAndGas({ estimateAll: true });
      if (!_state.pollTimer) {
        _state.pollTimer = setInterval(() => {
          if (_state.panelVisible && !document.hidden) {
            mmRefreshWalletAndGas({ estimateAll: false });
          }
        }, POLL_INTERVAL_MS);
      }
    } else if (_state.pollTimer) {
      clearInterval(_state.pollTimer);
      _state.pollTimer = null;
    }
  };

  // Expose BigInt helpers for automated verification
  window.__sepoliaWalletHelpers = {
    formatWeiToEth,
    formatWeiToGwei,
    getState: () => _state,
    computeReadiness: _computeReadiness,
  };
})();
