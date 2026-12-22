/* My Profile > Wallet Management JS (Off-Chain EIP-4361 Replacement & Live Sepolia Balance) */
(function () {
  "use strict";

  const SEPOLIA_CHAIN_ID = 11155111;
  const WEI_PER_ETH = 1000000000000000000n;

  const _pw = {
    connected: "",
    registered: "",
    chainId: null,
    balanceWei: null,
    pendingChallengeRef: "",
    pendingWallet: "",
    pendingSignature: "",
    pendingChainId: null,
    listenersAttached: false,
  };

  function _tab() {
    return new URLSearchParams(window.location.search).get("tab") || "";
  }

  function _fmtEth(wei, dec = 6) {
    if (wei === null || wei === undefined) return "--";
    const w = BigInt(wei);
    const whole = w / WEI_PER_ETH;
    const rem = (w % WEI_PER_ETH).toString().padStart(18, "0").slice(0, dec).replace(/0+$/, "");
    return rem ? `${whole}.${rem}` : `${whole}`;
  }

  function _set(id, txt) {
    const el = document.getElementById(id);
    if (el) el.textContent = txt;
  }

  function _showFeedback(msg, ok) {
    const el = document.getElementById("pw-rep-feedback");
    if (!el) return;
    el.style.display = "block";
    el.style.color = ok ? "#34D399" : "#F87171";
    el.textContent = msg;
  }

  function _invalidatePendingChallenge(reason) {
    if (_pw.pendingChallengeRef) {
      _pw.pendingChallengeRef = "";
      _pw.pendingWallet = "";
      _pw.pendingSignature = "";
      _pw.pendingChainId = null;
      const btn = document.getElementById("pw-btn-confirm-rep");
      if (btn) btn.disabled = true;
      if (reason) _showFeedback(reason, false);
    }
  }

  function _attachListeners() {
    if (_pw.listenersAttached || !window.ethereum || typeof window.ethereum.on !== "function") return;
    _pw.listenersAttached = true;
    window.ethereum.on("accountsChanged", () => {
      _invalidatePendingChallenge("Connected MetaMask account changed during verification. Pending challenge cancelled; click Verify New Wallet again.");
      pwRefreshStatus();
    });
    window.ethereum.on("chainChanged", () => {
      _invalidatePendingChallenge("MetaMask network changed during verification. Pending challenge cancelled; click Verify New Wallet again.");
      pwRefreshStatus();
    });
  }

  window.pwRefreshStatus = async function () {
    try {
      const resp = await fetch(`/api/admin/settings/blockchain/sepolia-wallet-context?tab=${encodeURIComponent(_tab())}`);
      if (resp.ok) {
        const ctx = await resp.json();
        if (ctx.ok) {
          _pw.registered = ctx.admin_wallet ? ctx.admin_wallet.display_wallet_address : "";
          _set("pw-reg-wallet", _pw.registered || "None Registered");
          _set("pw-last-verified", `Last Verification: ${ctx.admin_wallet ? ctx.admin_wallet.verified_at : "--"}`);
          const hList = document.getElementById("pw-history-list");
          if (hList && Array.isArray(ctx.wallet_history)) {
            hList.innerHTML = ctx.wallet_history.map((w) =>
              `<div style="font-size:0.8rem;color:#CBD5E1;padding:6px 0;border-bottom:1px solid #1B2C4A;"><code>${w.display_wallet_address}</code> &mdash; <span class="badge ${w.wallet_status === "Active" ? "badge-success" : "badge-secondary"}">${w.wallet_status}</span> (${w.verified_at})</div>`
            ).join("") || `<div style="font-size:0.8rem;color:#94A3B8;">No wallet binding history recorded.</div>`;
          }
        }
      }
    } catch {}

    if (!window.ethereum) {
      _set("pw-conn-wallet", "MetaMask Not Installed");
      _set("pw-chain-status", "Network: MetaMask Unavailable");
      return;
    }
    _attachListeners();
    try {
      const accs = await window.ethereum.request({ method: "eth_accounts" });
      _pw.connected = Array.isArray(accs) && accs.length ? String(accs[0]) : "";
      const chainHex = await window.ethereum.request({ method: "eth_chainId" });
      _pw.chainId = chainHex ? parseInt(chainHex, 16) : null;

      _set("pw-conn-wallet", _pw.connected || "Not Connected");
      _set("pw-proposed-wallet", _pw.connected || "--");
      _set("pw-chain-status", _pw.chainId === SEPOLIA_CHAIN_ID ? "Network: Ethereum Sepolia (11155111)" : `Network: Chain #${_pw.chainId ?? "--"}`);

      const ethLink = document.getElementById("pw-etherscan-link");
      if (ethLink) {
        const target = _pw.connected || _pw.registered;
        ethLink.href = target ? `https://sepolia.etherscan.io/address/${target}` : "https://sepolia.etherscan.io";
      }

      const matched = Boolean(_pw.connected && _pw.registered && _pw.connected.toLowerCase() === _pw.registered.toLowerCase());
      _set("pw-verif-status", matched ? "Registered Wallet Matched ✓" : (_pw.connected ? "Different Wallet Connected" : "Wallet Not Connected"));

      const insEl = document.getElementById("pw-insufficient-msg");
      if (_pw.connected && _pw.chainId === SEPOLIA_CHAIN_ID) {
        const balHex = await window.ethereum.request({ method: "eth_getBalance", params: [_pw.connected, "latest"] });
        _pw.balanceWei = BigInt(balHex || "0x0");
        _set("pw-sepolia-bal", `Sepolia Balance: ${_fmtEth(_pw.balanceWei, 6)} ETH`);
        if (matched && _pw.balanceWei === 0n && insEl) {
          insEl.style.display = "block";
          insEl.textContent = "Wallet successfully verified. Insufficient Sepolia ETH for deployment.";
        } else if (insEl) {
          insEl.style.display = "none";
        }
      } else {
        _pw.balanceWei = null;
        _set("pw-sepolia-bal", "Sepolia Balance: Switch to Sepolia (11155111)");
        if (insEl) insEl.style.display = "none";
      }
    } catch {}
  };

  window.pwConnectMetaMask = async function () {
    if (!window.ethereum) {
      window.alert("MetaMask browser extension is required.");
      return;
    }
    await window.ethereum.request({ method: "eth_requestAccounts" });
    await pwRefreshStatus();
  };

  window.pwOpenReplacementBox = function () {
    const box = document.getElementById("pw-replace-box");
    if (box) box.style.display = box.style.display === "none" ? "block" : "none";
    pwRefreshStatus();
  };

  window.pwToggleHistory = function () {
    const box = document.getElementById("pw-history-box");
    if (box) box.style.display = box.style.display === "none" ? "block" : "none";
  };

  window.pwCopyWallet = async function () {
    const addr = _pw.connected || _pw.registered;
    if (!addr) return;
    try { await navigator.clipboard.writeText(addr); } catch {}
  };

  window.pwVerifyNewWallet = async function () {
    const pw = document.getElementById("pw-rep-password")?.value || "";
    if (!window.ethereum) return _showFeedback("MetaMask extension is required.", false);
    if (!pw) return _showFeedback("Enter your current Administrator password first.", false);

    try {
      const accs = await window.ethereum.request({ method: "eth_requestAccounts" });
      const activeAddr = Array.isArray(accs) && accs.length ? String(accs[0]) : "";
      if (!activeAddr) return _showFeedback("No MetaMask account connected.", false);
      const chainHex = await window.ethereum.request({ method: "eth_chainId" });
      const cid = chainHex ? parseInt(chainHex, 16) : SEPOLIA_CHAIN_ID;

      const chResp = await fetch(`/api/admin/settings/blockchain/change-registered-wallet/challenge?tab=${encodeURIComponent(_tab())}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ current_password: pw, wallet_address: activeAddr, chain_id: cid }),
      });
      const ch = await chResp.json();
      if (!chResp.ok || !ch.ok) return _showFeedback(ch.error || "Failed to generate replacement challenge.", false);

      const sig = await window.ethereum.request({ method: "personal_sign", params: [ch.message, activeAddr] });
      const verResp = await fetch(`/api/admin/settings/blockchain/change-registered-wallet/verify-signature?tab=${encodeURIComponent(_tab())}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ challenge_reference: ch.challenge_reference, wallet_address: activeAddr, signature: sig, chain_id: cid }),
      });
      const ver = await verResp.json();
      if (!verResp.ok || !ver.ok) return _showFeedback(ver.error || "Digital signature verification failed.", false);

      _pw.pendingChallengeRef = ch.challenge_reference;
      _pw.pendingWallet = activeAddr;
      _pw.pendingSignature = sig;
      _pw.pendingChainId = cid;
      _set("pw-sig-status", `Signed & Verified (${ver.recovered_signer.slice(0, 10)}...)`);
      const btn = document.getElementById("pw-btn-confirm-rep");
      if (btn) btn.disabled = false;
      _showFeedback("Digital signature verified off-chain. Check the confirmation box and click Confirm Wallet Replacement.", true);
    } catch (err) {
      _showFeedback(err && err.message ? err.message : "Wallet verification cancelled.", false);
    }
  };

  window.pwConfirmReplacement = async function () {
    const cb = Boolean(document.getElementById("pw-rep-confirm-cb")?.checked);
    if (!_pw.pendingChallengeRef || !_pw.pendingSignature) {
      return _showFeedback("Verify the new wallet signature first.", false);
    }
    if (!cb) return _showFeedback("Please check the explicit confirmation checkbox.", false);

    try {
      const resp = await fetch(`/api/admin/settings/blockchain/change-registered-wallet/confirm?tab=${encodeURIComponent(_tab())}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          challenge_reference: _pw.pendingChallengeRef,
          wallet_address: _pw.pendingWallet,
          signature: _pw.pendingSignature,
          explicit_confirm: true,
        }),
      });
      const data = await resp.json();
      if (!resp.ok || !data.ok) return _showFeedback(data.error || "Replacement failed.", false);

      _pw.pendingChallengeRef = "";
      _pw.pendingSignature = "";
      const btn = document.getElementById("pw-btn-confirm-rep");
      if (btn) btn.disabled = true;
      await pwRefreshStatus();
      if (_pw.balanceWei !== null && _pw.balanceWei === 0n) {
        _showFeedback("Wallet successfully verified. Insufficient Sepolia ETH for deployment.", true);
      } else {
        _showFeedback(`Administrator registered wallet updated to ${data.wallet_address}.`, true);
      }
    } catch (err) {
      _showFeedback(err && err.message ? err.message : "Wallet replacement failed.", false);
    }
  };

  document.addEventListener("DOMContentLoaded", () => {
    pwRefreshStatus();
  });
})();
