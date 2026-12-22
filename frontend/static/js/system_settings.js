/* System Settings Center JS */
function ssTabToken() {
  return new URLSearchParams(window.location.search).get("tab") || "";
}

function ssAlert(msg, kind = "info") {
  if (kind === "success" && typeof window.showSuccessPopup === "function") {
    window.showSuccessPopup({ title: "Settings Updated", message: msg });
    return;
  }
  if (kind === "error" && typeof window.showErrorPopup === "function") {
    window.showErrorPopup({ title: "Settings Error", message: msg });
    return;
  }
  if (typeof window.showInformationPopup === "function") {
    window.showInformationPopup({ title: "System Settings", message: msg });
    return;
  }
  const el = document.getElementById("ss-alert-banner");
  if (el) el.innerHTML = `<div class="alert-box alert-${kind}">${msg}</div>`;
}

function ssSwitchTab(tabId) {
  document.querySelectorAll(".ss-tab-panel").forEach((el) => {
    el.style.display = el.id === `ss-panel-${tabId}` ? "block" : "none";
  });
  document.querySelectorAll(".ss-tab-btn").forEach((btn) => {
    const active = btn.dataset.tab === tabId;
    btn.classList.toggle("btn-primary", active);
    btn.classList.toggle("btn-ghost", !active);
  });
  const url = new URL(window.location.href);
  url.searchParams.set("tab_view", tabId);
  window.history.replaceState({}, "", url.toString());
  if (tabId === "blockchain") {
    ssAutoProbeNetworks();
    if (typeof window.mmOnBlockchainTabVisible === "function") {
      window.mmOnBlockchainTabVisible(true);
    }
  } else if (typeof window.mmOnBlockchainTabVisible === "function") {
    window.mmOnBlockchainTabVisible(false);
  }
}

function ssAutoProbeNetworks() {
  ["ganache", "sepolia"].forEach((key) => {
    const el = document.getElementById(`bc-rpc-${key}`);
    const badge = document.getElementById(`bc-conn-badge-${key}`);
    if (el && badge && (badge.textContent.trim() === "Not Tested" || badge.textContent.trim() === "Checking...")) {
      ssTestNetwork(key);
    }
  });
}

document.addEventListener("DOMContentLoaded", () => {
  const tabView = new URLSearchParams(window.location.search).get("tab_view") || "general";
  if (tabView === "blockchain") {
    ssAutoProbeNetworks();
    if (typeof window.mmOnBlockchainTabVisible === "function") {
      window.mmOnBlockchainTabVisible(true);
    }
  }
});

document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll(".ss-watched-form input, .ss-watched-form select").forEach((el) => {
    el.addEventListener("change", () => {
      const b = document.getElementById("ss-unsaved-badge");
      if (b) b.style.display = "inline-flex";
    });
  });
});

async function ssSaveCategory(ev, category) {
  ev.preventDefault();
  const form = ev.target;
  const payload = {};
  new FormData(form).forEach((val, key) => {
    payload[key] = val;
  });
  form.querySelectorAll('input[type="checkbox"]:not(:disabled)').forEach((cb) => {
    payload[cb.name] = cb.checked;
  });
  const resp = await fetch(`/api/admin/settings/category/${category}?tab=${encodeURIComponent(ssTabToken())}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const data = await resp.json();
  if (!data.ok) {
    ssAlert(data.error || "Failed to save settings.", "error");
    return false;
  }
  const b = document.getElementById("ss-unsaved-badge");
  if (b) b.style.display = "none";
  ssAlert(`Saved ${category} settings successfully.`, "success");
  return false;
}

async function ssResetCategory(category) {
  const ok = typeof window.showConfirmationPopup === "function"
    ? await window.showConfirmationPopup({
        title: "Reset Category Defaults?",
        message: `Reset ${category} settings to factory defaults?`,
        confirmLabel: "Reset Defaults",
        cancelLabel: "Cancel",
        confirmVariant: "danger",
      })
    : window.confirm(`Reset ${category} settings to defaults?`);
  if (!ok) return;
  const resp = await fetch(`/api/admin/settings/category/${category}/reset?tab=${encodeURIComponent(ssTabToken())}`, { method: "POST" });
  const data = await resp.json();
  if (data.ok) window.location.reload();
  else ssAlert(data.error || "Reset failed.", "error");
}

const _bcInFlight = {};

function _bcEsc(s) {
  return String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function _bcSetBusy(key, busy) {
  const tBtn = document.getElementById(`bc-test-btn-${key}`);
  const aBtn = document.getElementById(`bc-act-btn-${key}`);
  if (tBtn) tBtn.disabled = busy;
  if (aBtn) aBtn.disabled = busy;
  _bcInFlight[key] = busy;
}

function _bcSyncHeaderBadge(badge) {
  if (!badge) return;
  const dot = document.getElementById("ws-header-chain-dot");
  const lbl = document.getElementById("ws-header-chain-label");
  const ov = document.getElementById("ss-ov-chain");
  const toneColors = { green: "#10B981", yellow: "#F59E0B", red: "#EF4444", blue: "#3B82F6", grey: "#64748B" };
  const col = toneColors[badge.tone] || "#64748B";
  if (dot) dot.style.background = col;
  if (lbl) lbl.textContent = badge.label || "Blockchain";
  if (ov) {
    ov.style.color = col;
    ov.textContent = badge.latest_block_number != null ? `${badge.label} • #${badge.latest_block_number}` : badge.label;
  }
}

function _bcRenderStatus(key, data) {
  const out = document.getElementById(`bc-status-${key}`);
  const badge = document.getElementById(`bc-conn-badge-${key}`);
  const mChain = document.getElementById(`bc-m-chain-${key}`);
  const mBlock = document.getElementById(`bc-m-block-${key}`);
  const mLat = document.getElementById(`bc-m-lat-${key}`);
  const mAddr = document.getElementById(`bc-m-addr-${key}`);
  const mCstat = document.getElementById(`bc-m-cstat-${key}`);

  if (data.header_badge) _bcSyncHeaderBadge(data.header_badge);

  if (data.ok) {
    if (data.resolved_rpc) document.getElementById(`bc-rpc-${key}`).value = data.resolved_rpc;
    if (data.contract_address && !document.getElementById(`bc-contract-${key}`).value.trim()) {
      document.getElementById(`bc-contract-${key}`).value = data.contract_address;
    }
    if (mChain) mChain.textContent = data.actual_chain_id ?? "--";
    if (mBlock) mBlock.textContent = data.latest_block != null ? `#${data.latest_block}` : "--";
    if (mLat) mLat.textContent = data.latency_ms != null ? `${data.latency_ms} ms` : "--";
    if (mAddr) mAddr.textContent = data.contract_address || "Not Configured";
    if (mCstat) mCstat.textContent = data.contract_status || "Unchecked";

    const cMissing = data.contract_status === "Contract Missing" || data.contract_status === "Invalid Address" || data.contract_status === "Not Configured";
    if (badge) {
      badge.className = `badge ${cMissing ? "badge-warning" : "badge-success"}`;
      badge.textContent = data.contract_verified ? "ON • Verified" : (data.contract_status === "Contract Missing" ? "ON • Contract Missing" : "ON • Connected");
    }
    const cColor = data.contract_verified === true ? "#10B981" : (cMissing ? "#F59E0B" : "#94A3B8");
    out.innerHTML = `<div style="color:#10B981;">RPC Connected · Chain ID <b>${_bcEsc(data.actual_chain_id)}</b> · Block <b>#${_bcEsc(data.latest_block)}</b> · ${_bcEsc(data.latency_ms ?? 0)} ms</div>`
      + `<div style="color:${cColor};margin-top:4px;">Contract: <b>${_bcEsc(data.contract_status)}</b></div>`;
  } else {
    if (badge) {
      badge.className = "badge badge-danger";
      badge.textContent = "OFF • Disconnected";
    }
    if (mChain) mChain.textContent = "--";
    if (mBlock) mBlock.textContent = "--";
    if (mLat) mLat.textContent = "--";
    out.innerHTML = `<span style="color:#EF4444;">${_bcEsc(data.error || "Connection failed.")}</span>`;
  }
}

async function ssStartGanache() {
  const btn = document.getElementById("bc-gstart-btn");
  const out = document.getElementById("bc-status-ganache");
  if (btn) { btn.disabled = true; btn.textContent = "Starting Network..."; }
  out.textContent = "Checking Node.js / installing or starting Local Ganache...";
  try {
    const resp = await fetch(`/api/admin/settings/blockchain/ganache/start?tab=${encodeURIComponent(ssTabToken())}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ port: 7545 }),
    });
    const data = await resp.json();
    if (data.ok) {
      if (data.header_badge) _bcSyncHeaderBadge(data.header_badge);
      ssAlert(data.message || "Local Ganache started successfully.", "success");
      await ssTestNetwork("ganache");
      if (btn) btn.textContent = "Ganache Running";
    } else {
      out.innerHTML = `<span style="color:#EF4444;">${_bcEsc(data.error)}</span>`;
      if (btn) btn.textContent = "Start Ganache";
    }
  } catch (err) {
    out.innerHTML = `<span style="color:#EF4444;">${_bcEsc(err.message)}</span>`;
    if (btn) btn.textContent = "Start Ganache";
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function ssStopGanache() {
  const out = document.getElementById("bc-status-ganache");
  try {
    const resp = await fetch(`/api/admin/settings/blockchain/ganache/stop?tab=${encodeURIComponent(ssTabToken())}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
    });
    const data = await resp.json();
    if (data.ok) {
      if (data.header_badge) _bcSyncHeaderBadge(data.header_badge);
      ssAlert(data.message, "success");
      await ssTestNetwork("ganache");
    } else {
      out.innerHTML = `<span style="color:#EF4444;">${_bcEsc(data.error)}</span>`;
    }
  } catch (err) {
    out.innerHTML = `<span style="color:#EF4444;">${_bcEsc(err.message)}</span>`;
  }
}

async function ssDetectContract(key) {
  const out = document.getElementById(`bc-status-${key}`);
  out.textContent = "Detecting existing contract deployment...";
  try {
    const resp = await fetch(`/api/admin/settings/blockchain/detect-contract?tab=${encodeURIComponent(ssTabToken())}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ network_key: key, rpc_url: (document.getElementById(`bc-rpc-${key}`).value || "").trim() }),
    });
    const data = await resp.json();
    _bcRenderStatus(key, data);
  } catch (err) {
    out.innerHTML = `<span style="color:#EF4444;">${_bcEsc(err.message)}</span>`;
  }
}

async function ssDeployGanache() {
  const btn = document.getElementById("bc-deploy-ganache-btn");
  const out = document.getElementById("bc-status-ganache");
  if (btn) { btn.disabled = true; btn.textContent = "Deploying Contract..."; }
  out.textContent = "Deploying EvidenceRegistry.sol to Local Ganache...";
  try {
    const resp = await fetch(`/api/admin/settings/blockchain/deploy-ganache?tab=${encodeURIComponent(ssTabToken())}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ rpc_url: (document.getElementById("bc-rpc-ganache").value || "").trim() }),
    });
    const data = await resp.json();
    if (data.ok) {
      document.getElementById("bc-contract-ganache").value = data.contract_address;
      if (data.header_badge) _bcSyncHeaderBadge(data.header_badge);
      ssAlert(data.message || "Smart contract deployed and verified.", "success");
      await ssTestNetwork("ganache");
    } else {
      out.innerHTML = `<span style="color:#EF4444;">${_bcEsc(data.error)}</span>`;
    }
  } catch (err) {
    out.innerHTML = `<span style="color:#EF4444;">${_bcEsc(err.message)}</span>`;
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = "Deploy Contract"; }
  }
}

// ssDeploySepoliaMetaMask is implemented in sepolia_wallet_monitor.js with live wallet monitoring, BigInt gas estimation, and confirmation modal.

async function ssTestNetwork(key) {
  if (_bcInFlight[key]) return;
  const out = document.getElementById(`bc-status-${key}`);
  _bcSetBusy(key, true);
  out.textContent = "Testing RPC connection & contract bytecode...";
  try {
    const resp = await fetch(`/api/admin/settings/blockchain/test?tab=${encodeURIComponent(ssTabToken())}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        network_key: key,
        rpc_url: (document.getElementById(`bc-rpc-${key}`).value || "").trim(),
        expected_chain_id: parseInt(document.getElementById(`bc-chain-${key}`).value, 10),
        contract_address: (document.getElementById(`bc-contract-${key}`).value || "").trim(),
      }),
    });
    const data = await resp.json();
    _bcRenderStatus(key, data);
  } catch (err) {
    _bcRenderStatus(key, { ok: false, error: `Request failed: ${err.message}` });
  } finally {
    _bcSetBusy(key, false);
  }
}

async function ssActivateNetwork(key) {
  if (_bcInFlight[key]) return;
  const ok = typeof window.showConfirmationPopup === "function"
    ? await window.showConfirmationPopup({
        title: "Switch Blockchain Network?",
        message: `Activate ${key.toUpperCase()} as the active blockchain network for anchoring and verification?`,
        confirmLabel: "Activate Network",
        cancelLabel: "Cancel",
        confirmVariant: "primary",
      })
    : window.confirm(`Activate ${key.toUpperCase()} as the active blockchain network?`);
  if (!ok) return;
  const out = document.getElementById(`bc-status-${key}`);
  _bcSetBusy(key, true);
  out.textContent = "Verifying target RPC & activating network...";
  try {
    const resp = await fetch(`/api/admin/settings/blockchain/activate?tab=${encodeURIComponent(ssTabToken())}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        network_key: key,
        rpc_url: (document.getElementById(`bc-rpc-${key}`).value || "").trim(),
        expected_chain_id: parseInt(document.getElementById(`bc-chain-${key}`).value, 10),
        contract_address: (document.getElementById(`bc-contract-${key}`).value || "").trim(),
      }),
    });
    const data = await resp.json();
    if (data.ok) {
      _bcRenderStatus(key, data);
      ssAlert(`Activated ${key.toUpperCase()} (Chain ID ${data.actual_chain_id}, Block #${data.latest_block}).`, "success");
      setTimeout(() => window.location.reload(), 700);
    } else {
      _bcRenderStatus(key, data);
    }
  } catch (err) {
    _bcRenderStatus(key, { ok: false, error: `Activation request failed: ${err.message}` });
  } finally {
    _bcSetBusy(key, false);
  }
}

async function ssTestStorage() {
  const path = document.getElementById("ss-storage-test-path").value;
  const resp = await fetch(`/api/admin/settings/storage/test?tab=${encodeURIComponent(ssTabToken())}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ directory_path: path }),
  });
  const data = await resp.json();
  const el = document.getElementById("ss-storage-result");
  el.innerHTML = data.ok
    ? `<div class="alert-box alert-success">Writable! Free: ${(data.disk_free_bytes / (1024 ** 3)).toFixed(2)} GB</div>`
    : `<div class="alert-box alert-error">${data.error}</div>`;
}

async function ssCreateBackup() {
  const out = document.getElementById("ss-backup-create-out");
  out.innerHTML = `<div class="alert-box alert-info">Creating consistent SQLite snapshot &amp; verifying checksums...</div>`;
  const resp = await fetch(`/api/admin/settings/backups/create?tab=${encodeURIComponent(ssTabToken())}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      backup_type: document.getElementById("ss-backup-type").value,
      encrypt: document.getElementById("ss-backup-encrypt").checked,
    }),
  });
  const data = await resp.json();
  if (!data.ok) {
    out.innerHTML = `<div class="alert-box alert-error">${data.error}</div>`;
    return;
  }
  const b = data.backup;
  out.innerHTML = `<div class="alert-box alert-success">Backup <strong>${b.backup_id}</strong> created (${(b.size_bytes / 1024).toFixed(1)} KB). ${b.recovery_key ? `<br/>Recovery Key (save securely): <code>${b.recovery_key}</code>` : ""}</div>`;
}

async function ssValidateBackup(backupId) {
  const resp = await fetch(`/api/admin/settings/backups/validate?tab=${encodeURIComponent(ssTabToken())}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ backup_id: backupId }),
  });
  const data = await resp.json();
  ssAlert(data.ok ? `Backup ${backupId} validated cleanly.` : `Validation failed: ${(data.validation && data.validation.error) || data.error}`, data.ok ? "success" : "error");
}

async function ssSaveSchedule() {
  const resp = await fetch(`/api/admin/settings/backups/schedule?tab=${encodeURIComponent(ssTabToken())}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      enabled: document.getElementById("ss-sched-enabled").checked,
      frequency: document.getElementById("ss-sched-freq").value,
      execution_time: document.getElementById("ss-sched-time").value,
      backup_type: "DATABASE",
    }),
  });
  const data = await resp.json();
  ssAlert(data.ok ? "Backup schedule updated." : data.error, data.ok ? "success" : "error");
}

async function ssRunScheduledNow() {
  const resp = await fetch(`/api/admin/settings/backups/run-scheduled?tab=${encodeURIComponent(ssTabToken())}`, { method: "POST" });
  const data = await resp.json();
  if (data.ok && data.result && !data.result.skipped) {
    ssAlert(`Scheduled backup ${data.result.backup.backup_id} completed.`, "success");
    setTimeout(() => window.location.reload(), 600);
  } else {
    ssAlert((data.result && data.result.reason) || "Skipped", "warning");
  }
}

async function ssRefreshHealth() {
  const resp = await fetch(`/api/admin/settings/health?tab=${encodeURIComponent(ssTabToken())}`);
  const data = await resp.json();
  if (data.ok) {
    const h = data.health;
    ssAlert(`System Health: ${h.overall_status} | CPU ${h.cpu_percent}% | RAM ${h.ram_percent}% | DB ${h.database_health.health_status} | RPC ${h.blockchain.rpc_status}`, h.overall_status === "Operational" ? "success" : "warning");
  }
}
