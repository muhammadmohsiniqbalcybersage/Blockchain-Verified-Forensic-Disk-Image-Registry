/* Reports & Digital Certificates Center JS */
function rcTabParam() {
  const params = new URLSearchParams(window.location.search);
  return params.get("tab") || "";
}

function rcSwitchTab(tabId) {
  document.querySelectorAll(".rc-tab-panel").forEach((el) => {
    el.style.display = el.id === `rc-panel-${tabId}` ? "block" : "none";
  });
  document.querySelectorAll(".rc-tab-btn").forEach((btn) => {
    const active = btn.dataset.tab === tabId;
    btn.classList.toggle("btn-primary", active);
    btn.classList.toggle("btn-ghost", !active);
  });
  const url = new URL(window.location.href);
  url.searchParams.set("tab_view", tabId);
  window.history.replaceState({}, "", url.toString());
}

function rcFilterKpi(kpiKey) {
  const url = new URL(window.location.href);
  if (url.searchParams.get("kpi") === kpiKey || kpiKey === "total") {
    url.searchParams.delete("kpi");
  } else {
    url.searchParams.set("kpi", kpiKey);
  }
  url.searchParams.set("tab_view", "my_reports");
  window.location.href = url.toString();
}

function rcSelectTemplate(reportType) {
  const sel = document.getElementById("rc-gen-type");
  if (sel) sel.value = reportType;
  rcSwitchTab("generate");
}

function rcFilterTable(query) {
  const q = (query || "").toLowerCase();
  document.querySelectorAll(".rc-report-row").forEach((row) => {
    row.style.display = row.textContent.toLowerCase().includes(q) ? "" : "none";
  });
}

async function rcSubmitGenerate(ev) {
  ev.preventDefault();
  const statusEl = document.getElementById("rc-gen-status");
  statusEl.innerHTML = `<div class="alert-box alert-info">Generating A4 PDF, computing SHA-256, and anchoring commitment...</div>`;
  const form = ev.target;
  const sections = Array.from(form.querySelectorAll('input[name="sections"]:checked')).map((el) => el.value);
  const payload = {
    report_type: document.getElementById("rc-gen-type").value,
    case_db_id: parseInt(document.getElementById("rc-gen-case").value, 10),
    title: document.getElementById("rc-gen-title").value,
    confidentiality: document.getElementById("rc-gen-conf").value,
    remarks: document.getElementById("rc-gen-remarks").value,
    draft_watermark: document.getElementById("rc-gen-draft").checked,
    anchor_to_blockchain: document.getElementById("rc-gen-anchor").checked,
    sections,
  };
  try {
    const resp = await fetch(`/api/reports/generate?tab=${encodeURIComponent(rcTabParam())}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const rawText = await resp.text();
    let data = null;
    try {
      data = JSON.parse(rawText);
    } catch (_) {
      statusEl.innerHTML = `<div class="alert-box alert-error">Server returned HTTP ${resp.status} while generating report.</div>`;
      return false;
    }
    if (!resp.ok || !data.ok) {
      statusEl.innerHTML = `<div class="alert-box alert-error">${data.error || data.message || "Failed to generate report."}</div>`;
      return false;
    }
    const r = data.report;
    const chainMsg = r.blockchain_anchor && r.blockchain_anchor.status === "Confirmed"
      ? `Anchored on block #${r.blockchain_anchor.block_number} (Tx: ${r.blockchain_anchor.tx_hash.slice(0, 16)}...)`
      : `Stored locally (${(r.blockchain_anchor && r.blockchain_anchor.status) || "Not Submitted"})`;
    statusEl.innerHTML = `
      <div class="alert-box alert-success">
        <strong>Generated ${r.report_id} v${r.version_label}</strong><br/>
        SHA-256: <code>${r.sha256_digest}</code><br/>
        Blockchain: ${chainMsg}<br/>
        <div style="margin-top:8px;display:flex;gap:8px;">
          <a class="btn btn-xs btn-primary" href="/reports/preview/${r.version_db_id}?tab=${encodeURIComponent(rcTabParam())}">Preview PDF</a>
          <a class="btn btn-xs btn-secondary" href="/reports/download/${r.version_db_id}?tab=${encodeURIComponent(rcTabParam())}">Download PDF</a>
          <a class="btn btn-xs btn-ghost" target="_blank" href="/verify/document/${r.public_token}">Open Public QR Portal</a>
        </div>
      </div>`;
  } catch (err) {
    statusEl.innerHTML = `<div class="alert-box alert-error">Network error: ${err.message}</div>`;
  }
  return false;
}

async function rcAnchorReport(versionId) {
  const resp = await fetch(`/api/reports/${versionId}/anchor?tab=${encodeURIComponent(rcTabParam())}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ network: "ganache" }),
  });
  const data = await resp.json();
  if (data.ok) {
    window.location.reload();
  } else {
    alert((data.result && data.result.error) || data.error || "Anchoring failed.");
  }
}

async function rcPromptRevoke(versionId, label) {
  const reason = window.prompt(`Enter revocation reason for ${label} (minimum 5 characters):`);
  if (!reason) return;
  const resp = await fetch(`/api/reports/${versionId}/revoke?tab=${encodeURIComponent(rcTabParam())}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ reason, anchor_on_chain: true }),
  });
  const data = await resp.json();
  if (data.ok) {
    window.location.reload();
  } else {
    alert(data.error || "Revocation failed.");
  }
}

async function rcSignMetaMask(versionId) {
  if (!window.ethereum) {
    alert("MetaMask is required for EIP-712 document signing.");
    return;
  }
  const accounts = await window.ethereum.request({ method: "eth_requestAccounts" });
  const wallet = accounts[0];
  const pResp = await fetch(`/api/reports/${versionId}/eip712-payload?wallet=${encodeURIComponent(wallet)}&tab=${encodeURIComponent(rcTabParam())}`);
  const pData = await pResp.json();
  if (!pData.ok) {
    alert(pData.error || "Could not prepare EIP-712 payload.");
    return;
  }
  const sig = await window.ethereum.request({
    method: "eth_signTypedData_v4",
    params: [wallet, JSON.stringify(pData.typed_data)],
  });
  const sResp = await fetch(`/api/reports/${versionId}/sign?tab=${encodeURIComponent(rcTabParam())}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ wallet, signature: sig, typed_data: pData.typed_data }),
  });
  const sData = await sResp.json();
  if (sData.ok) {
    alert(`EIP-712 signature recorded for ${sData.wallet}`);
  } else {
    alert(sData.error || "Signature verification failed.");
  }
}

async function rcSha256File(file) {
  const buf = await file.arrayBuffer();
  const digest = await crypto.subtle.digest("SHA-256", buf);
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function rcRunQuickVerify() {
  const token = document.getElementById("rc-verify-token").value.trim();
  const fileInput = document.getElementById("rc-verify-file");
  const out = document.getElementById("rc-verify-result");
  if (!token) {
    out.innerHTML = `<div class="alert-box alert-error">Enter a verification token, reference, or Report ID.</div>`;
    return;
  }
  let suppliedSha256 = "";
  if (fileInput.files && fileInput.files[0]) {
    suppliedSha256 = await rcSha256File(fileInput.files[0]);
  }
  const resp = await fetch("/api/public/verify-document", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ lookup_token: token, supplied_sha256: suppliedSha256 }),
  });
  const data = await resp.json();
  if (!data.ok || !data.result.found) {
    out.innerHTML = `<div class="alert-box alert-error">Document record not found for "${token}".</div>`;
    return;
  }
  const r = data.result;
  const okStatus = r.overall_status === "AUTHENTIC" || r.overall_status === "LOCAL_VERIFIED_PENDING_CHAIN";
  out.innerHTML = `
    <div class="alert-box ${okStatus ? "alert-success" : "alert-error"}">
      <strong>Status: ${r.overall_status}</strong> &mdash; ${r.report_id} v${r.version_label} (${r.report_type})<br/>
      Recorded SHA-256: <code>${r.recorded_sha256}</code><br/>
      ${r.supplied_sha256 ? `Uploaded SHA-256: <code>${r.supplied_sha256}</code> (${r.supplied_pdf_verified ? "EXACT MATCH" : "MISMATCH"})<br/>` : ""}
      Blockchain: ${r.blockchain_status} ${r.tx_hash ? `| Tx: <code>${r.tx_hash}</code>` : ""}
    </div>`;
}
