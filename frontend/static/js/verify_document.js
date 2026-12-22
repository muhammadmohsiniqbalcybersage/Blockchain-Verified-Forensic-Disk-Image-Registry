/* Public Forensic Document Verification Portal (Client-side SHA-256 via Web Crypto) */
let vdComputedSha256 = "";

async function vdComputeFileSha256(file) {
  const buf = await file.arrayBuffer();
  const digest = await crypto.subtle.digest("SHA-256", buf);
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

document.addEventListener("DOMContentLoaded", () => {
  const fileInput = document.getElementById("vd-file");
  const dropzone = document.getElementById("vd-dropzone");
  const preview = document.getElementById("vd-client-hash-preview");

  async function handleFile(f) {
    if (!f) return;
    preview.textContent = "Computing local SHA-256...";
    vdComputedSha256 = await vdComputeFileSha256(f);
    preview.textContent = `Local SHA-256: ${vdComputedSha256}`;
  }

  if (fileInput) {
    fileInput.addEventListener("change", () => handleFile(fileInput.files[0]));
  }
  if (dropzone) {
    dropzone.addEventListener("dragover", (e) => {
      e.preventDefault();
      dropzone.style.borderColor = "#22D3EE";
    });
    dropzone.addEventListener("dragleave", () => {
      dropzone.style.borderColor = "#263A59";
    });
    dropzone.addEventListener("drop", (e) => {
      e.preventDefault();
      dropzone.style.borderColor = "#263A59";
      if (e.dataTransfer.files && e.dataTransfer.files[0]) {
        fileInput.files = e.dataTransfer.files;
        handleFile(e.dataTransfer.files[0]);
      }
    });
  }
});

async function vdVerifySubmit(ev) {
  ev.preventDefault();
  const token = document.getElementById("vd-token").value.trim();
  const root = document.getElementById("vd-results-root");
  if (!token) return false;

  const fileInput = document.getElementById("vd-file");
  if (!vdComputedSha256 && fileInput && fileInput.files && fileInput.files[0]) {
    vdComputedSha256 = await vdComputeFileSha256(fileInput.files[0]);
  }

  const resp = await fetch("/api/public/verify-document", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ lookup_token: token, supplied_sha256: vdComputedSha256 }),
  });
  const data = await resp.json();
  if (!data.ok || !data.result.found) {
    root.innerHTML = `<div class="alert-box alert-error">No issued forensic document matches token/reference <code>${token}</code>.</div>`;
    return false;
  }

  const r = data.result;
  if (r.mode === "case_tracking") {
    const stagesHtml = (r.progress || []).map((st) => {
      const bd = st.state === "completed" ? "#10B981" : (st.state === "active" ? "#2563EB" : (st.state === "pending" ? "#F59E0B" : (st.state === "failed" ? "#EF4444" : "#263A59")));
      const lbl = st.state === "completed" ? "Completed" : (st.state === "active" ? "In Progress" : (st.state === "pending" ? "Action Required" : (st.state === "failed" ? "Failed" : "Not Started")));
      return `<div style="padding:8px;border-radius:8px;background:#13223C;border:1px solid ${bd};"><div style="font-size:0.68rem;color:${bd};font-weight:700;">0${st.step} &bull; ${lbl}</div><div style="font-size:0.78rem;font-weight:600;margin-top:2px;">${st.label}</div></div>`;
    }).join("");
    const repsHtml = (r.issued_reports || []).map((rp) => (
      `<tr><td style="font-family:var(--font-mono);color:#22D3EE;">${rp.report_id}</td><td>${rp.report_type}</td><td>v${rp.version_label}</td><td style="font-family:var(--font-mono);">${rp.verification_ref || "—"}</td><td>${rp.blockchain_status}</td><td>${rp.verification_ref ? `<button type="button" class="btn btn-secondary btn-sm" onclick="document.getElementById('vd-token').value='${rp.verification_ref}';vdVerifySubmit(new Event('submit'));">Verify</button>` : "—"}</td></tr>`
    )).join("");
    root.innerHTML = `
      <div class="alert-box alert-success" style="margin-bottom:16px;">
        <strong>Public Case Tracking: ${r.case_id}</strong> &mdash; Stage: <strong>${r.status}</strong> &bull; ${r.category} (${r.priority} Priority)
      </div>
      <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px;margin-bottom:16px;">
        <div style="background:#13223C;border:1px solid #263A59;border-radius:10px;padding:12px;"><div style="font-size:0.72rem;color:#A4B5CE;">EVIDENCE ITEMS</div><div style="font-weight:700;color:#22D3EE;margin-top:4px;">${r.evidence_count}</div></div>
        <div style="background:#13223C;border:1px solid #263A59;border-radius:10px;padding:12px;"><div style="font-size:0.72rem;color:#A4B5CE;">VERIFIED INTEGRITY</div><div style="font-weight:700;color:#10B981;margin-top:4px;">${r.verified_count}</div></div>
        <div style="background:#13223C;border:1px solid #263A59;border-radius:10px;padding:12px;"><div style="font-size:0.72rem;color:#A4B5CE;">BLOCKCHAIN CONFIRMED</div><div style="font-weight:700;color:#10B981;margin-top:4px;">${r.blockchain_confirmed_count}</div></div>
        <div style="background:#13223C;border:1px solid #263A59;border-radius:10px;padding:12px;"><div style="font-size:0.72rem;color:#A4B5CE;">ISSUED REPORTS</div><div style="font-weight:700;color:#A78BFA;margin-top:4px;">${(r.issued_reports || []).length}</div></div>
      </div>
      <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:8px;margin-bottom:18px;">${stagesHtml}</div>
      <div class="table-card"><table class="data-table"><thead><tr><th>Report ID</th><th>Type</th><th>Version</th><th>Verification Ref</th><th>Blockchain</th><th>Action</th></tr></thead><tbody>${repsHtml || '<tr><td colspan="6" style="color:#A4B5CE;">No issued reports yet.</td></tr>'}</tbody></table></div>
    `;
    return false;
  }
  const ok = r.overall_status === "AUTHENTIC" || r.overall_status === "LOCAL_VERIFIED_PENDING_CHAIN";
  const fileMatchHtml = r.supplied_sha256
    ? `<div><strong>Supplied PDF SHA-256:</strong> <code>${r.supplied_sha256}</code> &mdash; <strong style="color:${r.supplied_pdf_verified ? "#10B981" : "#EF4444"}">${r.supplied_pdf_verified ? "EXACT MATCH" : "TAMPERED / MISMATCH"}</strong></div>`
    : "";

  root.innerHTML = `
    <div class="alert-box ${ok ? "alert-success" : "alert-error"}" style="margin-bottom:18px;">
      <strong>Overall Verification Verdict: ${r.overall_status}</strong> &mdash; ${r.report_id} (v${r.version_label}) &bull; ${r.report_type}
    </div>
    <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-bottom:18px;">
      <div style="background:#13223C;border:1px solid #263A59;border-radius:10px;padding:12px;">
        <div style="font-size:0.72rem;color:#A4B5CE;">AUTHENTICITY</div>
        <div style="font-weight:700;color:${ok ? "#10B981" : "#EF4444"};margin-top:4px;">${r.overall_status}</div>
      </div>
      <div style="background:#13223C;border:1px solid #263A59;border-radius:10px;padding:12px;">
        <div style="font-size:0.72rem;color:#A4B5CE;">STORED PDF INTEGRITY</div>
        <div style="font-weight:700;color:${r.stored_artifact_verified ? "#10B981" : "#EF4444"};margin-top:4px;">${r.stored_artifact_verified ? "EXACT MATCH" : "MISMATCH"}</div>
      </div>
      <div style="background:#13223C;border:1px solid #263A59;border-radius:10px;padding:12px;">
        <div style="font-size:0.72rem;color:#A4B5CE;">BLOCKCHAIN PROOF</div>
        <div style="font-weight:700;color:${r.blockchain_verified ? "#10B981" : "#F59E0B"};margin-top:4px;">${r.blockchain_verified ? "ON-CHAIN VERIFIED" : r.blockchain_status}</div>
      </div>
      <div style="background:#13223C;border:1px solid #263A59;border-radius:10px;padding:12px;">
        <div style="font-size:0.72rem;color:#A4B5CE;">REVOCATION STATUS</div>
        <div style="font-weight:700;color:${r.is_revoked ? "#EF4444" : "#10B981"};margin-top:4px;">${r.is_revoked ? "REVOKED" : (r.is_superseded ? "SUPERSEDED" : "ACTIVE / VALID")}</div>
      </div>
      <div style="background:#13223C;border:1px solid #263A59;border-radius:10px;padding:12px;">
        <div style="font-size:0.72rem;color:#A4B5CE;">WALLET SIGNATURES</div>
        <div style="font-weight:700;color:#22D3EE;margin-top:4px;">${(r.signatures || []).length} Signed</div>
      </div>
    </div>
    <div style="background:#0A1428;border:1px solid #263A59;border-radius:12px;padding:16px;font-size:0.85rem;display:flex;flex-direction:column;gap:8px;">
      <div><strong>Case:</strong> ${r.case_id} &bull; <strong>Issued UTC:</strong> ${r.created_at}</div>
      <div><strong>Recorded PDF SHA-256:</strong> <code style="word-break:break-all;">${r.recorded_sha256}</code></div>
      ${fileMatchHtml}
      <div><strong>Document Commitment:</strong> <code style="word-break:break-all;">${r.document_commitment || "—"}</code></div>
      <div><strong>Transaction Hash:</strong> <code style="word-break:break-all;">${r.tx_hash || "Not anchored"}</code> (Block #${r.block_number || "—"})</div>
      ${r.is_revoked ? `<div style="color:#EF4444;"><strong>Revocation Reason:</strong> ${r.revocation_reason} (${r.revoked_at})</div>` : ""}
    </div>`;
  return false;
}
