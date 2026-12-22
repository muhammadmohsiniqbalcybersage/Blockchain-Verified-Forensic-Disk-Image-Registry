/* Personal Profile & Preferences JS */
function pfTabToken() {
  return new URLSearchParams(window.location.search).get("tab") || "";
}

function pfAlert(msg, kind = "info") {
  const el = document.getElementById("pf-alert");
  if (el) el.innerHTML = `<div class="alert-box alert-${kind}">${msg}</div>`;
}

function pfSwitchTab(tabId) {
  document.querySelectorAll(".pf-tab-panel").forEach((el) => {
    el.style.display = el.id === `pf-panel-${tabId}` ? "block" : "none";
  });
  document.querySelectorAll(".pf-tab-btn").forEach((btn) => {
    const active = btn.dataset.tab === tabId;
    btn.classList.toggle("btn-primary", active);
    btn.classList.toggle("btn-ghost", !active);
  });
}

async function pfSaveProfile(ev) {
  ev.preventDefault();
  const r1 = await fetch(`/api/workspace/profile/update?tab=${encodeURIComponent(pfTabToken())}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      full_name: document.getElementById("pf-fullname").value,
      department: document.getElementById("pf-department").value,
      designation: document.getElementById("pf-designation").value,
      phone: document.getElementById("pf-phone").value,
    }),
  });
  const d1 = await r1.json();
  if (!d1.ok) { pfAlert(d1.error, "error"); return false; }
  await fetch(`/api/workspace/profile/preferences?tab=${encodeURIComponent(pfTabToken())}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ timezone: document.getElementById("pf-tz").value }),
  });
  pfAlert("Profile and preferences saved.", "success");
  return false;
}

function pfPreviewAvatar(input) {
  const file = input && input.files ? input.files[0] : null;
  if (!file) return;
  if (file.size > 2 * 1024 * 1024) {
    pfAlert("Profile picture must be <= 2 MB.", "error");
    input.value = "";
    return;
  }
  const allowed = ["image/jpeg", "image/png", "image/webp"];
  if (file.type && !allowed.includes(file.type)) {
    pfAlert("Allowed profile picture formats: JPG, JPEG, PNG, WEBP.", "error");
    input.value = "";
    return;
  }
  const reader = new FileReader();
  reader.onload = (e) => {
    const previewWrap = document.getElementById("pf-main-avatar-wrap");
    if (!previewWrap) return;
    const img = previewWrap.querySelector(".fr-avatar-img");
    const inits = previewWrap.querySelector(".fr-avatar-initials");
    if (img && inits) {
      img.src = e.target.result;
      img.style.display = "block";
      inits.style.display = "none";
    }
    const hint = document.getElementById("pf-avatar-preview-note");
    if (hint) {
      hint.style.display = "block";
      hint.textContent = `Preview ready: ${file.name} (${(file.size / 1024).toFixed(1)} KB). Click Upload Photo to save.`;
    }
  };
  reader.readAsDataURL(file);
}

async function pfUploadAvatar() {
  const input = document.getElementById("pf-avatar-file");
  const f = input && input.files ? input.files[0] : null;
  if (!f) { pfAlert("Select a JPG, PNG, or WEBP image first.", "error"); return; }
  if (f.size > 2 * 1024 * 1024) { pfAlert("Profile picture must be <= 2 MB.", "error"); return; }

  const prog = document.getElementById("pf-avatar-progress");
  const bar = document.getElementById("pf-avatar-progress-bar");
  const upBtn = document.getElementById("pf-avatar-upload-btn");
  if (prog) prog.style.display = "block";
  if (bar) bar.style.width = "35%";
  if (upBtn) upBtn.disabled = true;

  try {
    const fd = new FormData();
    fd.append("picture", f);
    if (bar) bar.style.width = "70%";
    const resp = await fetch(`/api/workspace/profile/picture?tab=${encodeURIComponent(pfTabToken())}`, { method: "POST", body: fd });
    const data = await resp.json();
    if (bar) bar.style.width = "100%";
    if (resp.ok && data.ok) {
      const url = data.picture_url || data.profile_picture_path || "";
      if (typeof window.frApplySelfAvatar === "function") {
        window.frApplySelfAvatar(url, data.user_id);
      }
      if (typeof window.frBroadcastSelfAvatar === "function") {
        window.frBroadcastSelfAvatar(url);
      }
      const note = document.getElementById("pf-avatar-preview-note");
      if (note) note.style.display = "none";
      if (upBtn) upBtn.textContent = "Change Photo";
      const remBtn = document.getElementById("pf-avatar-remove-btn");
      if (remBtn) remBtn.style.display = "inline-flex";
      if (input) input.value = "";
      pfAlert(data.message || "Profile picture updated across all components.", "success");
    } else {
      pfAlert(data.error || "Failed to upload profile picture.", "error");
    }
  } catch (err) {
    pfAlert(err && err.message ? err.message : "Upload failed.", "error");
  } finally {
    if (upBtn) upBtn.disabled = false;
    setTimeout(() => { if (prog) prog.style.display = "none"; if (bar) bar.style.width = "0%"; }, 450);
  }
}

async function pfRemoveAvatar() {
  try {
    const resp = await fetch(`/api/workspace/profile/picture/remove?tab=${encodeURIComponent(pfTabToken())}`, { method: "POST" });
    const data = await resp.json();
    if (resp.ok && data.ok) {
      if (typeof window.frApplySelfAvatar === "function") {
        window.frApplySelfAvatar("", data.user_id);
      }
      if (typeof window.frBroadcastSelfAvatar === "function") {
        window.frBroadcastSelfAvatar("");
      }
      const upBtn = document.getElementById("pf-avatar-upload-btn");
      if (upBtn) upBtn.textContent = "Upload Photo";
      const remBtn = document.getElementById("pf-avatar-remove-btn");
      if (remBtn) remBtn.style.display = "none";
      const note = document.getElementById("pf-avatar-preview-note");
      if (note) note.style.display = "none";
      pfAlert("Profile picture removed. Initials restored.", "success");
    } else {
      pfAlert(data.error || "Failed to remove profile picture.", "error");
    }
  } catch (err) {
    pfAlert(err && err.message ? err.message : "Remove failed.", "error");
  }
}

async function pfChangePassword(ev) {
  ev.preventDefault();
  const resp = await fetch(`/api/workspace/profile/password?tab=${encodeURIComponent(pfTabToken())}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      current_password: document.getElementById("pf-cur-pw").value,
      new_password: document.getElementById("pf-new-pw").value,
      confirm_password: document.getElementById("pf-conf-pw").value,
    }),
  });
  const data = await resp.json();
  pfAlert(data.ok ? data.message : data.error, data.ok ? "success" : "error");
  if (data.ok) ev.target.reset();
  return false;
}

async function pfSaveNotifPrefs() {
  const items = Array.from(document.querySelectorAll(".pf-notif-row")).map((row) => ({
    category: row.dataset.cat,
    in_app_enabled: row.querySelector(".pf-np-inapp").checked,
    browser_enabled: row.querySelector(".pf-np-browser").checked,
    sound_enabled: row.querySelector(".pf-np-sound").checked,
  }));
  const resp = await fetch(`/api/workspace/notifications/preferences?tab=${encodeURIComponent(pfTabToken())}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ items }),
  });
  const data = await resp.json();
  pfAlert(data.ok ? "Notification preferences saved." : data.error, data.ok ? "success" : "error");
}

async function pfSendTestNotif() {
  const resp = await fetch(`/api/workspace/notifications/test?tab=${encodeURIComponent(pfTabToken())}`, { method: "POST" });
  const data = await resp.json();
  pfAlert(data.ok ? data.message : data.error, data.ok ? "success" : "error");
}

async function pfRevokeSession(sessionId) {
  const resp = await fetch(`/api/workspace/sessions/${sessionId}/revoke?tab=${encodeURIComponent(pfTabToken())}`, { method: "POST" });
  const data = await resp.json();
  if (data.ok) window.location.reload();
  else pfAlert(data.error, "error");
}
