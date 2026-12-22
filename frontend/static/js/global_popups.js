/* Prompt 23.2 — Global Centered Popup Queue & Personalized Login Welcome Card */
(function () {
  if (window.__FR_GLOBAL_POPUPS_LOADED) return;
  window.__FR_GLOBAL_POPUPS_LOADED = true;

  const queue = [];
  let activeOverlay = null;
  let lastFocusedEl = null;
  let timerId = null;
  let remainingMs = 0;
  let startedAt = 0;
  let isPaused = false;

  function esc(str) {
    const d = document.createElement("div");
    d.textContent = str == null ? "" : String(str);
    return d.innerHTML;
  }

  function iconSvg(kind) {
    if (kind === "success") {
      return '<svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><path d="M20 6L9 17l-5-5"/></svg>';
    }
    if (kind === "error") {
      return '<svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>';
    }
    if (kind === "warning") {
      return '<svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>';
    }
    return '<svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>';
  }

  function closeActive() {
    if (timerId) { clearTimeout(timerId); timerId = null; }
    if (!activeOverlay) return;
    const ov = activeOverlay;
    activeOverlay = null;
    ov.classList.remove("is-visible");
    document.body.style.overflow = "";
    setTimeout(() => {
      if (ov.parentNode) ov.parentNode.removeChild(ov);
      if (lastFocusedEl && typeof lastFocusedEl.focus === "function") {
        try { lastFocusedEl.focus({ preventScroll: true }); } catch (_) {}
      }
      if (queue.length > 0) {
        const next = queue.shift();
        renderNext(next);
      }
    }, 180);
  }

  function renderNext(item) {
    if (activeOverlay) {
      queue.push(item);
      return;
    }
    lastFocusedEl = document.activeElement;
    document.body.style.overflow = "hidden";

    const overlay = document.createElement("div");
    overlay.className = "fr-popup-overlay";
    overlay.setAttribute("role", "dialog");
    overlay.setAttribute("aria-modal", "true");

    if (item.kind === "welcome") {
      const actionsHtml = (item.quickActions || [])
        .map((qa) => `<a href="${esc(qa.url)}">${esc(qa.label)}</a>`)
        .join("");
      overlay.innerHTML = `
        <div class="fr-welcome-card">
          <button type="button" class="fr-popup-close" aria-label="Close welcome card">&times;</button>
          <div class="fr-welcome-visual" aria-hidden="true">
            <svg class="fr-welcome-float" width="220" height="220" viewBox="0 0 220 220" fill="none">
              <circle cx="110" cy="110" r="92" stroke="#22D3EE" stroke-opacity="0.28" stroke-dasharray="6 6"/>
              <circle cx="110" cy="110" r="68" stroke="#2563EB" stroke-opacity="0.45"/>
              <rect x="24" y="42" width="24" height="24" rx="6" fill="#101D34" stroke="#22D3EE" stroke-width="1.5"/>
              <rect x="172" y="48" width="24" height="24" rx="6" fill="#101D34" stroke="#3B82F6" stroke-width="1.5"/>
              <rect x="166" y="156" width="24" height="24" rx="6" fill="#101D34" stroke="#22D3EE" stroke-width="1.5"/>
              <path d="M110 38L162 58V104C162 138 140 167 110 178C80 167 58 138 58 104V58L110 38Z" fill="#0F1B36" stroke="#22D3EE" stroke-width="2.2"/>
              <rect x="92" y="96" width="36" height="28" rx="6" fill="#081022" stroke="#22D3EE" stroke-width="1.8"/>
              <path d="M99 96V88C99 81.9 103.9 77 110 77C116.1 77 121 81.9 121 88V96" stroke="#22D3EE" stroke-width="2" stroke-linecap="round"/>
              <circle cx="110" cy="110" r="3.5" fill="#22D3EE"/>
            </svg>
          </div>
          <div class="fr-welcome-body">
            <div class="fr-welcome-kicker">Welcome to Forensic Registry</div>
            <h2 class="fr-welcome-heading">Welcome back,<br><span class="fr-welcome-name">${esc(item.fullName)}</span></h2>
            <div class="fr-welcome-role-badge">
              <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="#22D3EE" stroke-width="2"><path d="M12 2L4 5v6c0 5.5 3.4 10.6 8 12 4.6-1.4 8-6.5 8-12V5l-8-3z"/></svg>
              <span>${esc(item.roleName)}</span>
            </div>
            <div class="fr-welcome-quick">${actionsHtml}</div>
            <button type="button" class="fr-welcome-cta" id="fr-welcome-open-btn">Open Dashboard &rarr;</button>
          </div>
        </div>`;

      document.body.appendChild(overlay);
      activeOverlay = overlay;
      requestAnimationFrame(() => overlay.classList.add("is-visible"));

      overlay.querySelector(".fr-popup-close").onclick = closeActive;
      overlay.querySelector("#fr-welcome-open-btn").onclick = closeActive;
      overlay.addEventListener("click", (e) => { if (e.target === overlay) closeActive(); });
      return;
    }

    const kind = item.kind || "info";
    const card = document.createElement("div");
    card.className = `fr-popup-card is-${kind}`;

    const refHtml = item.reference ? `<div class="fr-popup-ref">${esc(item.reference)}</div>` : "";
    const progressHtml = item.autoDismissMs ? `<div class="fr-popup-progress"></div>` : "";

    card.innerHTML = `
      <button type="button" class="fr-popup-close" aria-label="Close">&times;</button>
      <div class="fr-popup-icon-ring">${iconSvg(kind)}</div>
      <h2 class="fr-popup-title">${esc(item.title || "Notification")}</h2>
      ${refHtml}
      <p class="fr-popup-desc">${esc(item.message || "")}</p>
      <div class="fr-popup-actions"></div>
      ${progressHtml}
    `;

    const actionsEl = card.querySelector(".fr-popup-actions");
    const buttons = item.buttons && item.buttons.length
      ? item.buttons
      : [{ label: kind === "error" ? "Close" : "OK", variant: "primary", onClick: closeActive }];

    buttons.forEach((b) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = `btn ${b.variant === "secondary" ? "btn-secondary" : (b.variant === "danger" ? "btn-danger" : "btn-primary")}`;
      btn.textContent = b.label;
      btn.onclick = () => {
        if (typeof b.onClick === "function") b.onClick();
        if (b.close !== false) closeActive();
      };
      actionsEl.appendChild(btn);
    });

    card.querySelector(".fr-popup-close").onclick = () => {
      if (typeof item.onCancel === "function") item.onCancel();
      closeActive();
    };
    overlay.addEventListener("click", (e) => {
      if (e.target === overlay && kind !== "warning") closeActive();
    });

    overlay.appendChild(card);
    document.body.appendChild(overlay);
    activeOverlay = overlay;
    requestAnimationFrame(() => overlay.classList.add("is-visible"));

    const firstBtn = actionsEl.querySelector("button");
    if (firstBtn) firstBtn.focus({ preventScroll: true });

    if (item.autoDismissMs && item.autoDismissMs > 0) {
      remainingMs = item.autoDismissMs;
      const bar = card.querySelector(".fr-popup-progress");
      const startTimer = () => {
        startedAt = Date.now();
        isPaused = false;
        if (bar) {
          bar.style.transition = `transform ${remainingMs}ms linear`;
          requestAnimationFrame(() => { bar.style.transform = "scaleX(0)"; });
        }
        timerId = setTimeout(closeActive, remainingMs);
      };
      const pauseTimer = () => {
        if (isPaused || !timerId) return;
        clearTimeout(timerId);
        timerId = null;
        isPaused = true;
        remainingMs = Math.max(200, remainingMs - (Date.now() - startedAt));
        if (bar) {
          const pct = remainingMs / item.autoDismissMs;
          bar.style.transition = "none";
          bar.style.transform = `scaleX(${pct})`;
        }
      };
      card.addEventListener("mouseenter", pauseTimer);
      card.addEventListener("mouseleave", startTimer);
      card.addEventListener("focusin", pauseTimer);
      card.addEventListener("focusout", startTimer);
      startTimer();
    }
  }

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && activeOverlay) closeActive();
  });

  window.showSuccessPopup = (opts = {}) => renderNext({
    kind: "success",
    title: opts.title || "Action Completed Successfully",
    reference: opts.reference || "",
    message: opts.message || "",
    autoDismissMs: opts.autoDismissMs !== undefined ? opts.autoDismissMs : 5000,
    buttons: opts.buttons,
  });

  window.showErrorPopup = (opts = {}) => renderNext({
    kind: "error",
    title: opts.title || "Operation Failed",
    reference: opts.reference || "",
    message: opts.message || "An unexpected error occurred.",
    autoDismissMs: 0,
    buttons: opts.buttons,
  });

  window.showWarningPopup = (opts = {}) => renderNext({
    kind: "warning",
    title: opts.title || "Warning",
    reference: opts.reference || "",
    message: opts.message || "",
    autoDismissMs: 0,
    buttons: opts.buttons,
  });

  window.showInformationPopup = (opts = {}) => renderNext({
    kind: "info",
    title: opts.title || "Information",
    reference: opts.reference || "",
    message: opts.message || "",
    autoDismissMs: opts.autoDismissMs || 0,
    buttons: opts.buttons,
  });

  window.showConfirmationPopup = (opts = {}) => new Promise((resolve) => {
    let settled = false;
    const finish = (val, cb) => {
      if (!settled) {
        settled = true;
        resolve(val);
      }
      if (typeof cb === "function") cb();
    };
    renderNext({
      kind: "warning",
      title: opts.title || "Confirm Action",
      reference: opts.reference || "",
      message: opts.message || "Are you sure you want to proceed?",
      autoDismissMs: 0,
      onCancel: () => finish(false, opts.onCancel),
      buttons: [
        { label: opts.cancelLabel || "Cancel", variant: "secondary", onClick: () => finish(false, opts.onCancel) },
        { label: opts.confirmLabel || "Confirm", variant: opts.confirmVariant || "primary", onClick: () => finish(true, opts.onConfirm) },
      ],
    });
  });

  window.showWelcomePopup = (opts = {}) => renderNext({
    kind: "welcome",
    fullName: opts.fullName || "User",
    roleName: opts.roleName || "Authorized User",
    quickActions: opts.quickActions || [],
  });

  // Override native window.alert to use centered popup
  window.alert = function (msg) {
    const s = String(msg || "");
    if (/fail|error|invalid|denied|mismatch|required/i.test(s)) {
      window.showErrorPopup({ title: "Notice", message: s });
    } else {
      window.showInformationPopup({ title: "Notice", message: s });
    }
  };

  // Auto-detect server query feedback & one-time Welcome Card on DOMContentLoaded
  document.addEventListener("DOMContentLoaded", function () {
    const body = document.body;
    const tabToken = body.getAttribute("data-tab-token") || "";
    const params = new URLSearchParams(window.location.search);

    if (params.get("welcome") === "1" && tabToken) {
      const wKey = "fr_welcome_shown_" + tabToken;
      const alreadyShown = sessionStorage.getItem(wKey) === "1";
      params.delete("welcome");
      const cleanUrl = window.location.pathname + (params.toString() ? "?" + params.toString() : "");
      window.history.replaceState({}, "", cleanUrl);
      if (!alreadyShown) {
        sessionStorage.setItem(wKey, "1");
        let quick = [];
        try { quick = JSON.parse(body.getAttribute("data-welcome-actions") || "[]"); } catch (_) {}
        window.showWelcomePopup({
          fullName: body.getAttribute("data-user-name") || "User",
          roleName: body.getAttribute("data-user-role") || "Authorized User",
          quickActions: quick,
        });
      }
    }

    const okMsg = params.get("success");
    const errMsg = params.get("error");
    if (okMsg || errMsg) {
      params.delete("success");
      params.delete("error");
      const cleanUrl2 = window.location.pathname + (params.toString() ? "?" + params.toString() : "");
      window.history.replaceState({}, "", cleanUrl2);
      if (okMsg) {
        const caseMatch = okMsg.match(/CASE-\d{4}-\d{5}/);
        const btns = caseMatch
          ? [
              { label: "View Case", variant: "primary", onClick: () => { window.location.href = `/cases/${caseMatch[0]}?tab=${encodeURIComponent(tabToken)}`; } },
              { label: "OK", variant: "secondary" },
            ]
          : undefined;
        window.showSuccessPopup({
          title: caseMatch ? "Case Action Completed" : "Success",
          reference: caseMatch ? caseMatch[0] : "",
          message: okMsg,
          buttons: btns,
        });
      } else if (errMsg) {
        window.showErrorPopup({ title: "Action Failed", message: errMsg });
      }
    }

    // Intercept Sign Out forms with centered confirmation popup
    document.querySelectorAll("form.ws-signout-form").forEach(function (form) {
      form.addEventListener("submit", function (e) {
        if (form.dataset.frConfirmed === "1") return;
        e.preventDefault();
        window.showConfirmationPopup({
          title: "Sign Out of Workspace?",
          message: "This will end your current tab session. Other open tabs will remain unaffected.",
          confirmLabel: "Sign Out",
          cancelLabel: "Cancel",
          confirmVariant: "danger",
        }).then(function (ok) {
          if (ok) {
            form.dataset.frConfirmed = "1";
            form.submit();
          }
        });
      });
    });
  });
})();
