/**
 * Workspace UI Controller:
 * - Single sidebar collapse (desktop) & slide-in drawer (mobile)
 * - Ctrl+K global permission-scoped search
 * - Notification dropdown & mark-all-read
 * - Profile dropdown
 */
(function () {
  const shell = document.getElementById('workspace-shell');
  const toggleBtn = document.getElementById('ws-sidebar-toggle');
  const backdrop = document.getElementById('sidebar-backdrop');
  const body = document.body;
  const tabToken = body.getAttribute('data-tab-token') || '';
  const roleId = body.getAttribute('data-role-id') || 'user';
  const collapseStorageKey = 'ws_sidebar_collapsed_' + roleId + '_' + tabToken.slice(0, 8);

  function isMobileViewport() {
    return window.innerWidth <= 960;
  }

  if (shell && !isMobileViewport() && sessionStorage.getItem(collapseStorageKey) === '1') {
    shell.classList.add('is-collapsed');
  }

  function closeMobileDrawer() {
    if (!shell) return;
    shell.classList.remove('is-mobile-open');
    if (backdrop) backdrop.hidden = true;
  }

  if (toggleBtn && shell) {
    toggleBtn.addEventListener('click', function () {
      if (isMobileViewport()) {
        const willOpen = !shell.classList.contains('is-mobile-open');
        shell.classList.toggle('is-mobile-open', willOpen);
        if (backdrop) backdrop.hidden = !willOpen;
      } else {
        const collapsed = shell.classList.toggle('is-collapsed');
        sessionStorage.setItem(collapseStorageKey, collapsed ? '1' : '0');
      }
    });
  }

  if (backdrop) {
    backdrop.addEventListener('click', closeMobileDrawer);
  }

  document.querySelectorAll('.ws-sidebar .ws-nav-item').forEach(function (link) {
    link.addEventListener('click', function () {
      if (isMobileViewport()) closeMobileDrawer();
    });
  });

  // Accordion navigation groups
  document.querySelectorAll('.ws-nav-group-toggle').forEach(function (btn) {
    btn.addEventListener('click', function () {
      const group = btn.closest('.ws-nav-group');
      const list = group ? group.querySelector('.ws-nav-list') : null;
      if (!group || !list) return;
      const isOpen = group.classList.toggle('is-open');
      btn.setAttribute('aria-expanded', String(isOpen));
      list.hidden = !isOpen;
    });
  });

  // Dropdowns (Notifications & Profile)
  const notifToggle = document.getElementById('ws-notif-toggle');
  const notifDropdown = document.getElementById('ws-notif-dropdown');
  const profileToggle = document.getElementById('ws-profile-toggle');
  const profileDropdown = document.getElementById('ws-profile-dropdown');

  function closeAllDropdowns() {
    if (notifDropdown) notifDropdown.hidden = true;
    if (notifToggle) notifToggle.setAttribute('aria-expanded', 'false');
    if (profileDropdown) profileDropdown.hidden = true;
    if (profileToggle) profileToggle.setAttribute('aria-expanded', 'false');
  }

  if (notifToggle && notifDropdown) {
    notifToggle.addEventListener('click', function (e) {
      e.stopPropagation();
      const willOpen = notifDropdown.hidden;
      closeAllDropdowns();
      notifDropdown.hidden = !willOpen;
      notifToggle.setAttribute('aria-expanded', String(willOpen));
    });
  }

  if (profileToggle && profileDropdown) {
    profileToggle.addEventListener('click', function (e) {
      e.stopPropagation();
      const willOpen = profileDropdown.hidden;
      closeAllDropdowns();
      profileDropdown.hidden = !willOpen;
      profileToggle.setAttribute('aria-expanded', String(willOpen));
    });
  }

  document.addEventListener('click', function (e) {
    if (notifDropdown && !notifDropdown.contains(e.target) && e.target !== notifToggle) {
      notifDropdown.hidden = true;
      if (notifToggle) notifToggle.setAttribute('aria-expanded', 'false');
    }
    if (profileDropdown && !profileDropdown.contains(e.target) && e.target !== profileToggle) {
      profileDropdown.hidden = true;
      if (profileToggle) profileToggle.setAttribute('aria-expanded', 'false');
    }
  });

  document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape') {
      closeAllDropdowns();
      closeMobileDrawer();
      const sr = document.getElementById('ws-search-results');
      if (sr) sr.hidden = true;
    }
  });

  // Mark all notifications read
  const markAllBtn = document.getElementById('ws-mark-all-read');
  if (markAllBtn) {
    markAllBtn.addEventListener('click', function () {
      fetch('/api/workspace/notifications/read-all?tab=' + encodeURIComponent(tabToken), {
        method: 'POST',
        headers: { 'X-Tab-Session': tabToken },
      }).then(function (r) {
        if (r.ok) {
          const badge = document.getElementById('ws-notif-count');
          if (badge) badge.hidden = true;
          document.querySelectorAll('.ws-notif-item.is-unread').forEach(function (el) {
            el.classList.remove('is-unread');
          });
        }
      });
    });
  }

  // Global Search + Ctrl+K
  const searchInput = document.getElementById('ws-global-search');
  const searchResults = document.getElementById('ws-search-results');
  let searchTimer = null;

  document.addEventListener('keydown', function (e) {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      if (searchInput) searchInput.focus();
    }
  });

  if (searchInput && searchResults) {
    searchInput.addEventListener('input', function () {
      const q = searchInput.value.trim();
      clearTimeout(searchTimer);
      if (!q) {
        searchResults.hidden = true;
        searchResults.innerHTML = '';
        return;
      }
      searchTimer = setTimeout(function () {
        fetch('/api/workspace/search?tab=' + encodeURIComponent(tabToken) + '&q=' + encodeURIComponent(q), {
          headers: { 'X-Tab-Session': tabToken },
        })
          .then(function (r) { return r.json(); })
          .then(function (data) {
            const items = data.results || [];
            if (items.length === 0) {
              searchResults.innerHTML = '<div class="ws-empty-mini">No authorized matches found.</div>';
            } else {
              searchResults.innerHTML = items.map(function (item) {
                return '<a class="ws-search-result-item" href="' + item.url + '">' +
                  '<span><strong>' + item.title + '</strong><br><small style="color:#A4B5CE;">' + item.subtitle + '</small></span>' +
                  '<span class="ws-stage-badge">' + item.category + '</span></a>';
              }).join('');
            }
            searchResults.hidden = false;
          });
      }, 180);
    });
  }
})();

/* Global Avatar Fallback & Multi-Tab Same-User Synchronization */
window.frAvatarImgError = function (img) {
  if (!img) return;
  img.style.display = "none";
  const wrap = img.closest(".fr-avatar");
  if (!wrap) return;
  const inits = wrap.querySelector(".fr-avatar-initials");
  if (inits) inits.style.display = "inline-flex";
};

window.frApplySelfAvatar = function (url, expectedUserId) {
  const currentUid = document.body ? document.body.dataset.userId : "";
  if (expectedUserId && currentUid && String(expectedUserId) !== String(currentUid)) {
    return; // Never mix avatars between different users/tabs
  }
  const cleanUrl = (url || "").trim();
  document.querySelectorAll('[data-avatar-self="1"]').forEach((wrap) => {
    const img = wrap.querySelector(".fr-avatar-img");
    const inits = wrap.querySelector(".fr-avatar-initials");
    if (!img || !inits) return;
    if (cleanUrl) {
      img.src = cleanUrl;
      img.style.display = "block";
      inits.style.display = "none";
    } else {
      img.removeAttribute("src");
      img.style.display = "none";
      inits.style.display = "inline-flex";
    }
  });
};

window.frBroadcastSelfAvatar = function (url) {
  const uid = document.body ? document.body.dataset.userId : "";
  if (!uid) return;
  const payload = { userId: String(uid), url: url || "", ts: Date.now() };
  try {
    if (typeof BroadcastChannel !== "undefined") {
      const bc = new BroadcastChannel("forensic_avatar_sync");
      bc.postMessage(payload);
      bc.close();
    }
  } catch {}
  try {
    localStorage.setItem("forensic_avatar_sync_evt", JSON.stringify(payload));
  } catch {}
};

(function () {
  const uid = document.body ? document.body.dataset.userId : "";
  if (!uid) return;
  try {
    if (typeof BroadcastChannel !== "undefined") {
      const bc = new BroadcastChannel("forensic_avatar_sync");
      bc.onmessage = (ev) => {
        if (ev && ev.data && String(ev.data.userId) === String(uid)) {
          window.frApplySelfAvatar(ev.data.url, uid);
        }
      };
    }
  } catch {}
  window.addEventListener("storage", (ev) => {
    if (ev.key === "forensic_avatar_sync_evt" && ev.newValue) {
      try {
        const d = JSON.parse(ev.newValue);
        if (d && String(d.userId) === String(uid)) {
          window.frApplySelfAvatar(d.url, uid);
        }
      } catch {}
    }
  });
})();
