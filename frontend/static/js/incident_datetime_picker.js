/* Dark-Theme Interactive Date & Time Picker (Asia/Karachi PKT, UTC+5) */
(function () {
  const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const MONTHS_FULL = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
  const WEEKDAYS = ["Su", "Mo", "Tu", "We", "Th", "Fr", "Sa"];

  function nowPKT() {
    // Convert current UTC epoch to Asia/Karachi (UTC+5 fixed, no DST)
    const d = new Date(Date.now() + 5 * 3600 * 1000);
    return {
      year: d.getUTCFullYear(),
      month: d.getUTCMonth(),
      day: d.getUTCDate(),
      hour24: d.getUTCHours(),
      minute: d.getUTCMinutes(),
    };
  }

  function utcIsoToPKT(isoStr) {
    if (!isoStr) return null;
    const ms = Date.parse(isoStr);
    if (Number.isNaN(ms)) return null;
    const d = new Date(ms + 5 * 3600 * 1000);
    return {
      year: d.getUTCFullYear(),
      month: d.getUTCMonth(),
      day: d.getUTCDate(),
      hour24: d.getUTCHours(),
      minute: d.getUTCMinutes(),
    };
  }

  function pktToUtcIso(y, m, d, hour12, minute, ampm) {
    let h24 = hour12 % 12;
    if (ampm === "PM") h24 += 12;
    const utcMs = Date.UTC(y, m, d, h24, minute, 0) - 5 * 3600 * 1000;
    return new Date(utcMs).toISOString().replace(".000Z", "+00:00");
  }

  function formatDisplay(y, m, d, hour12, minute, ampm) {
    const dd = String(d).padStart(2, "0");
    const hh = String(hour12).padStart(2, "0");
    const mm = String(minute).padStart(2, "0");
    return `${dd} ${MONTHS[m]} ${y}, ${hh}:${mm} ${ampm}`;
  }

  function isFutureDate(y, m, d, ref) {
    if (y !== ref.year) return y > ref.year;
    if (m !== ref.month) return m > ref.month;
    return d > ref.day;
  }

  function isFutureDateTime(y, m, d, hour12, minute, ampm, ref) {
    if (isFutureDate(y, m, d, ref)) return true;
    if (y === ref.year && m === ref.month && d === ref.day) {
      let h24 = hour12 % 12;
      if (ampm === "PM") h24 += 12;
      if (h24 !== ref.hour24) return h24 > ref.hour24;
      return minute > ref.minute;
    }
    return false;
  }

  document.addEventListener("DOMContentLoaded", function () {
    const displayInput = document.getElementById("wiz-incident-display");
    const triggerBtn = document.getElementById("wiz-incident-btn");
    const hiddenUtc = document.getElementById("wiz-incident-utc");
    if (!displayInput || !triggerBtn || !hiddenUtc) return;

    // Disable manual text entry while preserving Tab, Enter, Space, Escape
    displayInput.addEventListener("keydown", function (e) {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        openPicker();
      } else if (e.key === "Escape") {
        closePicker();
      } else if (e.key !== "Tab") {
        e.preventDefault();
      }
    });
    displayInput.addEventListener("paste", (e) => e.preventDefault());

    // Build floating popover attached to body so it never clips inside overflow containers
    const popup = document.createElement("div");
    popup.id = "incident-dt-popup";
    popup.setAttribute("role", "dialog");
    popup.setAttribute("aria-label", "Incident Date and Time Picker");
    popup.hidden = true;
    popup.style.cssText = [
      "position:fixed",
      "z-index:9999",
      "width:336px",
      "max-width:calc(100vw - 24px)",
      "max-height:calc(100vh - 24px)",
      "overflow-y:auto",
      "background:#0A1428",
      "border:1px solid #263A59",
      "border-radius:14px",
      "box-shadow:0 18px 44px rgba(0,0,0,0.6)",
      "padding:14px",
      "color:#F8FAFC",
      "font-family:Inter,system-ui,sans-serif",
    ].join(";");
    document.body.appendChild(popup);
    popup.addEventListener("click", (e) => e.stopPropagation());

    let viewYear, viewMonth, selYear, selMonth, selDay, selHour12, selMinute, selAmPm;

    function syncStateFromHidden() {
      const ref = nowPKT();
      const parsed = utcIsoToPKT(hiddenUtc.value) || ref;
      selYear = parsed.year;
      selMonth = parsed.month;
      selDay = parsed.day;
      viewYear = parsed.year;
      viewMonth = parsed.month;
      const h24 = parsed.hour24;
      selAmPm = h24 >= 12 ? "PM" : "AM";
      selHour12 = h24 % 12 || 12;
      selMinute = parsed.minute;
      if (hiddenUtc.value) {
        displayInput.value = formatDisplay(selYear, selMonth, selDay, selHour12, selMinute, selAmPm);
      }
    }
    syncStateFromHidden();

    function positionPopup() {
      const rect = displayInput.getBoundingClientRect();
      const popH = popup.offsetHeight || 410;
      const popW = popup.offsetWidth || 336;
      let top = rect.bottom + 6;
      if (top + popH > window.innerHeight - 12) {
        top = rect.top - popH - 6 > 12 ? rect.top - popH - 6 : Math.max(12, window.innerHeight - popH - 12);
      }
      let left = rect.left;
      if (left + popW > window.innerWidth - 12) {
        left = Math.max(12, window.innerWidth - popW - 12);
      }
      popup.style.top = `${Math.max(12, top)}px`;
      popup.style.left = `${Math.max(12, left)}px`;
    }

    function render() {
      const ref = nowPKT();
      const firstDow = new Date(Date.UTC(viewYear, viewMonth, 1)).getUTCDay();
      const daysInMonth = new Date(Date.UTC(viewYear, viewMonth + 1, 0)).getUTCDate();

      let yearOpts = "";
      for (let y = ref.year; y >= 1990; y--) {
        yearOpts += `<option value="${y}" ${y === viewYear ? "selected" : ""}>${y}</option>`;
      }
      let monthOpts = "";
      for (let m = 0; m < 12; m++) {
        monthOpts += `<option value="${m}" ${m === viewMonth ? "selected" : ""}>${MONTHS_FULL[m]}</option>`;
      }

      let gridHtml = WEEKDAYS.map((w) => `<div style="text-align:center;font-size:0.72rem;color:#A4B5CE;font-weight:600;padding:4px 0;">${w}</div>`).join("");
      for (let i = 0; i < firstDow; i++) gridHtml += `<div></div>`;
      for (let d = 1; d <= daysInMonth; d++) {
        const future = isFutureDate(viewYear, viewMonth, d, ref);
        const isSel = viewYear === selYear && viewMonth === selMonth && d === selDay;
        const isToday = viewYear === ref.year && viewMonth === ref.month && d === ref.day;
        const bg = isSel ? "#2563EB" : (isToday ? "rgba(34,211,238,0.14)" : "transparent");
        const bd = isToday && !isSel ? "1px solid #22D3EE" : "1px solid transparent";
        const col = future ? "#475569" : (isSel ? "#FFFFFF" : "#F8FAFC");
        gridHtml += `<button type="button" class="dt-day-btn" data-day="${d}" ${future ? "disabled" : ""}
          style="height:32px;border-radius:8px;border:${bd};background:${bg};color:${col};font-size:0.82rem;font-weight:${isSel ? 700 : 500};cursor:${future ? "not-allowed" : "pointer"};">${d}</button>`;
      }

      let hourOpts = "";
      for (let h = 1; h <= 12; h++) {
        const lbl = String(h).padStart(2, "0");
        hourOpts += `<option value="${h}" ${h === selHour12 ? "selected" : ""}>${lbl}</option>`;
      }
      let minOpts = "";
      for (let mn = 0; mn <= 59; mn++) {
        const lbl = String(mn).padStart(2, "0");
        minOpts += `<option value="${mn}" ${mn === selMinute ? "selected" : ""}>${lbl}</option>`;
      }

      const futureTimeBlocked = isFutureDateTime(selYear, selMonth, selDay, selHour12, selMinute, selAmPm, ref);

      popup.innerHTML = `
        <div style="display:flex;align-items:center;justify-content:space-between;gap:6px;margin-bottom:10px;">
          <button type="button" id="dt-prev-m" aria-label="Previous Month" style="background:#13223C;border:1px solid #263A59;color:#F8FAFC;border-radius:8px;width:30px;height:30px;cursor:pointer;">&lsaquo;</button>
          <div style="display:flex;gap:6px;flex:1;">
            <select id="dt-month-sel" style="flex:1;background:#101D34;border:1px solid #263A59;color:#F8FAFC;border-radius:8px;padding:4px 6px;font-size:0.82rem;">${monthOpts}</select>
            <select id="dt-year-sel" style="width:78px;background:#101D34;border:1px solid #263A59;color:#F8FAFC;border-radius:8px;padding:4px 6px;font-size:0.82rem;">${yearOpts}</select>
          </div>
          <button type="button" id="dt-next-m" aria-label="Next Month" style="background:#13223C;border:1px solid #263A59;color:#F8FAFC;border-radius:8px;width:30px;height:30px;cursor:pointer;">&rsaquo;</button>
        </div>
        <div style="display:grid;grid-template-columns:repeat(7,1fr);gap:2px;margin-bottom:12px;">${gridHtml}</div>
        <div style="background:#101D34;border:1px solid #263A59;border-radius:10px;padding:10px;margin-bottom:10px;">
          <div style="font-size:0.74rem;color:#A4B5CE;margin-bottom:6px;">Time (Asia/Karachi PKT)</div>
          <div style="display:flex;gap:6px;align-items:center;">
            <select id="dt-hour-sel" style="flex:1;background:#0A1428;border:1px solid #263A59;color:#F8FAFC;border-radius:8px;padding:5px;">${hourOpts}</select>
            <span>:</span>
            <select id="dt-min-sel" style="flex:1;background:#0A1428;border:1px solid #263A59;color:#F8FAFC;border-radius:8px;padding:5px;">${minOpts}</select>
            <select id="dt-ampm-sel" style="width:66px;background:#0A1428;border:1px solid #263A59;color:#F8FAFC;border-radius:8px;padding:5px;">
              <option value="AM" ${selAmPm === "AM" ? "selected" : ""}>AM</option>
              <option value="PM" ${selAmPm === "PM" ? "selected" : ""}>PM</option>
            </select>
          </div>
          ${futureTimeBlocked ? `<div style="color:#EF4444;font-size:0.74rem;margin-top:6px;">Future time is blocked for today's date.</div>` : ""}
        </div>
        <div style="display:flex;justify-content:space-between;gap:6px;flex-wrap:wrap;">
          <div style="display:flex;gap:6px;">
            <button type="button" id="dt-today-btn" class="btn btn-xs btn-ghost">Today</button>
            <button type="button" id="dt-now-btn" class="btn btn-xs btn-ghost">Now</button>
            <button type="button" id="dt-clear-btn" class="btn btn-xs btn-ghost">Clear</button>
          </div>
          <div style="display:flex;gap:6px;">
            <button type="button" id="dt-cancel-btn" class="btn btn-xs btn-secondary">Cancel</button>
            <button type="button" id="dt-apply-btn" class="btn btn-xs btn-primary" ${futureTimeBlocked ? "disabled" : ""}>Apply</button>
          </div>
        </div>
      `;

      popup.querySelector("#dt-prev-m").onclick = () => {
        if (viewMonth === 0) { viewMonth = 11; viewYear--; } else { viewMonth--; }
        render();
      };
      popup.querySelector("#dt-next-m").onclick = () => {
        const nextY = viewMonth === 11 ? viewYear + 1 : viewYear;
        const nextM = viewMonth === 11 ? 0 : viewMonth + 1;
        if (nextY < ref.year || (nextY === ref.year && nextM <= ref.month)) {
          viewYear = nextY; viewMonth = nextM; render();
        }
      };
      popup.querySelector("#dt-month-sel").onchange = (e) => { viewMonth = parseInt(e.target.value, 10); render(); };
      popup.querySelector("#dt-year-sel").onchange = (e) => { viewYear = parseInt(e.target.value, 10); render(); };
      popup.querySelectorAll(".dt-day-btn:not([disabled])").forEach((btn) => {
        btn.onclick = () => {
          selYear = viewYear; selMonth = viewMonth; selDay = parseInt(btn.dataset.day, 10);
          render();
        };
      });
      popup.querySelector("#dt-hour-sel").onchange = (e) => { selHour12 = parseInt(e.target.value, 10); render(); };
      popup.querySelector("#dt-min-sel").onchange = (e) => { selMinute = parseInt(e.target.value, 10); render(); };
      popup.querySelector("#dt-ampm-sel").onchange = (e) => { selAmPm = e.target.value; render(); };

      popup.querySelector("#dt-today-btn").onclick = () => {
        const r = nowPKT();
        viewYear = selYear = r.year; viewMonth = selMonth = r.month; selDay = r.day;
        if (isFutureDateTime(selYear, selMonth, selDay, selHour12, selMinute, selAmPm, r)) {
          selAmPm = r.hour24 >= 12 ? "PM" : "AM";
          selHour12 = r.hour24 % 12 || 12;
          selMinute = r.minute;
        }
        render();
      };
      popup.querySelector("#dt-now-btn").onclick = () => {
        const r = nowPKT();
        viewYear = selYear = r.year; viewMonth = selMonth = r.month; selDay = r.day;
        selAmPm = r.hour24 >= 12 ? "PM" : "AM";
        selHour12 = r.hour24 % 12 || 12;
        selMinute = r.minute;
        render();
      };
      popup.querySelector("#dt-clear-btn").onclick = () => {
        hiddenUtc.value = "";
        displayInput.value = "";
        closePicker();
      };
      popup.querySelector("#dt-cancel-btn").onclick = () => {
        syncStateFromHidden();
        closePicker();
      };
      popup.querySelector("#dt-apply-btn").onclick = () => {
        if (isFutureDateTime(selYear, selMonth, selDay, selHour12, selMinute, selAmPm, nowPKT())) return;
        hiddenUtc.value = pktToUtcIso(selYear, selMonth, selDay, selHour12, selMinute, selAmPm);
        displayInput.value = formatDisplay(selYear, selMonth, selDay, selHour12, selMinute, selAmPm);
        closePicker();
      };
      positionPopup();
    }

    function openPicker() {
      syncStateFromHidden();
      popup.hidden = false;
      displayInput.setAttribute("aria-expanded", "true");
      render();
    }

    function closePicker() {
      popup.hidden = true;
      displayInput.setAttribute("aria-expanded", "false");
    }

    displayInput.addEventListener("click", openPicker);
    triggerBtn.addEventListener("click", (e) => {
      e.stopPropagation();
      if (popup.hidden) openPicker();
      else closePicker();
    });
    document.addEventListener("click", (e) => {
      if (!popup.hidden && !popup.contains(e.target) && e.target !== displayInput && !triggerBtn.contains(e.target)) {
        closePicker();
      }
    });
    window.addEventListener("resize", () => { if (!popup.hidden) positionPopup(); });
  });
})();
