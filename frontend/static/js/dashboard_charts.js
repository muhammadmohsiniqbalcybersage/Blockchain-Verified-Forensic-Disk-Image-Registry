/* Centralized Live Chart.js Analytics Renderer (Offline-Bundled, Role-Scoped, Visibility-Aware) */
(function () {
  "use strict";

  const PALETTE = {
    emerald: "#10B981",
    cyan: "#22D3EE",
    blue: "#3B82F6",
    amber: "#F59E0B",
    red: "#EF4444",
    purple: "#A78BFA",
    slate: "#64748B",
  };

  const _instances = {};
  let _pollTimer = null;

  function _tabToken() {
    return document.body?.dataset?.tabToken || new URLSearchParams(window.location.search).get("tab") || "";
  }

  function _colorForLabel(label) {
    const l = (label || "").toLowerCase();
    if (l.includes("verif") || l.includes("complet") || l.includes("closed") || l.includes("approv") || l.includes("anchor") && !l.includes("pend") && !l.includes("fail")) return PALETTE.emerald;
    if (l.includes("mismatch") || l.includes("fail") || l.includes("reject") || l.includes("return") || l.includes("critical")) return PALETTE.red;
    if (l.includes("progress") || l.includes("hash") || l.includes("process") || l.includes("exam")) return PALETTE.cyan;
    if (l.includes("assign") || l.includes("regist") || l.includes("creat") || l.includes("accept") || l.includes("low")) return PALETTE.blue;
    if (l.includes("pend") || l.includes("await") || l.includes("submit") || l.includes("high") || l.includes("medium") || l.includes("incomp")) return PALETTE.amber;
    if (l.includes("review")) return PALETTE.purple;
    return PALETTE.slate;
  }

  function _toggleEmptyState(canvasId, isEmpty) {
    const canvas = document.getElementById(canvasId);
    if (!canvas) return false;
    const box = canvas.closest(".fr-chart-box");
    const emptyEl = box ? box.querySelector(".fr-chart-empty") : null;
    canvas.style.display = isEmpty ? "none" : "block";
    if (emptyEl) emptyEl.style.display = isEmpty ? "flex" : "none";
    return !isEmpty;
  }

  function _destroy(canvasId) {
    if (_instances[canvasId]) {
      _instances[canvasId].destroy();
      delete _instances[canvasId];
    }
  }

  function _renderChart(canvasId, config) {
    if (typeof window.Chart === "undefined") return;
    const canvas = document.getElementById(canvasId);
    if (!canvas) return;
    _destroy(canvasId);
    _instances[canvasId] = new window.Chart(canvas.getContext("2d"), config);
  }

  function _baseScales(horizontal = false) {
    const axisStyle = {
      grid: { color: "rgba(148, 163, 184, 0.1)" },
      ticks: { color: "#94A3B8", font: { size: 11 }, precision: 0 },
    };
    return horizontal
      ? { x: { ...axisStyle, beginAtZero: true }, y: { grid: { display: false }, ticks: { color: "#CBD5E1", font: { size: 11 } } } }
      : { x: { grid: { display: false }, ticks: { color: "#94A3B8", font: { size: 11 } } }, y: { ...axisStyle, beginAtZero: true } };
  }

  function _renderDoughnut(canvasId, items) {
    const total = (items || []).reduce((acc, it) => acc + (it.count || 0), 0);
    if (!_toggleEmptyState(canvasId, total === 0)) { _destroy(canvasId); return; }
    const labels = items.map((i) => i.label);
    const data = items.map((i) => i.count);
    const colors = labels.map(_colorForLabel);
    _renderChart(canvasId, {
      type: "doughnut",
      data: {
        labels,
        datasets: [{ data, backgroundColor: colors, borderColor: "#0E1A32", borderWidth: 2, hoverOffset: 6 }],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: "64%",
        plugins: {
          legend: { position: "bottom", labels: { color: "#CBD5E1", boxWidth: 11, padding: 12, font: { size: 11 } } },
          tooltip: { backgroundColor: "#0B1528", titleColor: "#F8FAFC", bodyColor: "#CBD5E1", borderColor: "#263A59", borderWidth: 1 },
        },
      },
    });
  }

  function _renderBar(canvasId, items, horizontal = false, fixedColor = null) {
    const total = (items || []).reduce((acc, it) => acc + (it.count || 0), 0);
    if (!_toggleEmptyState(canvasId, total === 0)) { _destroy(canvasId); return; }
    const labels = items.map((i) => i.label);
    const data = items.map((i) => i.count);
    const colors = fixedColor ? labels.map(() => fixedColor) : labels.map(_colorForLabel);
    _renderChart(canvasId, {
      type: "bar",
      data: {
        labels,
        datasets: [{ label: "Count", data, backgroundColor: colors, borderRadius: 6, maxBarThickness: 32 }],
      },
      options: {
        indexAxis: horizontal ? "y" : "x",
        responsive: true,
        maintainAspectRatio: false,
        layout: horizontal ? { padding: { left: 8, right: 8 } } : {},
        plugins: { legend: { display: false }, tooltip: { backgroundColor: "#0B1528", borderColor: "#263A59", borderWidth: 1 } },
        scales: _baseScales(horizontal),
      },
    });
  }

  function _renderTimeBarOrLine(canvasId, labels, counts, type, label, color) {
    const total = (counts || []).reduce((acc, v) => acc + (v || 0), 0);
    if (!_toggleEmptyState(canvasId, total === 0 || !labels || !labels.length)) { _destroy(canvasId); return; }
    _renderChart(canvasId, {
      type,
      data: {
        labels,
        datasets: [{
          label,
          data: counts,
          borderColor: color,
          backgroundColor: type === "line" ? `${color}26` : color,
          fill: type === "line",
          tension: 0.3,
          borderRadius: type === "bar" ? 6 : 0,
          pointRadius: 3,
        }],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false }, tooltip: { backgroundColor: "#0B1528", borderColor: "#263A59", borderWidth: 1 } },
        scales: _baseScales(false),
      },
    });
  }

  async function _loadAdminCharts() {
    const root = document.getElementById("fr-admin-analytics");
    if (!root) return;
    const days = document.getElementById("fr-adm-days")?.value || "30";
    const network = document.getElementById("fr-adm-network")?.value || "all";
    const resp = await fetch(`/api/analytics/admin?days=${encodeURIComponent(days)}&network=${encodeURIComponent(network)}&tab=${encodeURIComponent(_tabToken())}`);
    if (!resp.ok) return;
    const d = await resp.json();
    if (!d.ok) return;

    _renderDoughnut("chart-adm-cases", d.case_status_distribution);
    _renderBar("chart-adm-integrity", d.evidence_integrity_overview, true);

    const bc = d.blockchain_activity || { labels: [], confirmed: [], pending: [], failed: [] };
    const bcTotal = (bc.confirmed || []).reduce((a, b) => a + b, 0) + (bc.pending || []).reduce((a, b) => a + b, 0) + (bc.failed || []).reduce((a, b) => a + b, 0);
    if (_toggleEmptyState("chart-adm-blockchain", bcTotal === 0 || !bc.labels.length)) {
      _destroy("chart-adm-blockchain");
      _instances["chart-adm-blockchain"] = new window.Chart(document.getElementById("chart-adm-blockchain").getContext("2d"), {
        type: "line",
        data: {
          labels: bc.labels,
          datasets: [
            { label: "Confirmed", data: bc.confirmed, borderColor: PALETTE.emerald, backgroundColor: "rgba(16,185,129,0.16)", fill: true, tension: 0.3 },
            { label: "Pending", data: bc.pending, borderColor: PALETTE.amber, backgroundColor: "rgba(245,158,11,0.12)", fill: true, tension: 0.3 },
            { label: "Failed", data: bc.failed, borderColor: PALETTE.red, backgroundColor: "rgba(239,68,68,0.12)", fill: true, tension: 0.3 },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: { legend: { position: "bottom", labels: { color: "#CBD5E1", boxWidth: 11, font: { size: 11 } } } },
          scales: _baseScales(false),
        },
      });
    } else {
      _destroy("chart-adm-blockchain");
    }
  }

  async function _loadInvestigatorCharts() {
    const root = document.getElementById("fr-inv-analytics");
    if (!root) return;
    const days = document.getElementById("fr-inv-days")?.value || "30";
    const resp = await fetch(`/api/analytics/investigator?days=${encodeURIComponent(days)}&tab=${encodeURIComponent(_tabToken())}`);
    if (!resp.ok) return;
    const d = await resp.json();
    if (!d.ok) return;
    _renderDoughnut("chart-inv-status", d.investigation_status);
    _renderTimeBarOrLine("chart-inv-activity", d.investigation_activity.labels, d.investigation_activity.counts, "bar", "Events", PALETTE.cyan);
    _renderBar("chart-inv-priority", d.case_priority_distribution, true);
  }

  async function _loadExaminerCharts() {
    const root = document.getElementById("fr-exa-analytics");
    if (!root) return;
    const days = document.getElementById("fr-exa-days")?.value || "30";
    const resp = await fetch(`/api/analytics/examiner?days=${encodeURIComponent(days)}&tab=${encodeURIComponent(_tabToken())}`);
    if (!resp.ok) return;
    const d = await resp.json();
    if (!d.ok) return;
    _renderDoughnut("chart-exa-processing", d.processing_status);
    _renderTimeBarOrLine("chart-exa-reg", d.registration_activity.labels, d.registration_activity.counts, "bar", "Registrations", PALETTE.blue);
    _renderBar("chart-exa-anchoring", d.anchoring_status, true);
  }

  async function _loadReviewerCharts() {
    const root = document.getElementById("fr-rev-analytics");
    if (!root) return;
    const days = document.getElementById("fr-rev-days")?.value || "30";
    const resp = await fetch(`/api/analytics/reviewer?days=${encodeURIComponent(days)}&tab=${encodeURIComponent(_tabToken())}`);
    if (!resp.ok) return;
    const d = await resp.json();
    if (!d.ok) return;
    _renderDoughnut("chart-rev-integrity", d.integrity_results);
    _renderBar("chart-rev-decisions", d.review_decisions, false);
    _renderTimeBarOrLine("chart-rev-activity", d.review_activity.labels, d.review_activity.counts, "line", "Reviews Completed", PALETTE.purple);
  }

  window.frRefreshDashboardCharts = async function () {
    await Promise.all([
      _loadAdminCharts(),
      _loadInvestigatorCharts(),
      _loadExaminerCharts(),
      _loadReviewerCharts(),
    ]);
  };

  document.addEventListener("DOMContentLoaded", () => {
    const hasCharts = document.getElementById("fr-admin-analytics") || document.getElementById("fr-inv-analytics") || document.getElementById("fr-exa-analytics") || document.getElementById("fr-rev-analytics");
    if (!hasCharts) return;

    window.frRefreshDashboardCharts();

    ["fr-adm-days", "fr-adm-network", "fr-inv-days", "fr-exa-days", "fr-rev-days"].forEach((id) => {
      const el = document.getElementById(id);
      if (el) el.addEventListener("change", () => window.frRefreshDashboardCharts());
    });

    if (!_pollTimer) {
      _pollTimer = setInterval(() => {
        if (!document.hidden) window.frRefreshDashboardCharts();
      }, 45000);
    }
  });
})();
