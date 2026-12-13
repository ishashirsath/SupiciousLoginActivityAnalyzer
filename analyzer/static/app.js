(function () {
  "use strict";

  const state = {
    view: "triage",
    composerMode: "json",
    apiSubTab: "endpoints",
    presets: [],
    activePresetId: null,
    schema: null,
    lastResponse: null,
    records: [],
    filterMode: "all",
    searchQuery: "",
    sortKey: "risk_score",
    sortDir: "desc",
    isAnalyzing: false,
    requestSeq: 0,
    analyzeController: null,
    lastFocusedBeforeDrawer: null,
    highlightedRecordId: null,
    toastTimer: null,
  };

  // DOM references
  const healthPill = document.getElementById("health-pill");
  const healthText = document.getElementById("health-text");

  const viewTabs = Array.from(document.querySelectorAll("[data-view]"));
  const viewIndicator = document.getElementById("view-tab-indicator");
  const panelTriage = document.getElementById("panel-triage");
  const panelApi = document.getElementById("panel-api");

  const presetsGrid = document.getElementById("presets-grid");
  const presetStatusNote = document.getElementById("preset-status-note");

  const composerTabs = Array.from(document.querySelectorAll("[data-mode]"));
  const composerIndicator = document.getElementById("composer-tab-indicator");
  const modeJsonPanel = document.getElementById("mode-json-panel");
  const modeBuilderPanel = document.getElementById("mode-builder-panel");
  const recordCountPill = document.getElementById("record-count-pill");

  const jsonInput = document.getElementById("json-input");
  const btnFormat = document.getElementById("btn-format");
  const btnClear = document.getElementById("btn-clear");
  const btnAnalyze = document.getElementById("btn-analyze");
  const btnAnalyzeLabel = document.getElementById("btn-analyze-label");
  const eventBuilder = document.getElementById("event-builder");
  const builderFeedback = document.getElementById("builder-feedback");
  const errorBanner = document.getElementById("error-banner");

  const resultsMetaNote = document.getElementById("results-meta-note");
  const kpiTotal = document.getElementById("kpi-total");
  const kpiSuspiciousCard = document.getElementById("kpi-suspicious-card");
  const kpiSuspicious = document.getElementById("kpi-suspicious");
  const kpiBenign = document.getElementById("kpi-benign");
  const kpiHighest = document.getElementById("kpi-highest");
  const kpiRate = document.getElementById("kpi-rate");

  const severityDistWrap = document.getElementById("severity-dist-wrap");
  const severityDistBar = document.getElementById("severity-dist-bar");
  const severityDistLegend = document.getElementById("severity-dist-legend");

  const findingsCountBadge = document.getElementById("findings-count-badge");
  const findingsContainer = document.getElementById("findings-container");
  const recordsCountBadge = document.getElementById("records-count-badge");
  const recordsSearch = document.getElementById("records-search");
  const filterPills = Array.from(document.querySelectorAll(".filter-pill"));
  const sortButtons = Array.from(document.querySelectorAll(".sort-btn"));
  const recordsTbody = document.getElementById("records-tbody");

  const apiTabs = Array.from(document.querySelectorAll("[data-apisub]"));
  const apiIndicator = document.getElementById("api-tab-indicator");
  const schemaContent = document.getElementById("schema-content");

  const drawerBackdrop = document.getElementById("drawer-backdrop");
  const detailDrawer = document.getElementById("detail-drawer");
  const drawerTitle = document.getElementById("drawer-title");
  const drawerBody = document.getElementById("drawer-body");
  const drawerClose = document.getElementById("drawer-close");

  const toastEl = document.getElementById("toast");

  function escapeHtml(value) {
    return String(value ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function showToast(message) {
    if (!toastEl) return;
    toastEl.textContent = message;
    toastEl.classList.remove("hidden");
    if (state.toastTimer) {
      window.clearTimeout(state.toastTimer);
    }
    state.toastTimer = window.setTimeout(function () {
      toastEl.classList.add("hidden");
    }, 2400);
  }

  function updateIndicator(containerSelectorOrEl, indicatorEl, activeTabEl) {
    if (!indicatorEl || !activeTabEl) return;
    const width = activeTabEl.offsetWidth;
    const left = activeTabEl.offsetLeft;
    if (width <= 0) return;
    indicatorEl.style.width = width + "px";
    indicatorEl.style.transform = "translateX(" + Math.max(0, left - 3) + "px)";
  }

  function refreshAllIndicators() {
    window.requestAnimationFrame(function () {
      const activeView = viewTabs.find(function (t) {
        return t.dataset.view === state.view;
      });
      updateIndicator(null, viewIndicator, activeView);

      if (state.view === "triage") {
        const activeComp = composerTabs.find(function (t) {
          return t.dataset.mode === state.composerMode;
        });
        updateIndicator(null, composerIndicator, activeComp);
      } else if (state.view === "api") {
        const activeApi = apiTabs.find(function (t) {
          return t.dataset.apisub === state.apiSubTab;
        });
        updateIndicator(null, apiIndicator, activeApi);
      }
    });
  }

  function setView(viewName) {
    state.view = viewName;
    viewTabs.forEach(function (tab) {
      const isActive = tab.dataset.view === viewName;
      tab.classList.toggle("active", isActive);
      tab.setAttribute("aria-selected", isActive ? "true" : "false");
    });
    panelTriage.classList.toggle("hidden", viewName !== "triage");
    panelApi.classList.toggle("hidden", viewName !== "api");
    refreshAllIndicators();
  }

  function setComposerMode(mode) {
    state.composerMode = mode;
    composerTabs.forEach(function (tab) {
      const isActive = tab.dataset.mode === mode;
      tab.classList.toggle("active", isActive);
      tab.setAttribute("aria-selected", isActive ? "true" : "false");
    });
    modeJsonPanel.classList.toggle("hidden", mode !== "json");
    modeBuilderPanel.classList.toggle("hidden", mode !== "builder");
    refreshAllIndicators();
  }

  function setApiSubTab(subTab) {
    state.apiSubTab = subTab;
    apiTabs.forEach(function (tab) {
      const isActive = tab.dataset.apisub === subTab;
      tab.classList.toggle("active", isActive);
      tab.setAttribute("aria-selected", isActive ? "true" : "false");
    });
    renderSchemaContent();
    refreshAllIndicators();
  }

  function updateRecordCountPill() {
    const raw = jsonInput.value.trim();
    if (!raw) {
      recordCountPill.textContent = "0 records";
      recordCountPill.classList.remove("count-invalid");
      return;
    }
    try {
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === "object" && Array.isArray(parsed.records)) {
        const count = parsed.records.length;
        recordCountPill.textContent = count + (count === 1 ? " record" : " records");
        recordCountPill.classList.remove("count-invalid");
      } else {
        recordCountPill.textContent = "Missing records[]";
        recordCountPill.classList.add("count-invalid");
      }
    } catch (_err) {
      recordCountPill.textContent = "Invalid JSON";
      recordCountPill.classList.add("count-invalid");
    }
  }

  function clearActivePreset() {
    state.activePresetId = null;
    document.querySelectorAll(".preset-btn").forEach(function (btn) {
      btn.classList.remove("active");
      btn.setAttribute("aria-pressed", "false");
    });
    if (presetStatusNote) {
      presetStatusNote.textContent = "Custom payload modified";
    }
  }

  function setActivePreset(presetId, presetName) {
    state.activePresetId = presetId;
    document.querySelectorAll(".preset-btn").forEach(function (btn) {
      const isMatch = btn.dataset.presetId === presetId;
      btn.classList.toggle("active", isMatch);
      btn.setAttribute("aria-pressed", isMatch ? "true" : "false");
    });
    if (presetStatusNote) {
      presetStatusNote.textContent = "Active: " + presetName;
    }
  }

  function showError(message, details) {
    let html =
      '<div class="error-banner-head">' +
      "<div><strong>Analysis Error:</strong> " +
      escapeHtml(message) +
      "</div>" +
      '<button type="button" id="btn-dismiss-error" class="error-dismiss" aria-label="Dismiss error">Dismiss</button>' +
      "</div>";

    if (Array.isArray(details) && details.length > 0) {
      html += "<ul>";
      for (const item of details) {
        html +=
          "<li><code>" +
          escapeHtml(item.field) +
          "</code>: " +
          escapeHtml(item.issue) +
          "</li>";
      }
      html += "</ul>";
    }
    errorBanner.innerHTML = html;
    errorBanner.classList.remove("hidden");

    const dismissBtn = document.getElementById("btn-dismiss-error");
    if (dismissBtn) {
      dismissBtn.addEventListener("click", clearError);
    }
  }

  function clearError() {
    errorBanner.innerHTML = "";
    errorBanner.classList.add("hidden");
  }

  async function checkHealth() {
    try {
      const resp = await fetch("/health");
      const data = await resp.json();
      if (resp.ok && data.status === "ok") {
        healthPill.className = "health-pill health-ok";
        healthText.textContent = "API Online";
        const slug = data.service || "suspicious-login-activity-analyzer";
        healthPill.title = "API Online (" + slug + " v" + (data.version || "1.0.0") + ")";
        healthPill.setAttribute("aria-label", "Service health: API Online, " + slug);
      } else {
        throw new Error("Unexpected health payload");
      }
    } catch (_err) {
      healthPill.className = "health-pill health-err";
      healthText.textContent = "API Offline";
      healthPill.title = "API Offline (suspicious-login-activity-analyzer)";
      healthPill.setAttribute("aria-label", "Service health: API Offline");
    }
  }

  async function loadPresets() {
    try {
      const resp = await fetch("/api/presets");
      const data = await resp.json();
      const presets = data.presets || [];
      state.presets = presets;
      presetsGrid.innerHTML = "";

      presets.forEach(function (preset, idx) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "preset-btn" + (idx === 0 ? " active" : "");
        btn.dataset.presetId = preset.id;
        btn.setAttribute("aria-pressed", idx === 0 ? "true" : "false");
        btn.innerHTML =
          '<div class="preset-top">' +
          '<span class="preset-name">' +
          escapeHtml(preset.name) +
          "</span>" +
          '<span class="preset-active-dot" aria-hidden="true"></span>' +
          "</div>" +
          '<div class="preset-desc">' +
          escapeHtml(preset.description) +
          "</div>";

        btn.addEventListener("click", function () {
          setActivePreset(preset.id, preset.name);
          jsonInput.value = JSON.stringify(preset.payload, null, 2);
          updateRecordCountPill();
          clearError();
          runAnalysis();
        });

        presetsGrid.appendChild(btn);
      });

      if (presets.length > 0) {
        setActivePreset(presets[0].id, presets[0].name);
        jsonInput.value = JSON.stringify(presets[0].payload, null, 2);
        updateRecordCountPill();
        runAnalysis();
      }
    } catch (_err) {
      presetsGrid.innerHTML = '<div class="empty-state">Unable to load demo scenarios from <code>/api/presets</code>.</div>';
    }
  }

  async function loadSchema() {
    try {
      const resp = await fetch("/api/schema");
      state.schema = await resp.json();
      renderSchemaContent();
    } catch (_err) {
      schemaContent.innerHTML = '<div class="empty-state">Unable to fetch <code>/api/schema</code>.</div>';
    }
  }

  function renderSchemaContent() {
    const data = state.schema;
    if (!data) return;

    const origin = window.location.origin || "";
    const curlSample =
      "curl -s -X POST " +
      origin +
      "/api/analyze \\\n" +
      '  -H "Content-Type: application/json" \\\n' +
      "  -d '{\"records\": [{\"username\": \"alice@corp.com\", \"timestamp\": \"2026-12-13T10:00:00Z\", \"ip_address\": \"185.220.101.42\", \"status\": \"failure\", \"user_agent\": \"hydra/9.5\"}]}'";

    if (state.apiSubTab === "endpoints") {
      const endpointsHtml = (data.endpoints || [])
        .map(function (ep) {
          return (
            '<article class="schema-card">' +
            '<div class="method-row">' +
            '<span class="method-pill">' +
            escapeHtml(ep.method) +
            "</span>" +
            '<span class="endpoint-path">' +
            escapeHtml(ep.path) +
            "</span>" +
            "</div>" +
            "<p>" +
            escapeHtml(ep.summary) +
            "</p>" +
            "</article>"
          );
        })
        .join("");

      schemaContent.innerHTML =
        '<div id="api-sub-endpoints" role="tabpanel" aria-labelledby="tab-api-endpoints">' +
        '<div class="schema-grid">' +
        endpointsHtml +
        "</div>" +
        '<div class="code-block-wrap">' +
        '<div class="code-block-head">' +
        '<span>Live cURL Example <span class="mono-nowrap">(<code>POST /api/analyze</code>)</span></span>' +
        '<button type="button" id="btn-copy-curl" class="btn btn-secondary btn-sm">Copy cURL</button>' +
        "</div>" +
        '<pre class="schema-pre" id="curl-sample-pre">' +
        escapeHtml(curlSample) +
        "</pre>" +
        "</div>" +
        "</div>";

      const copyBtn = document.getElementById("btn-copy-curl");
      if (copyBtn) {
        copyBtn.addEventListener("click", function () {
          if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(curlSample).then(
              function () {
                showToast("cURL command copied to clipboard");
              },
              function () {
                showToast("Clipboard copy unavailable");
              }
            );
          } else {
            showToast("Clipboard API unavailable");
          }
        });
      }
      return;
    }

    if (state.apiSubTab === "rules") {
      const rulesRows = (data.detection_rules || [])
        .map(function (rule) {
          const primarySev = String(rule.severity || "medium").split("/")[0].trim();
          return (
            "<tr>" +
            "<td><code>" +
            escapeHtml(rule.rule_id) +
            "</code></td>" +
            '<td class="cell-mono">' +
            escapeHtml(rule.weight) +
            "</td>" +
            '<td><span class="badge sev-' +
            escapeHtml(primarySev) +
            '"><span class="badge-dot" aria-hidden="true"></span>' +
            escapeHtml(rule.severity) +
            "</span></td>" +
            "<td>" +
            escapeHtml(rule.description) +
            "</td>" +
            "</tr>"
          );
        })
        .join("");

      schemaContent.innerHTML =
        '<div id="api-sub-rules" role="tabpanel" aria-labelledby="tab-api-rules">' +
        '<div class="table-scroll">' +
        '<table class="rules-table">' +
        "<thead><tr><th>Rule ID</th><th>Weight</th><th>Severity</th><th>Detection Logic</th></tr></thead>" +
        "<tbody>" +
        rulesRows +
        "</tbody></table></div></div>";
      return;
    }

    const scaleEntries = Object.entries(data.severity_scale || {});
    const scaleCards = scaleEntries
      .map(function (entry) {
        const level = entry[0];
        const range = entry[1];
        return (
          '<div class="scale-card">' +
          '<span class="badge sev-' +
          escapeHtml(level) +
          '"><span class="badge-dot" aria-hidden="true"></span>' +
          escapeHtml(level) +
          "</span>" +
          '<div class="scale-range">Score ' +
          escapeHtml(range) +
          "</div>" +
          "</div>"
        );
      })
      .join("");

    schemaContent.innerHTML =
      '<div id="api-sub-scale" role="tabpanel" aria-labelledby="tab-api-scale">' +
      '<div class="scale-grid">' +
      scaleCards +
      "</div>" +
      "</div>";
  }

  function renderLoadingSkeletons() {
    findingsContainer.innerHTML =
      '<div class="skeleton-card" aria-hidden="true"></div>' +
      '<div class="skeleton-card" aria-hidden="true"></div>';

    let rows = "";
    for (let i = 0; i < 4; i++) {
      rows +=
        '<tr aria-hidden="true">' +
        '<td><div class="skeleton-bar" style="width:60px"></div></td>' +
        '<td><div class="skeleton-bar" style="width:110px"></div></td>' +
        '<td><div class="skeleton-bar" style="width:130px"></div></td>' +
        '<td><div class="skeleton-bar" style="width:120px"></div></td>' +
        '<td><div class="skeleton-bar" style="width:64px"></div></td>' +
        '<td><div class="skeleton-bar" style="width:90px"></div></td>' +
        '<td><div class="skeleton-bar" style="width:76px"></div></td>' +
        "</tr>";
    }
    recordsTbody.innerHTML = rows;
  }

  function formatTimestamp(isoStr) {
    if (!isoStr) return "—";
    return String(isoStr).replace("T", " ").replace("+00:00", "Z");
  }

  function severityBadgeHtml(sev) {
    const safe = escapeHtml(sev || "none");
    return (
      '<span class="badge sev-' +
      safe +
      '"><span class="badge-dot" aria-hidden="true"></span>' +
      safe +
      "</span>"
    );
  }

  function renderSeverityDistribution(summary) {
    const counts = summary.severity_counts || {};
    const total = Number(summary.total_records || 0);
    if (total <= 0) {
      severityDistWrap.classList.add("hidden");
      return;
    }

    const order = ["critical", "high", "medium", "low", "none"];
    const labels = {
      critical: "Critical",
      high: "High",
      medium: "Medium",
      low: "Low",
      none: "Benign",
    };

    let barHtml = "";
    let legendHtml = "";

    order.forEach(function (sev) {
      const count = Number(counts[sev] || 0);
      if (count > 0) {
        const pct = Math.max(2, (count / total) * 100);
        barHtml +=
          '<div class="dist-seg dist-seg-' +
          sev +
          '" style="width:' +
          pct.toFixed(2) +
          '%" title="' +
          labels[sev] +
          ": " +
          count +
          '"></div>';
        legendHtml +=
          '<span class="legend-item">' +
          '<span class="legend-dot" style="background:var(--sev-' +
          sev +
          '-dot)"></span>' +
          labels[sev] +
          ": <strong>" +
          count +
          "</strong>" +
          "</span>";
      }
    });

    severityDistBar.innerHTML = barHtml;
    severityDistLegend.innerHTML = legendHtml;
    severityDistWrap.classList.remove("hidden");
  }

  function renderFindings(findings) {
    findingsCountBadge.textContent = String(findings.length);
    if (findings.length === 0) {
      findingsContainer.innerHTML =
        '<div class="empty-state empty-state-benign">' +
        '<div class="empty-state-title">All clear — 0 findings above threshold</div>' +
        "<p>All evaluated login events remained within benign risk thresholds.</p>" +
        "</div>";
      return;
    }

    findingsContainer.innerHTML = findings
      .map(function (f) {
        const sev = escapeHtml(f.severity);
        const score = Number(f.risk_score || 0);
        const reasonsHtml = (f.reasons || [])
          .map(function (r) {
            return "<li>" + escapeHtml(r) + "</li>";
          })
          .join("");

        const recButtons = (f.record_ids || [])
          .map(function (rid) {
            return (
              '<button type="button" class="record-link-btn" data-inspect-id="' +
              escapeHtml(rid) +
              '" title="Inspect record ' +
              escapeHtml(rid) +
              '">' +
              escapeHtml(rid) +
              "</button>"
            );
          })
          .join("");

        return (
          '<article class="finding-card">' +
          '<div class="finding-top">' +
          '<div class="finding-title-group">' +
          '<span class="finding-id">' +
          escapeHtml(f.finding_id) +
          "</span>" +
          '<span class="finding-title">' +
          escapeHtml(f.title) +
          "</span>" +
          "</div>" +
          severityBadgeHtml(sev) +
          "</div>" +
          '<div class="risk-bar-wrap">' +
          '<div class="risk-bar-track"><div class="risk-bar-fill fill-' +
          sev +
          '" style="width:' +
          score +
          '%"></div></div>' +
          '<div class="risk-score-label">' +
          score +
          "/100</div>" +
          "</div>" +
          '<div class="finding-meta-row">' +
          "<span>Rule: <code>" +
          escapeHtml(f.rule_id) +
          "</code></span>" +
          "<span>User: <strong>" +
          escapeHtml(f.username) +
          "</strong></span>" +
          "<span>IPs: <code>" +
          escapeHtml((f.ip_addresses || []).join(", ")) +
          "</code></span>" +
          "</div>" +
          '<div class="finding-records-wrap">' +
          '<span class="meta-label">Records:</span>' +
          recButtons +
          "</div>" +
          '<ul class="finding-reasons">' +
          reasonsHtml +
          "</ul>" +
          '<div class="finding-action"><strong>Recommended Action:</strong> ' +
          escapeHtml(f.recommended_action) +
          "</div>" +
          "</article>"
        );
      })
      .join("");
  }

  function getFilteredAndSortedRecords() {
    const query = state.searchQuery.trim().toLowerCase();
    const filtered = state.records.filter(function (rec) {
      if (state.filterMode === "suspicious" && !rec.is_suspicious) return false;
      if (
        state.filterMode === "high_crit" &&
        rec.severity !== "critical" &&
        rec.severity !== "high"
      ) {
        return false;
      }
      if (state.filterMode === "benign" && rec.is_suspicious) return false;

      if (!query) return true;
      const rules = (rec.signals || [])
        .map(function (s) {
          return s.rule_id + " " + s.name;
        })
        .join(" ");
      const haystack = [
        rec.record_id,
        rec.username,
        rec.ip_address,
        rec.country,
        rec.city,
        rec.asn,
        rec.device_id,
        rec.status,
        rec.severity,
        rules,
      ]
        .filter(Boolean)
        .join(" ")
        .toLowerCase();
      return haystack.indexOf(query) !== -1;
    });

    const dir = state.sortDir === "asc" ? 1 : -1;
    const key = state.sortKey;
    return filtered.slice().sort(function (a, b) {
      let va = a[key];
      let vb = b[key];
      if (key === "risk_score") {
        return (Number(va || 0) - Number(vb || 0)) * dir;
      }
      va = String(va ?? "").toLowerCase();
      vb = String(vb ?? "").toLowerCase();
      if (va < vb) return -1 * dir;
      if (va > vb) return 1 * dir;
      return 0;
    });
  }

  function renderRecordsTable() {
    if (!state.lastResponse) {
      recordsCountBadge.textContent = "0";
      recordsTbody.innerHTML = '<tr><td colspan="7" class="empty-cell">No records analyzed yet.</td></tr>';
      return;
    }

    const visible = getFilteredAndSortedRecords();
    recordsCountBadge.textContent =
      visible.length === state.records.length
        ? String(state.records.length)
        : visible.length + " / " + state.records.length;

    if (visible.length === 0) {
      recordsTbody.innerHTML =
        '<tr><td colspan="7" class="empty-cell">No login records match the current search or filter.</td></tr>';
      return;
    }

    recordsTbody.innerHTML = visible
      .map(function (rec) {
        const sev = escapeHtml(rec.severity || "none");
        const score = Number(rec.risk_score || 0);
        const loc = [rec.city, rec.country].filter(Boolean).join(", ");
        const sigCount = (rec.signals || []).length;
        const mfaLabel =
          rec.mfa_used === true ? "MFA" : rec.mfa_used === false ? "No MFA" : "MFA n/a";
        const isHighlighted = state.highlightedRecordId === rec.record_id;
        const rowClasses = [
          "record-row",
          rec.is_suspicious ? "row-suspicious" : "",
          isHighlighted ? "row-highlight" : "",
        ]
          .filter(Boolean)
          .join(" ");

        return (
          '<tr class="' +
          rowClasses +
          '" data-record-id="' +
          escapeHtml(rec.record_id) +
          '">' +
          '<td class="cell-mono">' +
          escapeHtml(rec.record_id) +
          "</td>" +
          '<td class="cell-user">' +
          escapeHtml(rec.username) +
          "</td>" +
          '<td class="cell-mono">' +
          escapeHtml(formatTimestamp(rec.timestamp)) +
          "</td>" +
          '<td><div class="cell-source">' +
          '<span class="cell-ip">' +
          escapeHtml(rec.ip_address) +
          "</span>" +
          '<span class="cell-loc">' +
          escapeHtml(loc || "Unknown location") +
          (rec.asn ? " &bull; " + escapeHtml(rec.asn) : "") +
          "</span>" +
          "</div></td>" +
          '<td><div class="auth-cell">' +
          '<span class="auth-chip ' +
          (rec.status === "success" ? "auth-chip-ok" : "auth-chip-fail") +
          '">' +
          escapeHtml(rec.status) +
          "</span>" +
          '<span class="mfa-tag">' +
          escapeHtml(mfaLabel) +
          "</span>" +
          "</div></td>" +
          '<td><div class="risk-cell">' +
          '<div class="risk-bar-track"><div class="risk-bar-fill fill-' +
          sev +
          '" style="width:' +
          score +
          '%"></div></div>' +
          '<span class="risk-score-num">' +
          score +
          "</span>" +
          severityBadgeHtml(sev) +
          "</div></td>" +
          '<td><div class="signals-cell">' +
          '<span class="sig-count-pill">' +
          sigCount +
          "</span>" +
          '<button type="button" class="btn btn-secondary btn-sm" data-inspect-id="' +
          escapeHtml(rec.record_id) +
          '">Inspect</button>' +
          "</div></td>" +
          "</tr>"
        );
      })
      .join("");
  }

  function renderResults(data) {
    state.lastResponse = data;
    state.records = data.records || [];
    const summary = data.summary || {};

    const total = Number(summary.total_records ?? 0);
    const suspicious = Number(summary.suspicious_records ?? 0);
    const benign = Number(summary.benign_records ?? 0);
    const highest = Number(summary.highest_risk_score ?? 0);
    const rate = Math.round((summary.suspicious_rate || 0) * 100);

    kpiTotal.textContent = String(total);
    kpiSuspicious.textContent = String(suspicious);
    kpiBenign.textContent = String(benign);
    kpiHighest.textContent = highest + "/100";
    kpiRate.textContent = rate + "%";

    kpiSuspiciousCard.classList.toggle("kpi-alert", suspicious > 0);
    kpiSuspiciousCard.classList.toggle("kpi-clear", suspicious === 0 && total > 0);

    if (resultsMetaNote) {
      const usersCount = (summary.affected_users || []).length;
      const ipsCount = (summary.flagged_ips || []).length;
      resultsMetaNote.textContent =
        usersCount > 0 || ipsCount > 0
          ? usersCount + " flagged user(s) · " + ipsCount + " flagged IP(s)"
          : total + " evaluated · 0 flagged";
    }

    renderSeverityDistribution(summary);
    renderFindings(data.findings || []);
    renderRecordsTable();
  }

  function openRecordDrawer(recordId, triggerEl, scrollToTableRow) {
    const record = state.records.find(function (r) {
      return r.record_id === recordId;
    });
    if (!record) return;

    if (scrollToTableRow) {
      state.highlightedRecordId = recordId;
      const visibleBefore = getFilteredAndSortedRecords().some(function (r) {
        return r.record_id === recordId;
      });
      if (!visibleBefore) {
        state.filterMode = "all";
        state.searchQuery = "";
        recordsSearch.value = "";
        filterPills.forEach(function (pill) {
          const isAll = pill.dataset.filter === "all";
          pill.classList.toggle("active", isAll);
          pill.setAttribute("aria-pressed", isAll ? "true" : "false");
        });
      }
      renderRecordsTable();
      const targetRow = recordsTbody.querySelector('tr[data-record-id="' + CSS.escape(recordId) + '"]');
      if (targetRow) {
        targetRow.scrollIntoView({ behavior: "smooth", block: "nearest" });
      }
    }

    state.lastFocusedBeforeDrawer = triggerEl || document.activeElement;
    drawerTitle.textContent = record.record_id + " — " + record.username;

    const loc = [record.city, record.country].filter(Boolean).join(", ") || "Unknown";
    const mfaText =
      record.mfa_used === true ? "Yes (verified)" : record.mfa_used === false ? "No" : "Not reported";
    const signals = record.signals || [];
    const reasons = record.reasons || [];

    const reasonsHtml =
      reasons.length > 0
        ? '<ul class="finding-reasons">' +
          reasons
            .map(function (r) {
              return "<li>" + escapeHtml(r) + "</li>";
            })
            .join("") +
          "</ul>"
        : '<p class="pane-hint">No risk reasons recorded for this login event.</p>';

    const signalsHtml =
      signals.length > 0
        ? signals
            .map(function (sig) {
              const evJson = JSON.stringify(sig.evidence || {}, null, 2);
              return (
                '<article class="signal-card">' +
                '<div class="signal-card-top">' +
                "<div><code>" +
                escapeHtml(sig.rule_id) +
                "</code> <strong>" +
                escapeHtml(sig.name) +
                "</strong></div>" +
                '<div style="display:flex;align-items:center;gap:8px">' +
                '<span class="signal-weight">+' +
                Number(sig.weight || 0) +
                " pts</span>" +
                severityBadgeHtml(sig.severity) +
                "</div>" +
                "</div>" +
                '<div style="font-size:0.8125rem;color:var(--text-secondary)">' +
                escapeHtml(sig.description) +
                "</div>" +
                '<pre class="evidence-pre">' +
                escapeHtml(evJson) +
                "</pre>" +
                "</article>"
              );
            })
            .join("")
        : '<div class="empty-state">No anomaly signals triggered for this login event.</div>';

    drawerBody.innerHTML =
      '<section class="drawer-summary-card">' +
      '<div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap">' +
      severityBadgeHtml(record.severity) +
      '<span class="risk-score-label">Risk ' +
      Number(record.risk_score || 0) +
      "/100</span>" +
      "</div>" +
      '<div class="drawer-kv-grid">' +
      '<div class="kv-item"><span class="kv-label">Username</span><span class="kv-val">' +
      escapeHtml(record.username) +
      "</span></div>" +
      '<div class="kv-item"><span class="kv-label">Timestamp (UTC)</span><span class="kv-val mono">' +
      escapeHtml(formatTimestamp(record.timestamp)) +
      "</span></div>" +
      '<div class="kv-item"><span class="kv-label">IP Address</span><span class="kv-val mono">' +
      escapeHtml(record.ip_address) +
      "</span></div>" +
      '<div class="kv-item"><span class="kv-label">Location</span><span class="kv-val">' +
      escapeHtml(loc) +
      "</span></div>" +
      '<div class="kv-item"><span class="kv-label">ASN</span><span class="kv-val mono">' +
      escapeHtml(record.asn || "Not reported") +
      "</span></div>" +
      '<div class="kv-item"><span class="kv-label">Device ID</span><span class="kv-val mono">' +
      escapeHtml(record.device_id || "Not reported") +
      "</span></div>" +
      '<div class="kv-item"><span class="kv-label">Auth Status</span><span class="kv-val mono">' +
      escapeHtml(record.status) +
      "</span></div>" +
      '<div class="kv-item"><span class="kv-label">MFA Used</span><span class="kv-val">' +
      escapeHtml(mfaText) +
      "</span></div>" +
      "</div>" +
      "</section>" +
      '<section><h3 style="margin-bottom:8px">Risk Summary Reasons</h3>' +
      reasonsHtml +
      "</section>" +
      '<section style="display:flex;flex-direction:column;gap:8px"><h3>Triggered Signals (' +
      signals.length +
      ")</h3>" +
      signalsHtml +
      "</section>";

    drawerBackdrop.classList.remove("hidden");
    detailDrawer.classList.remove("hidden");
    document.body.classList.add("drawer-open");
    window.requestAnimationFrame(function () {
      drawerClose.focus();
    });
  }

  function closeRecordDrawer() {
    if (detailDrawer.classList.contains("hidden")) return;
    drawerBackdrop.classList.add("hidden");
    detailDrawer.classList.add("hidden");
    document.body.classList.remove("drawer-open");
    if (
      state.lastFocusedBeforeDrawer &&
      typeof state.lastFocusedBeforeDrawer.focus === "function"
    ) {
      state.lastFocusedBeforeDrawer.focus();
    }
    state.lastFocusedBeforeDrawer = null;
  }

  async function runAnalysis() {
    clearError();
    let payload;
    try {
      payload = JSON.parse(jsonInput.value);
    } catch (err) {
      showError("Invalid JSON syntax in editor: " + err.message, []);
      return;
    }

    if (state.analyzeController) {
      state.analyzeController.abort();
    }
    const controller = new AbortController();
    state.analyzeController = controller;
    const seq = ++state.requestSeq;

    state.isAnalyzing = true;
    btnAnalyze.disabled = true;
    btnAnalyzeLabel.textContent = "Analyzing...";
    renderLoadingSkeletons();

    try {
      const resp = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
        signal: controller.signal,
      });
      const data = await resp.json();
      if (seq !== state.requestSeq) return;

      if (!resp.ok) {
        const err = data.error || {};
        showError(err.message || "Analysis request failed", err.details || []);
        if (state.lastResponse) {
          renderResults(state.lastResponse);
        } else {
          findingsContainer.innerHTML =
            '<div class="empty-state"><div class="empty-state-title">Validation failed</div><p>Fix the errors above and run analysis again.</p></div>';
          recordsTbody.innerHTML =
            '<tr><td colspan="7" class="empty-cell">No analyzed records due to validation error.</td></tr>';
        }
        return;
      }

      renderResults(data);
    } catch (err) {
      if (err && err.name === "AbortError") return;
      if (seq !== state.requestSeq) return;
      showError("Network or server error: " + err.message, []);
    } finally {
      if (seq === state.requestSeq) {
        state.isAnalyzing = false;
        btnAnalyze.disabled = false;
        btnAnalyzeLabel.textContent = "Analyze Login Activity";
      }
    }
  }

  // Event bindings
  viewTabs.forEach(function (tab) {
    tab.addEventListener("click", function () {
      setView(tab.dataset.view);
    });
  });

  composerTabs.forEach(function (tab) {
    tab.addEventListener("click", function () {
      setComposerMode(tab.dataset.mode);
    });
  });

  apiTabs.forEach(function (tab) {
    tab.addEventListener("click", function () {
      setApiSubTab(tab.dataset.apisub);
    });
  });

  jsonInput.addEventListener("input", function () {
    clearActivePreset();
    updateRecordCountPill();
  });

  btnAnalyze.addEventListener("click", runAnalysis);

  btnFormat.addEventListener("click", function () {
    clearError();
    try {
      const parsed = JSON.parse(jsonInput.value);
      jsonInput.value = JSON.stringify(parsed, null, 2);
      updateRecordCountPill();
      showToast("JSON formatted");
    } catch (err) {
      showError("Cannot format invalid JSON: " + err.message, []);
    }
  });

  btnClear.addEventListener("click", function () {
    clearError();
    clearActivePreset();
    jsonInput.value = JSON.stringify({ records: [] }, null, 2);
    updateRecordCountPill();
    jsonInput.focus();
  });

  eventBuilder.addEventListener("submit", function (evt) {
    evt.preventDefault();
    clearError();
    let payload;
    try {
      payload = jsonInput.value.trim() ? JSON.parse(jsonInput.value) : { records: [] };
    } catch (err) {
      showError("Fix existing JSON syntax before appending an event: " + err.message, []);
      return;
    }
    if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
      payload = { records: [] };
    }
    if (!Array.isArray(payload.records)) {
      payload.records = [];
    }

    const newRec = {
      username: document.getElementById("ev-username").value.trim(),
      timestamp: document.getElementById("ev-timestamp").value.trim(),
      ip_address: document.getElementById("ev-ip").value.trim(),
      status: document.getElementById("ev-status").value,
    };
    const country = document.getElementById("ev-country").value.trim();
    const city = document.getElementById("ev-city").value.trim();
    const asn = document.getElementById("ev-asn").value.trim();
    const device = document.getElementById("ev-device").value.trim();
    const ua = document.getElementById("ev-ua").value.trim();
    const mfa = document.getElementById("ev-mfa").value;

    if (country) newRec.country = country;
    if (city) newRec.city = city;
    if (asn) newRec.asn = asn;
    if (device) newRec.device_id = device;
    if (ua) newRec.user_agent = ua;
    if (mfa === "true") newRec.mfa_used = true;
    if (mfa === "false") newRec.mfa_used = false;

    payload.records.push(newRec);
    jsonInput.value = JSON.stringify(payload, null, 2);
    clearActivePreset();
    updateRecordCountPill();
    builderFeedback.textContent = "Appended event #" + payload.records.length + " for " + (newRec.username || "user");
    showToast("Event appended to JSON payload");
  });

  recordsSearch.addEventListener("input", function () {
    state.searchQuery = recordsSearch.value;
    renderRecordsTable();
  });

  filterPills.forEach(function (pill) {
    pill.addEventListener("click", function () {
      state.filterMode = pill.dataset.filter;
      filterPills.forEach(function (p) {
        const active = p === pill;
        p.classList.toggle("active", active);
        p.setAttribute("aria-pressed", active ? "true" : "false");
      });
      renderRecordsTable();
    });
  });

  sortButtons.forEach(function (btn) {
    btn.addEventListener("click", function () {
      const key = btn.dataset.sort;
      if (state.sortKey === key) {
        state.sortDir = state.sortDir === "asc" ? "desc" : "asc";
      } else {
        state.sortKey = key;
        state.sortDir = key === "risk_score" ? "desc" : "asc";
      }
      sortButtons.forEach(function (b) {
        b.classList.toggle("active-sort", b === btn);
      });
      renderRecordsTable();
    });
  });

  findingsContainer.addEventListener("click", function (evt) {
    const btn = evt.target.closest("[data-inspect-id]");
    if (!btn) return;
    openRecordDrawer(btn.dataset.inspectId, btn, true);
  });

  recordsTbody.addEventListener("click", function (evt) {
    const inspectBtn = evt.target.closest("[data-inspect-id]");
    if (inspectBtn) {
      openRecordDrawer(inspectBtn.dataset.inspectId, inspectBtn, false);
      return;
    }
    const row = evt.target.closest("tr[data-record-id]");
    if (row) {
      const btn = row.querySelector("[data-inspect-id]");
      openRecordDrawer(row.dataset.recordId, btn || row, false);
    }
  });

  drawerClose.addEventListener("click", closeRecordDrawer);
  drawerBackdrop.addEventListener("click", closeRecordDrawer);
  document.addEventListener("keydown", function (evt) {
    if (evt.key === "Escape" && !detailDrawer.classList.contains("hidden")) {
      closeRecordDrawer();
    }
  });

  if (typeof ResizeObserver === "function") {
    const ro = new ResizeObserver(function () {
      refreshAllIndicators();
    });
    document.querySelectorAll(".segmented-tabs").forEach(function (el) {
      ro.observe(el);
    });
  }
  window.addEventListener("resize", refreshAllIndicators);

  // Initialize
  refreshAllIndicators();
  checkHealth();
  loadPresets();
  loadSchema();
})();
