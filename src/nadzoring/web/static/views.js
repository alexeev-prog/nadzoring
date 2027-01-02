"use strict";

function groupMeta(group) {
  return (state.groups || []).find((item) => item.name === group) || {};
}

function groupIcon(group) {
  const meta = groupMeta(group);
  if (meta.icon) return meta.icon;
  const map = {
    dns: "layers",
    "network-base": "activity",
    security: "shield",
    infosec: "shield",
    crypto: "graph",
    pentest: "activity",
    networking: "network",
    arp: "command",
    block: "server",
    monitor: "activity",
    http: "terminal",
    history: "history",
    asn: "layers",
    isitup: "activity",
    config: "server",
    trace: "activity",
    core: "layers",
    completion: "command",
    thirdparty: "tool",
    pipeline: "pipeline",
    mcp: "graph",
    general: "command",
  };
  return map[group] || "command";
}

function statCard(iconName, tone, value, label) {
  return `<div class="card stat"><div class="stat-icon ${tone}">${icon(iconName)}</div><div><div class="stat-value">${esc(value)}</div><div class="stat-label">${esc(label)}</div></div></div>`;
}

function recentRunsTable(runs) {
  return `<div class="table-wrap"><table><thead><tr><th>Command</th><th>Status</th><th class="num">Duration</th><th>When</th></tr></thead><tbody>${runs
    .map((run) => `<tr><td><a href="#console?cmd=${encodeURIComponent(run.command)}">${esc(run.command)}</a></td><td>${statusBadge(run.ok, run.exit_code)}</td><td class="num">${fmtMs(run.duration_ms)}</td><td class="faint">${fmtDate(run.timestamp)}</td></tr>`)
    .join("")}</tbody></table></div>`;
}

function summaryTable(rows) {
  return `<div class="table-wrap"><table><thead><tr><th>Kind</th><th>Target</th><th class="num">Samples</th><th class="num">Success</th><th class="num">p95</th></tr></thead><tbody>${rows
    .map((row) => `<tr><td>${badge("muted", row.kind)}</td><td class="mono">${esc(row.target)}</td><td class="num">${row.samples}</td><td class="num">${row.success_pct ?? 0}%</td><td class="num">${fmtMs(row.p95_ms)}</td></tr>`)
    .join("")}</tbody></table></div>`;
}

function historyRecordsTable(rows) {
  return `<div class="table-wrap"><table class="history-table"><thead><tr><th>Timestamp</th><th>Kind</th><th>Target</th><th>Status</th><th class="num">Latency</th></tr></thead><tbody>${rows
    .slice()
    .reverse()
    .map((row) => {
      const status = String(row.status || "unknown");
      const tone = ["ok", "up"].includes(status) ? "ok" : status === "degraded" ? "warn" : "err";
      const search = esc(JSON.stringify(row).toLowerCase());
      return `<tr data-history-row data-search="${search}"><td class="faint">${fmtDate(row.timestamp)}</td><td>${badge("muted", row.kind || "—")}</td><td class="mono">${esc(row.target || "—")}</td><td>${badge(tone, status)}</td><td class="num">${fmtMs(row.latency_ms)}</td></tr>`;
    })
    .join("")}</tbody></table></div>`;
}

function chartCard(title, iconName, body, extra = "") {
  return `<section class="card chart-card"><div class="card-head"><h2>${icon(iconName)} ${esc(title)}</h2>${extra}</div><div class="card-body">${body}</div></section>`;
}

function renderDashboard() {
  setTitle("Dashboard");
  const overview = state.overview;
  if (!overview) {
    $("#view").innerHTML = `<div class="empty"><span class="spinner"></span> Loading dashboard…</div>`;
    return;
  }
  const runs = overview.runs || { recent: [], series: [], success_pct: 0 };
  const history = overview.history || { summary: [], series: [], status_counts: {} };
  const summary = history.summary || [];
  const statusTotal = Object.values(history.status_counts || {}).reduce((sum, value) => sum + Number(value || 0), 0);
  $("#view").innerHTML = `
    <div class="page-head">
      <div><h1>Overview</h1><p>Local command catalog, monitoring charts, recent runs, generated reports and activity.</p></div>
      <div class="page-actions">
        <button class="btn" id="dash-new-report">${icon("report")} New report</button>
        <button class="btn btn-primary" id="dash-open-console">${icon("terminal")} Open console</button>
      </div>
    </div>
    <div class="stats">
      ${statCard("terminal", "", overview.commands, "commands available")}
      ${statCard("layers", "", overview.groups, "command groups")}
      ${statCard("pipeline", "", overview.pipelines, "pipelines")}
      ${statCard("report", "", overview.reports || 0, "reports")}
      ${statCard("activity", runs.success_pct >= 90 ? "ok" : "", `${runs.success_pct ?? 0}%`, "recent success rate")}
      ${statCard("logs", "", overview.logs || 0, "activity events")}
    </div>
    <div class="charts-grid">
      ${chartCard("Latency trend", "chart", lineChart(history.series), `<span class="faint">${(history.series || []).length} targets</span>`)}
      ${chartCard("Recent run duration", "activity", barChart(runs.series), `<span class="faint">${runs.recent.length} in session</span>`)}
    </div>
    <div class="grid-2">
      <section class="card">
        <div class="card-head"><h2>${icon("clock")} Recent runs</h2><span class="faint">${runs.recent.length} most recent</span></div>
        <div class="card-body tight">${runs.recent.length ? recentRunsTable(runs.recent) : `<div class="empty">No commands have been run yet.<br><a href="#console">Open the console</a> to start.</div>`}</div>
      </section>
      <div class="stack">
        <section class="card">
          <div class="card-head"><h2>${icon("chart")} Observation status mix</h2><span class="faint">${statusTotal} samples</span></div>
          <div class="card-body">${statusBars(history.status_counts)}</div>
        </section>
        <section class="card">
          <div class="card-head"><h2>${icon("history")} History summary</h2><a class="faint" href="#history">View all</a></div>
          <div class="card-body tight">${summary.length ? summaryTable(summary.slice(0, 6)) : `<div class="empty">No monitoring observations yet.<br><span class="faint">Run a monitor in the Monitoring view or open History filters.</span></div>`}</div>
        </section>
      </div>
    </div>
    <section class="card" style="margin-top:14px">
      <div class="card-head"><h2>${icon("command")} Command groups</h2><span class="faint">${overview.commands} commands</span></div>
      <div class="card-body"><div class="grid-groups">${state.groups
        .map((group) => `<a class="group-card" href="#console?group=${encodeURIComponent(group.name)}" title="${esc(group.description || "")}">${icon(groupIcon(group.name))}<span><strong>${esc(group.name)}</strong><span>${group.count} commands</span>${group.description ? `<span class="group-desc">${esc(group.description)}</span>` : ""}</span></a>`)
        .join("")}</div></div>
    </section>`;
  $("#dash-open-console")?.addEventListener("click", () => navigate("#console"));
  $("#dash-new-report")?.addEventListener("click", () => openReportModal());
}

function consoleHistoryEntries() {
  return Array.isArray(state.uiState?.consoleHistory) ? state.uiState.consoleHistory : [];
}

function commandPickerRows(commands) {
  const mode = state.uiState?.consoleMode || "all";
  const query = state.pickerFilter.trim().toLowerCase();
  if (mode === "recent") {
    const rows = consoleHistoryEntries()
      .map((entry, index) => ({ entry, index }))
      .filter(({ entry }) => state.byId.has(entry.command))
      .filter(({ entry }) => !state.pickerGroup || state.byId.get(entry.command).group === state.pickerGroup)
      .filter(({ entry }) => {
        if (!query) return true;
        const command = state.byId.get(entry.command);
        return `${entry.command} ${command?.help || ""}`.toLowerCase().includes(query);
      })
      .slice(0, 40);
    if (!rows.length) {
      return `<div class="empty small-empty">${query || state.pickerGroup ? t("console.noMatches") : t("console.emptyRecent")}</div>`;
    }
    return rows.map(({ entry, index }) => {
      const command = state.byId.get(entry.command);
      const active = entry.command === state.selectedCommandId ? "active" : "";
      return `<button class="picker-item recent-item ${active}" data-command="${esc(entry.command)}" data-history-index="${index}" title="${esc(command?.help || entry.command)}"><span class="picker-name"><strong>${esc(entry.command)}</strong><small>${esc(fmtDate(entry.at))} · ${esc(command?.name || "")}</small></span><span class="picker-trailing">${icon("history", "icon-sm")}</span></button>`;
    }).join("");
  }
  const filtered = commands.filter((command) => {
    if (mode === "favorites" && !isFavoriteCommand(command.id)) return false;
    if (state.pickerGroup && command.group !== state.pickerGroup) return false;
    if (!query) return true;
    return `${command.id} ${command.help}`.toLowerCase().includes(query);
  });
  if (!filtered.length) {
    return `<div class="empty small-empty">${mode === "favorites" && !query && !state.pickerGroup ? t("console.emptyFavorites") : t("console.noMatches")}</div>`;
  }
  let currentGroup = null;
  const html = [];
  for (const command of filtered) {
    if (command.group !== currentGroup) {
      currentGroup = command.group;
      const meta = groupMeta(currentGroup);
      html.push(`<div class="picker-group" title="${esc(meta.description || "")}">${esc(currentGroup)}${meta.description ? `<small>${esc(meta.description)}</small>` : ""}</div>`);
    }
    const favorite = isFavoriteCommand(command.id);
    const active = command.id === state.selectedCommandId;
    html.push(`<button class="picker-item ${active ? "active" : ""}" data-command="${esc(command.id)}" aria-current="${active ? "true" : "false"}" title="${esc(command.short_help || command.help)}"><span class="picker-name">${esc(command.name)}</span><span class="picker-trailing">${favorite ? `<span class="fav-mark">${icon("star", "icon-sm")}</span>` : ""}${command.long_running ? '<span class="tag">loop</span>' : ""}</span></button>`);
  }
  return html.join("");
}

function commandHelpDetails(command) {
  const params = command.params.filter((param) => !param.hidden);
  const rows = params.map((param) => {
    const defaultText = param.default === null || param.default === undefined ? "—" : Array.isArray(param.default) ? JSON.stringify(param.default) : String(param.default);
    return `<tr><td><code>${esc(paramLabelText(param))}</code></td><td>${esc(paramTypeLabel(param))}</td><td>${param.required ? "yes" : "no"}</td><td><code>${esc(defaultText)}</code></td><td>${esc(param.help || "")}</td></tr>`;
  }).join("");
  return `<details class="help-details"><summary>${icon("help")} Help & parameter reference</summary><div class="help-body"><p>${esc(command.help || command.short_help || "No description.")}</p>${rows ? `<div class="table-wrap"><table class="help-table"><thead><tr><th>Parameter</th><th>Type</th><th>Required</th><th>Default</th><th>Description</th></tr></thead><tbody>${rows}</tbody></table></div>` : ""}</div></details>`;
}

function commandBadges(command) {
  return [
    command.long_running ? badge("warn", "loop · clamped in web") : "",
    command.monitoring ? badge("info", "monitoring") : "",
    command.supports_reports ? badge("accent", "reports") : "",
    command.dangerous ? badge("err", "changes installation") : "",
    badge("muted", `${command.params.filter((param) => !param.hidden).length} fields`),
  ].filter(Boolean).join(" ");
}

function consoleMainHtml(selected) {
  if (!selected) {
    return `<div class="empty console-empty">${icon("terminal")}<p>${t("console.selectPrompt")}</p><p class="faint">Forms are built from Click metadata; no command list is hard-coded in the UI.</p></div>`;
  }
  const favorite = isFavoriteCommand(selected.id);
  const draft = state.consoleDraftValues && typeof state.consoleDraftValues === "object" ? state.consoleDraftValues : {};
  return `
    <div class="card-head command-head">
      <h2>${icon("terminal")} <span class="mono">${esc(selected.id)}</span>
        <button class="icon-btn favorite-btn ${favorite ? "active" : ""}" id="toggle-favorite" type="button" aria-pressed="${favorite}" title="${esc(t("console.favorite"))}" aria-label="${esc(t("console.favorite"))}">${icon("star")}</button>
      </h2>
      <div class="command-head-meta">${commandBadges(selected)}</div>
    </div>
    <div class="card-body">
      ${selected.help ? `<p class="param-help">${esc(selected.help.split("\n")[0])}</p>` : ""}
      ${commandHelpDetails(selected)}
      ${commandForm(selected, { prefix: "", resultId: "console-result", result: state.result, values: draft })}
    </div>`;
}

function bindConsoleForm(selected) {
  if (!selected) return;
  const form = $("#command-form");
  const resultRoot = $("#console-result");
  bindCommandForm({
    form,
    command: selected,
    prefix: "",
    resultRoot,
    getResult: () => state.result,
    setResult: (result) => { state.result = result; },
  });
  $("#toggle-favorite")?.addEventListener("click", () => {
    toggleFavoriteCommand(selected.id);
    updateConsoleSelection();
    refreshConsolePicker();
    updatePickerTabs();
  });
}

function updateConsoleSelection() {
  const selected = state.byId.get(state.selectedCommandId);
  $$(".picker-item").forEach((item) => {
    const active = item.dataset.command === state.selectedCommandId;
    item.classList.toggle("active", active);
    item.setAttribute("aria-current", active ? "true" : "false");
  });
  const main = $("#console-main");
  if (main) main.innerHTML = consoleMainHtml(selected);
  state.consoleDraftValues = null;
  bindConsoleForm(selected);
}

function refreshConsolePicker() {
  const list = $("#picker-list");
  if (!list) return;
  const scrollTop = list.scrollTop;
  list.innerHTML = commandPickerRows(state.commands);
  list.scrollTop = scrollTop;
}

function updatePickerTabs() {
  const mode = state.uiState?.consoleMode || "all";
  for (const button of $$("[data-picker-mode]")) {
    const active = button.dataset.pickerMode === mode;
    button.classList.toggle("active", active);
    button.setAttribute("aria-selected", active ? "true" : "false");
  }
}

function focusPickerRelative(current, direction) {
  const items = $$(".picker-item", $("#picker-list"));
  if (!items.length) return;
  const currentIndex = current ? items.indexOf(current) : -1;
  let next = currentIndex + direction;
  if (currentIndex < 0) next = direction > 0 ? 0 : items.length - 1;
  if (direction === "first") next = 0;
  if (direction === "last") next = items.length - 1;
  next = Math.max(0, Math.min(items.length - 1, next));
  items[next]?.focus();
}

function savedResultRowsHtml() {
  const results = Array.isArray(state.savedResults) ? state.savedResults : [];
  if (!results.length) return `<div class="empty">${esc(t("results.savedEmpty"))}</div>`;
  return `<div class="saved-result-list">${results.map((item) => `
    <div class="saved-result-row ${state.savedResultDetail?.id === item.id ? "active" : ""}">
      <button class="saved-result-open" type="button" data-open-result="${esc(item.id)}">
        ${statusBadge(Boolean(item.ok), item.exit_code)}
        <span class="saved-result-command mono">${esc(item.command)}</span>
        <span class="faint">${esc(fmtDate(item.timestamp))}</span>
        ${badge("muted", fmtMs(item.duration_ms))}
        ${badge("ok", fmtBytes(item.size))}
      </button>
      <button class="icon-btn" type="button" data-delete-result="${esc(item.id)}" title="${esc(t("results.delete"))}" aria-label="${esc(t("results.delete"))}">${icon("trash")}</button>
    </div>`).join("")}</div>`;
}

function savedResultDetailHtml() {
  const detail = state.savedResultDetail;
  if (!detail) return `<div class="empty">${esc(t("results.selectPrompt"))}</div>`;
  return `
    <div class="saved-result-detail-head">
      ${badge("ok", t("results.encryptedBadge"))}
      <span class="faint">${esc(fmtDateLong(detail.timestamp))}</span>
      <button class="icon-btn" type="button" id="close-saved-result-detail" title="${esc(t("results.close"))}" aria-label="${esc(t("results.close"))}">${icon("x")}</button>
    </div>
    <div id="saved-result-detail-root" class="result-root">${resultHtml(detail)}</div>`;
}

async function refreshSavedResults() {
  try {
    const params = new URLSearchParams({ limit: "50" });
    if (state.savedResultCommand) params.set("command", state.savedResultCommand);
    const data = await api(`/api/results?${params.toString()}`);
    state.savedResults = Array.isArray(data.results) ? data.results : [];
    state.savedResultCommands = Array.isArray(data.commands) ? data.commands : [];
  } catch (error) {
    state.savedResults = [];
    toast(error.message, "err");
  }
  const body = $("#saved-results-body");
  if (body) body.innerHTML = savedResultsHtml();
  bindSavedResultDetailRoot();
  return state.savedResults;
}

function savedResultsHtml() {
  return `
    <div class="saved-results-grid">
      <div class="saved-results-list-wrap">
        <div class="saved-results-head">
          <span class="faint">${esc(t("results.savedHint"))}</span>
          <div class="saved-results-actions">
            <select data-result-command-filter aria-label="${esc(t("results.commandFilter"))}">
              <option value="">${esc(t("results.allCommands"))}</option>
              ${(state.savedResultCommands || []).map((item) => `<option value="${esc(item.command)}" ${state.savedResultCommand === item.command ? "selected" : ""}>${esc(item.command)} (${item.count})</option>`).join("")}
            </select>
            <button class="btn btn-sm" type="button" data-refresh-results>${icon("refresh")} <span>${esc(t("results.refresh"))}</span></button>
          </div>
        </div>
        ${savedResultRowsHtml()}
      </div>
      <div class="saved-results-detail-wrap">${savedResultDetailHtml()}</div>
    </div>`;
}

function bindSavedResultDetailRoot() {
  const root = $("#saved-result-detail-root");
  if (!root) return;
  bindResultRoot(
    root,
    () => state.savedResultDetail,
    (result) => {
      const target = state.byId.get(result.command);
      if (target && target.supports_reports) openReportModal({ commandId: result.command, values: result.values || {} });
      else toast("This command cannot generate reports", "err");
    },
  );
}

function bindSavedResults() {
  const body = $("#saved-results-body");
  if (!body) return;
  bindSavedResultDetailRoot();
  if (body.dataset.savedBound) return;
  body.dataset.savedBound = "1";
  body.addEventListener("click", async (event) => {
    if (event.target.closest("[data-refresh-results]")) {
      await refreshSavedResults();
      return;
    }
    const commandFilter = event.target.closest("[data-result-command-filter]");
    if (commandFilter) return;
    const open = event.target.closest("[data-open-result]");
    if (open) {
      try {
        const detail = await api(`/api/results/${encodeURIComponent(open.dataset.openResult)}`);
        state.savedResultDetail = detail;
        body.innerHTML = savedResultsHtml();
        bindSavedResultDetailRoot();
      } catch (error) {
        toast(error.message, "err");
      }
      return;
    }
    const remove = event.target.closest("[data-delete-result]");
    if (remove) {
      if (!confirmDestructive(t("results.deleteConfirm"))) return;
      try {
        await api(`/api/results/${encodeURIComponent(remove.dataset.deleteResult)}`, { method: "DELETE" });
        if (state.savedResultDetail?.id === remove.dataset.deleteResult) state.savedResultDetail = null;
        toast(t("results.deleted"), "ok");
        await refreshSavedResults();
        body.innerHTML = savedResultsHtml();
        bindSavedResultDetailRoot();
      } catch (error) {
        toast(error.message, "err");
      }
      return;
    }
    if (event.target.closest("#close-saved-result-detail")) {
      state.savedResultDetail = null;
      body.innerHTML = savedResultsHtml();
      bindSavedResultDetailRoot();
    }
  });
  body.addEventListener("change", async (event) => {
    const select = event.target.closest("[data-result-command-filter]");
    if (!select) return;
    state.savedResultCommand = select.value;
    await refreshSavedResults();
  });
}

function consoleEncryptionEnabled() {
  return Boolean(state.preferences?.encrypt_results);
}

function consoleEncryptSwitchHtml() {
  const checked = consoleEncryptionEnabled();
  return `<label class="switch console-encrypt-switch" for="console-encrypt-result" title="${esc(t("console.encryptHint"))}">
    <input id="console-encrypt-result" type="checkbox" data-run-encrypt ${checked ? "checked" : ""}>
    <span class="switch-track"></span>
    <span class="switch-label">${icon("shield")}<span>${esc(t("console.encryptResult"))}</span></span>
  </label>`;
}

async function updateConsoleEncryption(enabled, checkbox) {
  const previous = consoleEncryptionEnabled();
  state.preferences = { ...(state.preferences || {}), encrypt_results: enabled };
  try {
    const data = await api("/api/settings", { method: "PUT", body: JSON.stringify({ encrypt_results: enabled }) });
    if (data.defaults) state.preferencesDefaults = data.defaults;
    if (data.preferences) state.preferences = { ...state.preferences, ...data.preferences };
    toast(t(enabled ? "console.encryptionOn" : "console.encryptionOff"), "ok");
  } catch (error) {
    state.preferences = { ...(state.preferences || {}), encrypt_results: previous };
    if (checkbox) checkbox.checked = previous;
    toast(error.message, "err");
  }
}

function renderConsole() {
  const route = parseRoute();
  const queryCommand = route.params.get("cmd");
  const queryGroup = route.params.get("group");
  if (!state.consoleRestored) {
    state.consoleRestored = true;
    const saved = state.uiState || {};
    if (!state.pickerFilter) state.pickerFilter = saved.consoleSearch || "";
    if (!state.pickerGroup) state.pickerGroup = saved.consoleGroup || "";
    if (!state.selectedCommandId && saved.consoleCommand && state.byId.has(saved.consoleCommand)) {
      state.selectedCommandId = saved.consoleCommand;
    }
  }
  if (queryGroup) state.pickerGroup = queryGroup;
  if (queryCommand && state.byId.has(queryCommand)) {
    if (state.selectedCommandId !== queryCommand) {
      state.selectedCommandId = queryCommand;
      state.result = null;
    }
    persistUiState({ consoleCommand: queryCommand });
  }
  if (state.pickerGroup) persistUiState({ consoleGroup: state.pickerGroup });
  setTitle("Console");
  const selected = state.byId.get(state.selectedCommandId);
  const mode = state.uiState?.consoleMode || "all";
  const groupsOptions = [`<option value="">${esc(t("console.allGroups"))}</option>`, ...state.groups.map((group) => `<option value="${esc(group.name)}" ${state.pickerGroup === group.name ? "selected" : ""}>${esc(group.name)} (${group.count})</option>`)].join("");
  const favoriteCount = Array.isArray(state.uiState?.favorites) ? state.uiState.favorites.length : 0;
  const recentCount = consoleHistoryEntries().length;
  $("#view").innerHTML = `
    <div class="page-head">
      <div><h1>${t("console.title")}</h1><p>${t("console.subtitle")}</p></div>
      <div class="page-actions">
        ${consoleEncryptSwitchHtml()}
        ${state.pickerGroup ? `<button class="btn btn-ghost" id="clear-group">${icon("x")} ${esc(state.pickerGroup)}</button>` : ""}
      </div>
    </div>
    <div class="console">
      <aside class="card picker">
        <div class="search-box">${icon("search")}<input id="command-search" type="search" placeholder="${esc(t("console.search"))}" value="${esc(state.pickerFilter)}" autocomplete="off"></div>
        <div class="picker-tools"><select id="picker-group" aria-label="${esc(t("console.groupFilter"))}">${groupsOptions}</select>${mode === "recent" && recentCount ? `<button class="btn btn-sm btn-ghost picker-clear" id="clear-console-history" type="button" title="${esc(t("console.clearHistory"))}" aria-label="${esc(t("console.clearHistory"))}">${icon("trash")}</button>` : ""}</div>
        <div class="picker-tabs" role="tablist" aria-label="Command collections">
          <button class="picker-tab ${mode === "all" ? "active" : ""}" type="button" role="tab" aria-selected="${mode === "all"}" data-picker-mode="all">${t("console.all")}</button>
          <button class="picker-tab ${mode === "favorites" ? "active" : ""}" type="button" role="tab" aria-selected="${mode === "favorites"}" data-picker-mode="favorites">${t("console.favorites")} <span class="tab-count">${favoriteCount}</span></button>
          <button class="picker-tab ${mode === "recent" ? "active" : ""}" type="button" role="tab" aria-selected="${mode === "recent"}" data-picker-mode="recent">${t("console.recent")} <span class="tab-count">${recentCount}</span></button>
        </div>
        <div class="picker-list" id="picker-list">${commandPickerRows(state.commands)}</div>
      </aside>
      <div class="resize-handle console-resize" role="separator" aria-orientation="vertical" tabindex="0" aria-label="${esc(t("console.resize"))}" title="${esc(t("console.resize"))}"></div>
      <section class="card" id="console-main">${consoleMainHtml(selected)}</section>
    </div>
    <section class="card saved-results-card" id="saved-results">
      <div class="card-head"><h2>${icon("shield")} ${esc(t("results.savedTitle"))}</h2><span class="faint">${esc(t("results.encryptedBadge"))}</span></div>
      <div class="card-body" id="saved-results-body">${savedResultsHtml()}</div>
    </section>`;
  state.consoleDraftValues = null;
  $("#console-encrypt-result")?.addEventListener("change", (event) => {
    updateConsoleEncryption(Boolean(event.target.checked), event.target);
  });
  $("#command-search")?.addEventListener("input", (event) => {
    state.pickerFilter = event.target.value;
    persistUiState({ consoleSearch: state.pickerFilter });
    const list = $("#picker-list");
    if (list) {
      list.innerHTML = commandPickerRows(state.commands);
      list.scrollTop = 0;
    }
  });
  $("#command-search")?.addEventListener("keydown", (event) => {
    if (event.key === "ArrowDown") {
      event.preventDefault();
      focusPickerRelative(null, 1);
    } else if (event.key === "Enter") {
      event.preventDefault();
      const first = $("#picker-list .picker-item");
      if (first) first.click();
    }
  });
  $("#picker-group")?.addEventListener("change", (event) => {
    state.pickerGroup = event.target.value;
    persistUiState({ consoleGroup: state.pickerGroup });
    const list = $("#picker-list");
    if (list) {
      list.innerHTML = commandPickerRows(state.commands);
      list.scrollTop = 0;
    }
  });
  $(".picker-tabs")?.addEventListener("click", (event) => {
    const tab = event.target.closest("[data-picker-mode]");
    if (!tab) return;
    persistUiState({ consoleMode: tab.dataset.pickerMode });
    updatePickerTabs();
    refreshConsolePicker();
    const list = $("#picker-list");
    if (list) list.scrollTop = 0;
  });
  $("#clear-console-history")?.addEventListener("click", () => {
    if (!confirmDestructive(t("console.clearHistoryConfirm"))) return;
    persistUiState({ consoleHistory: [] });
    updatePickerTabs();
    refreshConsolePicker();
    $("#clear-console-history")?.remove();
    toast(t("console.historyCleared"), "ok");
  });
  $("#picker-list")?.addEventListener("click", (event) => {
    const button = event.target.closest("[data-command]");
    if (!button) return;
    const commandId = button.dataset.command;
    let draft = null;
    if (button.dataset.historyIndex !== undefined) {
      const entry = consoleHistoryEntries()[Number(button.dataset.historyIndex)];
      if (entry) draft = entry.values || {};
    }
    if (state.selectedCommandId === commandId && !draft) return;
    state.selectedCommandId = commandId;
    state.result = null;
    state.consoleDraftValues = draft;
    const params = new URLSearchParams();
    params.set("cmd", commandId);
    if (state.pickerGroup) params.set("group", state.pickerGroup);
    history.replaceState(null, "", `#console?${params.toString()}`);
    persistUiState({ consoleCommand: commandId });
    updateConsoleSelection();
  });
  $("#picker-list")?.addEventListener("keydown", (event) => {
    const current = event.target.closest(".picker-item");
    if (!current) return;
    if (event.key === "ArrowDown") {
      event.preventDefault();
      focusPickerRelative(current, 1);
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      focusPickerRelative(current, -1);
    } else if (event.key === "Home") {
      event.preventDefault();
      focusPickerRelative(current, "first");
    } else if (event.key === "End") {
      event.preventDefault();
      focusPickerRelative(current, "last");
    }
  });
  $("#clear-group")?.addEventListener("click", () => {
    state.pickerGroup = "";
    persistUiState({ consoleGroup: "" });
    navigate("#console");
  });
  bindConsoleForm(selected);
  bindSavedResults();
  refreshSavedResults();
  bindSplitResize({
    handle: $(".console-resize"),
    container: $(".console"),
    cssVar: "--console-picker-width",
    stateKey: "consoleWidth",
    min: 220,
    max: 520,
    fallback: 285,
  });
  if (state.focusConsoleSearch) {
    state.focusConsoleSearch = false;
    $("#command-search")?.focus();
  }
}

const MONITORABLE_FALLBACK = [
  "network-base http-ping",
  "network-base ping",
  "network-base latency-trend",
  "network-base bandwidth-test",
  "monitor http",
  "monitor tcp",
  "monitor cert",
];
const WIDGET_EXCLUDED_PARAMS = new Set([
  "cycles",
  "interval",
  "history_file",
  "log_file",
  "webhook_url",
  "no_history",
]);

function monitoringHistoryHours() {
  const hours = Number(state.preferences?.monitoring_history_hours || 24);
  return Number.isFinite(hours) && hours > 0 ? hours : 24;
}

function monitorableCommandIds() {
  const available = Array.isArray(state.monitoringAvailableCommands) && state.monitoringAvailableCommands.length
    ? state.monitoringAvailableCommands
    : MONITORABLE_FALLBACK;
  return available.filter((id) => state.byId.has(id));
}

function isMonitorableCommand(id) {
  return monitorableCommandIds().includes(id);
}

async function loadMonitorHistory() {
  state.monitorHistory = await api(`/api/history?hours=${monitoringHistoryHours()}`);
}

async function loadMonitoringWidgets({ preserveDirty = false } = {}) {
  const data = await api(`/api/monitoring/widgets?hours=${monitoringHistoryHours()}`);
  const incoming = Array.isArray(data.widgets) ? data.widgets : [];
  state.monitoringGroups = Array.isArray(data.groups) ? data.groups : [];
  if (preserveDirty && state.monitoringDirty) {
    const byId = new Map(incoming.map((widget) => [widget.id, widget]));
    const merged = [];
    for (const local of state.monitoringWidgets) {
      const fresh = byId.get(local.id);
      if (fresh) merged.push({ ...fresh, group: local.group || "General" });
    }
    for (const widget of incoming) {
      if (!merged.some((item) => item.id === widget.id)) merged.push(widget);
    }
    state.monitoringWidgets = merged;
  } else {
    state.monitoringWidgets = incoming;
    state.monitoringDirty = false;
  }
  if (Array.isArray(data.available_commands) && data.available_commands.length) {
    state.monitoringAvailableCommands = data.available_commands;
  }
  return data;
}

function applyMonitoringPayload(data) {
  if (!data) return;
  if (Array.isArray(data.widgets)) state.monitoringWidgets = data.widgets;
  if (Array.isArray(data.groups)) state.monitoringGroups = data.groups;
  if (Array.isArray(data.available_commands) && data.available_commands.length) {
    state.monitoringAvailableCommands = data.available_commands;
  }
}

function widgetGroupOptions(currentGroup = "") {
  const groups = new Set(["General", ...state.monitoringGroups, ...state.monitoringWidgets.map((widget) => widget.group || "General")]);
  if (currentGroup) groups.add(currentGroup);
  return [...groups].sort((a, b) => {
    if (a === "General") return -1;
    if (b === "General") return 1;
    return a.localeCompare(b);
  });
}

function groupedMonitoringWidgets() {
  const grouped = new Map();
  for (const widget of state.monitoringWidgets) {
    const group = widget.group || "General";
    if (!grouped.has(group)) grouped.set(group, []);
    grouped.get(group).push(widget);
  }
  return [...grouped.entries()].sort(([a], [b]) => {
    if (a === "General") return -1;
    if (b === "General") return 1;
    return a.localeCompare(b);
  });
}

function widgetStatusBadge(widget) {
  const runtime = widget.runtime || {};
  if (widget.enabled === false) return badge("muted", "paused");
  if (runtime.running) return badge("info", "running");
  if (runtime.last_error) return badge("err", "error");
  if (runtime.last_status === "ok") return badge("ok", "live");
  if (runtime.last_status) return badge("warn", String(runtime.last_status));
  return badge("muted", "waiting");
}

function monitoringWidgetCardHtml(widget) {
  const runtime = widget.runtime || {};
  const series = Array.isArray(widget.series) ? widget.series : [];
  const chart = series.length
    ? lineChart(series, widget.chart_type || "line")
    : '<div class="chart-empty">Waiting for the first sample…</div>';
  const samples = Number(widget.samples || 0);
  const success = Number(widget.success_pct || 0);
  const command = state.byId.get(widget.command);
  const lastRun = runtime.last_run_at ? fmtDate(runtime.last_run_at) : "waiting";
  const groupOptions = widgetGroupOptions(widget.group || "General")
    .map((group) => `<option value="${esc(group)}" ${(widget.group || "General") === group ? "selected" : ""}>${esc(group)}</option>`)
    .join("");
  return `<article class="card monitor-widget" draggable="true" data-widget-id="${esc(widget.id)}">
    <div class="card-head widget-head">
      <div class="widget-title-wrap">
        <span class="drag-handle" title="Drag to move" aria-hidden="true">${icon("grip")}</span>
        <h2 title="${esc(widget.title)}">${esc(widget.title)}</h2>
      </div>
      <div class="widget-head-actions">
        ${widgetStatusBadge(widget)}
        <button class="icon-btn" type="button" data-widget-run="${esc(widget.id)}" title="${runtime.running ? "Running…" : "Run now"}" aria-label="Run ${esc(widget.title)} now" ${runtime.running ? "disabled" : ""}>${icon("play")}</button>
        <button class="icon-btn" type="button" data-widget-edit="${esc(widget.id)}" title="Edit chart" aria-label="Edit ${esc(widget.title)}">${icon("edit")}</button>
        <button class="icon-btn" type="button" data-widget-move="up" title="Move up" aria-label="Move ${esc(widget.title)} up">${icon("up")}</button>
        <button class="icon-btn" type="button" data-widget-move="down" title="Move down" aria-label="Move ${esc(widget.title)} down">${icon("down")}</button>
        <button class="icon-btn" type="button" data-widget-delete="${esc(widget.id)}" title="Remove chart" aria-label="Remove ${esc(widget.title)}">${icon("trash")}</button>
      </div>
    </div>
    <div class="card-body">
      <div class="widget-meta">
        <span class="mono">${esc(widget.command)}</span>
        <span>every ${Number(widget.interval_seconds || 30)} s</span>
        <label class="widget-group-select">Group
          <select data-widget-group-select aria-label="Chart group">${groupOptions}</select>
        </label>
      </div>
      <div class="widget-chart">${chart}</div>
      <div class="widget-foot">
        <span><strong>${samples}</strong> samples</span>
        <span><strong>${samples ? `${success}%` : "—"}</strong> success</span>
        <span>last: ${esc(lastRun)}</span>
        ${runtime.last_error ? `<span class="badge err" title="${esc(runtime.last_error)}">${esc(String(runtime.last_error).slice(0, 60))}</span>` : ""}
      </div>
      ${command?.short_help ? `<p class="widget-command-help faint">${esc(command.short_help)}</p>` : ""}
    </div>
  </article>`;
}

function monitoringWidgetsInnerHtml() {
  if (!state.monitoringWidgets.length) {
    return `<div class="widget-empty">${icon("chart")}<p>No monitoring charts yet. Create one from a probe such as <span class="mono">network-base http-ping</span> and it will run on a schedule with its own live chart.</p><button class="btn btn-primary" type="button" data-widget-new>${icon("plus")} Create first chart</button></div>`;
  }
  return groupedMonitoringWidgets().map(([group, widgets]) => `
    <section class="widget-group">
      <div class="widget-group-head"><h3>${icon("layers")} ${esc(group)}</h3><span class="faint">${widgets.length} chart${widgets.length === 1 ? "" : "s"}</span></div>
      <div class="widget-grid" data-widget-drop-group="${esc(group)}">
        ${widgets.map((widget) => monitoringWidgetCardHtml(widget)).join("")}
      </div>
    </section>`).join("");
}

function updateMonitoringWidgets() {
  const root = $("#monitoring-widget-groups");
  if (root) root.innerHTML = monitoringWidgetsInnerHtml();
  const layoutState = $("#widget-layout-state");
  if (layoutState) {
    layoutState.className = `badge ${state.monitoringDirty ? "warn" : "muted"}`;
    layoutState.textContent = state.monitoringDirty ? "Unsaved layout" : "Layout saved";
  }
  const saveButton = $("#monitor-save-layout");
  if (saveButton) saveButton.disabled = !state.monitoringDirty;
}

function moveMonitoringWidget(widgetId, targetId = null, targetGroup = null) {
  const index = state.monitoringWidgets.findIndex((widget) => widget.id === widgetId);
  if (index < 0) return;
  const [widget] = state.monitoringWidgets.splice(index, 1);
  if (targetGroup) widget.group = targetGroup;
  if (targetId && targetId !== widgetId) {
    const targetIndex = state.monitoringWidgets.findIndex((item) => item.id === targetId);
    if (targetIndex >= 0) state.monitoringWidgets.splice(targetIndex, 0, widget);
    else state.monitoringWidgets.push(widget);
  } else {
    state.monitoringWidgets.push(widget);
  }
  state.monitoringDirty = true;
  updateMonitoringWidgets();
}

function moveMonitoringWidgetByOffset(widgetId, offset) {
  const index = state.monitoringWidgets.findIndex((widget) => widget.id === widgetId);
  if (index < 0) return;
  const next = index + offset;
  if (next < 0 || next >= state.monitoringWidgets.length) return;
  const [widget] = state.monitoringWidgets.splice(index, 1);
  state.monitoringWidgets.splice(next, 0, widget);
  state.monitoringDirty = true;
  updateMonitoringWidgets();
}

async function runMonitoringWidget(widgetId) {
  try {
    const data = await api(`/api/monitoring/widgets/${encodeURIComponent(widgetId)}/run`, { method: "POST", body: "{}" });
    const index = state.monitoringWidgets.findIndex((widget) => widget.id === widgetId);
    if (index >= 0 && data.widget) {
      state.monitoringWidgets[index] = {
        ...data.widget,
        group: state.monitoringWidgets[index].group || data.widget.group || "General",
      };
    }
    if (Array.isArray(data.groups)) {
      state.monitoringGroups = Array.from(new Set([...state.monitoringGroups, ...data.groups]));
    }
    updateMonitoringWidgets();
    const failed = data.result && data.result.ok === false;
    toast(failed ? `Sample failed: ${data.result.error || "command error"}` : "Monitoring sample recorded", failed ? "err" : "ok");
  } catch (error) {
    toast(error.message, "err");
  }
}

async function deleteMonitoringWidget(widgetId) {
  const widget = state.monitoringWidgets.find((item) => item.id === widgetId);
  if (!widget) return;
  if (!confirmDestructive(`Remove monitoring chart "${widget.title}"? Historical observations stay in the log.`)) return;
  try {
    await api(`/api/monitoring/widgets/${encodeURIComponent(widgetId)}`, { method: "DELETE" });
    state.monitoringWidgets = state.monitoringWidgets.filter((item) => item.id !== widgetId);
    updateMonitoringWidgets();
    toast("Monitoring chart removed", "ok");
  } catch (error) {
    toast(error.message, "err");
  }
}

async function saveMonitoringLayout() {
  if (!state.monitoringDirty) return;
  try {
    const data = await api("/api/monitoring/layout", {
      method: "POST",
      body: JSON.stringify({
        widgets: state.monitoringWidgets.map((widget) => ({ id: widget.id, group: widget.group || "General" })),
      }),
    });
    applyMonitoringPayload(data);
    state.monitoringDirty = false;
    updateMonitoringWidgets();
    toast("Chart layout saved", "ok");
  } catch (error) {
    toast(error.message, "err");
  }
}

async function resetMonitoringLayout() {
  try {
    const data = await api("/api/monitoring/reset", { method: "POST", body: "{}" });
    applyMonitoringPayload(data);
    state.monitoringDirty = false;
    updateMonitoringWidgets();
    toast("Chart layout reset", "ok");
  } catch (error) {
    toast(error.message, "err");
  }
}

function widgetCommandValues(commandId, prefilled = {}) {
  const command = state.byId.get(commandId);
  if (!command) return {};
  const allowed = new Set(command.params.filter((param) => !param.hidden && !WIDGET_EXCLUDED_PARAMS.has(param.name)).map((param) => param.name));
  const values = {};
  for (const [key, value] of Object.entries(prefilled || {})) {
    if (allowed.has(key)) values[key] = value;
  }
  return values;
}

function openMonitoringWidgetModal(options = {}) {
  const widget = options.widget || null;
  const available = monitorableCommandIds();
  if (!available.length) return toast("No monitorable network commands are available", "err");
  const commandId = widget?.command || options.commandId || available[0];
  const prefilledValues = widget ? widget.values : (options.values || {});
  const intervals = [5, 10, 15, 30, 60, 120, 300, 600, 1800, 3600];
  const activeInterval = Number(widget?.interval_seconds || 30);
  if (!intervals.includes(activeInterval)) intervals.push(activeInterval);
  const commandOptions = available
    .map((id) => `<option value="${esc(id)}" ${id === commandId ? "selected" : ""}>${esc(id)}</option>`)
    .join("");
  const intervalOptions = intervals
    .sort((a, b) => a - b)
    .map((value) => `<option value="${value}" ${value === activeInterval ? "selected" : ""}>${value < 60 ? `${value} s` : `${Math.round(value / 60 * 10) / 10} min`}</option>`)
    .join("");
  const groupOptions = widgetGroupOptions(widget?.group || "General")
    .map((group) => `<option value="${esc(group)}"></option>`)
    .join("");
  const body = openModal(widget ? "Edit monitoring chart" : "New monitoring chart", `
    <div class="widget-form">
      <div class="form-grid">
        <div class="field wide">
          <label class="field-label" for="widget-command-select"><span class="label-main"><code>command</code></span><span class="type-tag">probe</span></label>
          <select id="widget-command-select" ${widget ? "disabled" : ""}>${commandOptions}</select>
          <span class="hint">The dashboard schedules one sample per interval and stores it for the chart.</span>
        </div>
        <div class="field">
          <label class="field-label" for="widget-title"><span class="label-main"><code>title</code></span></label>
          <input id="widget-title" type="text" maxlength="80" value="${esc(widget?.title || "")}" placeholder="Auto-generated from command and target">
        </div>
        <div class="field">
          <label class="field-label" for="widget-interval"><span class="label-main"><code>interval</code></span></label>
          <select id="widget-interval">${intervalOptions}</select>
        </div>
        <div class="field">
          <label class="field-label" for="widget-group"><span class="label-main"><code>group</code></span></label>
          <input id="widget-group" type="text" list="widget-group-list" maxlength="40" value="${esc(widget?.group || "General")}">
          <datalist id="widget-group-list">${groupOptions}</datalist>
        </div>
        <div class="field">
          <label class="field-label" for="widget-chart-type"><span class="label-main"><code>chart</code></span><span class="type-tag">visualization</span></label>
          <select id="widget-chart-type">
            ${[["line", "Line"], ["area", "Area"], ["bar", "Bar"]].map(([value, label]) => `<option value="${value}" ${(widget?.chart_type || "line") === value ? "selected" : ""}>${label}</option>`).join("")}
          </select>
        </div>
        <div class="field">
          <label class="field-label" for="widget-enabled"><span class="label-main"><code>schedule</code></span></label>
          <label class="switch" for="widget-enabled"><input id="widget-enabled" type="checkbox" ${widget ? (widget.enabled !== false ? "checked" : "") : "checked"}><span class="switch-track"></span><span class="hint">Run automatically</span></label>
        </div>
      </div>
      <div id="widget-command-fields" class="widget-command-fields command-form" data-command="${esc(commandId)}"></div>
      <div class="modal-actions">
        <button class="btn" type="button" data-close>Cancel</button>
        <button class="btn btn-primary" type="button" id="widget-save">${icon("save")} <span>${widget ? "Save chart" : "Create chart"}</span></button>
      </div>
    </div>`);
  const commandSelect = $("#widget-command-select", body);
  const fieldsRoot = $("#widget-command-fields", body);
  const renderFields = () => {
    const selected = state.byId.get(commandSelect.value);
    if (!selected) return;
    fieldsRoot.dataset.command = selected.id;
    const values = commandSelect.value === (widget?.command || options.commandId)
      ? widgetCommandValues(selected.id, prefilledValues)
      : {};
    fieldsRoot.innerHTML = commandFormFields(selected, defaultValues(selected, values), "widget-", WIDGET_EXCLUDED_PARAMS);
  };
  renderFields();
  body.addEventListener("click", onFormClick);
  body.addEventListener("input", onFormInput);
  commandSelect?.addEventListener("change", renderFields);
  $("#widget-save", body)?.addEventListener("click", async () => {
    const command = state.byId.get(commandSelect.value);
    if (!command) return;
    const collected = collectValues(command, fieldsRoot);
    if (collected.error) return toast(collected.error, "err");
    const payload = {
      values: collected.values,
      title: $("#widget-title", body).value.trim() || undefined,
      interval_seconds: Number($("#widget-interval", body).value),
      group: $("#widget-group", body).value.trim() || "General",
      enabled: $("#widget-enabled", body).checked,
      chart_type: $("#widget-chart-type", body)?.value || "line",
    };
    try {
      if (widget) {
        await api(`/api/monitoring/widgets/${encodeURIComponent(widget.id)}`, { method: "PUT", body: JSON.stringify(payload) });
      } else {
        await api("/api/monitoring/widgets", { method: "POST", body: JSON.stringify({ command: command.id, ...payload }) });
      }
      closeModal();
      await loadMonitoringWidgets({ preserveDirty: state.monitoringDirty });
      updateMonitoringWidgets();
      toast(widget ? "Monitoring chart updated" : "Monitoring chart created", "ok");
    } catch (error) {
      toast(error.message, "err");
    }
  });
}

function bindMonitoringWidgetEvents() {
  const root = $("#monitoring-widgets");
  if (!root || root.dataset.widgetBound) return;
  root.dataset.widgetBound = "1";
  root.addEventListener("click", async (event) => {
    if (event.target.closest("#monitor-new-widget, [data-widget-new]")) {
      openMonitoringWidgetModal();
      return;
    }
    if (event.target.closest("#monitor-save-layout")) {
      await saveMonitoringLayout();
      return;
    }
    if (event.target.closest("#monitor-reset-layout")) {
      await resetMonitoringLayout();
      return;
    }
    const card = event.target.closest(".monitor-widget");
    if (!card) return;
    const widgetId = card.dataset.widgetId;
    if (event.target.closest("[data-widget-run]")) {
      await runMonitoringWidget(widgetId);
      return;
    }
    if (event.target.closest("[data-widget-edit]")) {
      const widget = state.monitoringWidgets.find((item) => item.id === widgetId);
      if (widget) openMonitoringWidgetModal({ widget });
      return;
    }
    const move = event.target.closest("[data-widget-move]");
    if (move) {
      moveMonitoringWidgetByOffset(widgetId, move.dataset.widgetMove === "up" ? -1 : 1);
      return;
    }
    if (event.target.closest("[data-widget-delete]")) {
      await deleteMonitoringWidget(widgetId);
    }
  });
  root.addEventListener("change", (event) => {
    const select = event.target.closest("[data-widget-group-select]");
    if (!select) return;
    const card = select.closest(".monitor-widget");
    const widget = state.monitoringWidgets.find((item) => item.id === card?.dataset.widgetId);
    if (!widget) return;
    widget.group = select.value || "General";
    state.monitoringDirty = true;
    updateMonitoringWidgets();
  });
  root.addEventListener("dragstart", (event) => {
    const card = event.target.closest?.(".monitor-widget");
    if (!card) return;
    state.dragWidgetId = card.dataset.widgetId;
    card.classList.add("dragging");
    if (event.dataTransfer) {
      event.dataTransfer.effectAllowed = "move";
      event.dataTransfer.setData("text/plain", state.dragWidgetId);
    }
  });
  root.addEventListener("dragend", (event) => {
    const card = event.target.closest?.(".monitor-widget");
    if (card) card.classList.remove("dragging");
    for (const node of $$(".drag-over", root)) node.classList.remove("drag-over");
    state.dragWidgetId = null;
  });
  root.addEventListener("dragover", (event) => {
    if (!state.dragWidgetId) return;
    const target = event.target.closest?.(".monitor-widget, [data-widget-drop-group]");
    if (!target) return;
    event.preventDefault();
    if (event.dataTransfer) event.dataTransfer.dropEffect = "move";
    target.classList.add("drag-over");
  });
  root.addEventListener("dragleave", (event) => {
    const target = event.target.closest?.(".monitor-widget, [data-widget-drop-group]");
    if (target && !target.contains(event.relatedTarget)) target.classList.remove("drag-over");
  });
  root.addEventListener("drop", (event) => {
    const card = event.target.closest?.(".monitor-widget");
    const groupNode = event.target.closest?.("[data-widget-drop-group]");
    if (!card && !groupNode) return;
    event.preventDefault();
    const dragId = state.dragWidgetId || (event.dataTransfer ? event.dataTransfer.getData("text/plain") : "");
    if (!dragId) return;
    if (card) {
      const targetId = card.dataset.widgetId;
      if (targetId && targetId !== dragId) {
        const targetWidget = state.monitoringWidgets.find((widget) => widget.id === targetId);
        moveMonitoringWidget(dragId, targetId, targetWidget ? (targetWidget.group || "General") : "General");
      }
    } else if (groupNode) {
      moveMonitoringWidget(dragId, null, groupNode.dataset.widgetDropGroup || "General");
    }
    state.dragWidgetId = null;
  });
}

function stopMonitoringPolling() {
  if (state.monitoringPollTimer) {
    clearInterval(state.monitoringPollTimer);
    state.monitoringPollTimer = null;
  }
}

function setupMonitoringPolling() {
  stopMonitoringPolling();
  const seconds = Number(state.preferences?.monitoring_refresh_seconds ?? 5);
  if (!seconds || state.view !== "monitoring") return;
  state.monitoringPollTimer = setInterval(() => {
    if (state.view !== "monitoring" || document.hidden || isModalOpen() || state.running || state.dragWidgetId) return;
    loadMonitoringWidgets({ preserveDirty: state.monitoringDirty }).then(() => {
      if (state.view === "monitoring") updateMonitoringWidgets();
    }).catch(() => {});
  }, seconds * 1000);
}

function monitoringSections() {
  const available = new Set(state.commands.map((command) => command.id));
  const definitions = [
    {
      title: "Continuous network monitoring",
      icon: "activity",
      ids: [
        "monitor http", "monitor tcp", "monitor cert", "monitor run", "monitor report",
        "monitor alert-webhook", "dns monitor", "dns monitor-report", "security watch-ssl",
        "arp monitor-spoofing", "network-base latency-trend", "network-base dns-leak-test",
        "isitup is-down", "is-down",
      ],
    },
    {
      title: "Network diagnostics",
      icon: "globe",
      ids: [
        "network-base ping", "network-base http-ping", "network-base traceroute", "network-base route",
        "network-base connections", "network-base interface", "network-base port-scan",
        "network-base port-service", "network-base bandwidth-test", "network-base params",
        "network-base domain-info", "network-base host-to-ip", "network-base whois",
        "network-base geolocation", "network-base detect-service", "network-base parse-url",
      ],
    },
    {
      title: "DNS, HTTP & TLS checks",
      icon: "layers",
      ids: [
        "dns resolve", "dns check", "dns trace", "dns health", "dns poisoning", "dns dnssec",
        "dns doh", "dns zone", "dns benchmark", "dns reverse", "http status", "http headers",
        "http methods", "http sitemap", "security check-ssl", "security check-headers",
        "security check-email", "security subdomains",
      ],
    },
  ];
  const seen = new Set();
  const sections = definitions.map((definition) => {
    const commands = definition.ids
      .filter((id) => available.has(id) && !seen.has(id))
      .map((id) => state.byId.get(id));
    for (const command of commands) seen.add(command.id);
    return { title: definition.title, icon: definition.icon, commands };
  }).filter((section) => section.commands.length);
  const extra = state.commands.filter((command) => command.monitoring && !seen.has(command.id));
  if (extra.length) sections.push({ title: "Other monitoring", icon: "activity", commands: extra });
  if (!sections.length) {
    const fallback = state.commands.filter((command) => command.monitoring);
    if (fallback.length) sections.push({ title: "Monitoring", icon: "activity", commands: fallback });
  }
  return sections;
}

function monitoringQuickActions() {
  const ids = [
    "network-base ping", "network-base http-ping", "network-base traceroute", "network-base interface",
    "network-base connections", "network-base dns-leak-test", "network-base latency-trend",
    "network-base port-scan", "monitor http", "monitor report",
  ];
  const commands = ids.filter((id) => state.byId.has(id)).map((id) => state.byId.get(id));
  if (!commands.length) return "";
  return `<div class="quick-chips" aria-label="Quick network actions">${commands.map((command) => `<button class="quick-chip ${command.id === state.monitorCommandId ? "active" : ""}" type="button" data-quick-command="${esc(command.id)}">${icon(groupIcon(command.group))}<span>${esc(command.id)}</span></button>`).join("")}</div>`;
}

function monitoringDataHtml(historyData) {
  const data = historyData || { total: 0, summary: [], records: [], series: [], status_counts: {} };
  const statusTotal = Object.values(data.status_counts || {}).reduce((sum, value) => sum + Number(value || 0), 0);
  const okCount = Number((data.status_counts || {}).ok || 0);
  const okPct = statusTotal ? Math.round((okCount / statusTotal) * 1000) / 10 : 0;
  const hours = monitoringHistoryHours();
  return `
    <div class="stats">
      ${statCard("activity", "", data.total ?? 0, `network observations (${hours} h)`)}
      ${statCard("layers", "", data.summary.length, "tracked targets")}
      ${statCard("clock", "ok", `${okPct}%`, "success ratio")}
      ${statCard("chart", "", statusTotal, "status samples")}
    </div>
    <div class="charts-grid">
      ${chartCard("Network latency trend", "activity", lineChart(data.series), `<span class="faint">last ${hours} h</span>`)}
      ${chartCard("Observation status mix", "chart", statusBars(data.status_counts), `<span class="faint">${statusTotal} samples</span>`)}
    </div>
    <section class="card" style="margin-top:14px">
      <div class="card-head"><h2>${icon("history")} Recent network observations</h2><span class="faint">${Math.min(10, data.records.length)} latest</span></div>
      <div class="card-body tight">${data.records.length ? historyRecordsTable(data.records.slice(-10)) : `<div class="empty">No network observations yet. Run a network probe from the menu above or create a monitoring chart to collect samples.</div>`}</div>
    </section>`;
}

function updateMonitoringData() {
  const container = $("#monitoring-data");
  if (container) container.innerHTML = monitoringDataHtml(state.monitorHistory);
}

function renderMonitoring() {
  setTitle("Network monitoring");
  const sections = monitoringSections();
  const commands = sections.flatMap((section) => section.commands);
  if (!commands.length) {
    $("#view").innerHTML = `<div class="empty">No network monitoring commands are available in this catalog.</div>`;
    return;
  }
  if (!commands.some((command) => command.id === state.monitorCommandId)) {
    state.monitorCommandId = commands[0].id;
  }
  const selected = state.byId.get(state.monitorCommandId) || commands[0];
  const result = state.monitorResult && state.monitorResult.command === selected.id ? state.monitorResult : null;
  const menu = sections.map((section) => `
    <div class="monitor-menu-group">
      <div class="monitor-menu-title">${icon(section.icon)} ${esc(section.title)}</div>
      ${section.commands.map((command) => `<button class="monitor-menu-item ${command.id === selected.id ? "active" : ""}" type="button" data-monitor-command="${esc(command.id)}"><span><strong class="mono">${esc(command.id)}</strong><small>${esc(command.short_help || command.group)}</small></span>${command.long_running ? badge("warn", "loop") : ""}</button>`).join("")}
    </div>`).join("");
  const extraActions = isMonitorableCommand(selected.id)
    ? `<button class="btn" type="button" id="monitor-add-chart">${icon("activity")} <span>Add to charts</span></button>`
    : "";
  $("#view").innerHTML = `
    <div class="page-head">
      <div><h1>Network monitoring</h1><p>Network health, latency and connectivity probes: scheduled charts, continuous monitoring, diagnostics, DNS/HTTP/TLS checks and recent network observations.</p></div>
      <div class="page-actions">
        <button class="btn" id="monitor-refresh" type="button">${icon("refresh")} Refresh data</button>
        <a class="btn" href="#history">${icon("history")} Full history</a>
      </div>
    </div>
    ${monitoringQuickActions()}
    <section class="card widget-library" id="monitoring-widgets">
      <div class="card-head widget-library-head">
        <div><h2>${icon("chart")} Monitoring charts</h2><span class="faint">Loop network probes, drag charts to move, group them and save the layout</span></div>
        <div class="widget-library-actions">
          <span class="badge ${state.monitoringDirty ? "warn" : "muted"}" id="widget-layout-state">${state.monitoringDirty ? "Unsaved layout" : "Layout saved"}</span>
          <button class="btn btn-sm" id="monitor-new-widget" type="button">${icon("plus")} <span>New chart</span></button>
          <button class="btn btn-sm" id="monitor-save-layout" type="button" ${state.monitoringDirty ? "" : "disabled"}>${icon("save")} <span>Save layout</span></button>
          <button class="btn btn-sm" id="monitor-reset-layout" type="button">${icon("refresh")} <span>Reset layout</span></button>
        </div>
      </div>
      <div class="card-body"><div id="monitoring-widget-groups">${monitoringWidgetsInnerHtml()}</div></div>
    </section>
    <div id="monitoring-data" style="margin-top:14px">${monitoringDataHtml(state.monitorHistory)}</div>
    <div class="monitor-layout" style="margin-top:14px">
      <aside class="card monitor-menu-card">
        <div class="card-head"><h2>${icon("globe")} Network tools</h2><span class="faint">${commands.length}</span></div>
        <div class="monitor-menu" id="monitor-menu">${menu}</div>
      </aside>
      <div class="resize-handle monitor-resize" role="separator" aria-orientation="vertical" tabindex="0" aria-label="Resize network tools list" title="Resize network tools list"></div>
      <section class="card" id="monitor-main">
        <div class="card-head"><h2>${icon("terminal")} <span class="mono">${esc(selected.id)}</span></h2><div class="command-head-meta">${commandBadges(selected)}</div></div>
        <div class="card-body">
          ${selected.help ? `<p class="param-help">${esc(selected.help.split("\n")[0])}</p>` : ""}
          <div class="auth-note" style="margin-bottom:12px">${icon("shield")}<span>Web runs force JSON output, clamp loops to at least one cycle and apply a bounded timeout. Add a monitorable probe to charts to run it on a schedule and keep latency history. Results can be exported to Prometheus, Grafana, CSV, Markdown, YAML or JSON.</span></div>
          ${commandHelpDetails(selected)}
          ${commandForm(selected, { prefix: "monitor-", resultId: "monitor-result", result, extraActions })}
        </div>
      </section>
    </div>`;
  $("#monitor-refresh")?.addEventListener("click", async () => {
    try {
      await Promise.all([loadMonitorHistory(), loadMonitoringWidgets({ preserveDirty: state.monitoringDirty })]);
      updateMonitoringData();
      updateMonitoringWidgets();
      toast("Network data refreshed", "ok");
    } catch (error) {
      toast(error.message, "err");
    }
  });
  const selectCommand = (id) => {
    state.monitorCommandId = id;
    state.monitorResult = null;
    renderMonitoring();
  };
  $("#monitor-menu")?.addEventListener("click", (event) => {
    const button = event.target.closest("[data-monitor-command]");
    if (button) selectCommand(button.dataset.monitorCommand);
  });
  $(".quick-chips")?.addEventListener("click", (event) => {
    const button = event.target.closest("[data-quick-command]");
    if (button) {
      selectCommand(button.dataset.quickCommand);
      const main = $("#monitor-main");
      if (main) main.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  });
  bindMonitoringWidgetEvents();
  const form = $("#monitor-command-form");
  const resultRoot = $("#monitor-result");
  bindCommandForm({
    form,
    command: selected,
    prefix: "monitor-",
    resultRoot,
    getResult: () => state.monitorResult,
    setResult: (value) => { state.monitorResult = value; },
    onSuccess: () => {
      loadMonitorHistory().then(() => {
        if (state.view === "monitoring") updateMonitoringData();
      }).catch(() => {});
    },
  });
  $("#monitor-add-chart")?.addEventListener("click", () => {
    if (!form) return;
    const collected = collectValues(selected, form);
    if (collected.error) return toast(collected.error, "err");
    openMonitoringWidgetModal({ commandId: selected.id, values: collected.values });
  });
  bindSplitResize({
    handle: $(".monitor-resize"),
    container: $(".monitor-layout"),
    cssVar: "--monitor-list-width",
    stateKey: "monitorWidth",
    min: 200,
    max: 420,
    fallback: 250,
  });
  setupMonitoringPolling();
}

async function loadHistory() {
  const params = new URLSearchParams({ hours: state.historyHours });
  if (state.historyKind) params.set("kind", state.historyKind);
  if (state.historyTarget) params.set("target", state.historyTarget);
  state.history = await api(`/api/history?${params.toString()}`);
}

function historySummaryTable(rows) {
  return `<div class="table-wrap"><table><thead><tr><th>Kind</th><th>Target</th><th class="num">Samples</th><th class="num">Success</th><th class="num">avg</th><th class="num">p95</th><th>Last</th></tr></thead><tbody>${rows
    .map((row) => `<tr><td>${badge("muted", row.kind)}</td><td class="mono">${esc(row.target)}</td><td class="num">${row.samples}</td><td class="num">${row.success_pct ?? 0}%</td><td class="num">${fmtMs(row.avg_ms)}</td><td class="num">${fmtMs(row.p95_ms)}</td><td>${statusBadge(row.last_status === "ok", row.last_status === "ok" ? 0 : 1)}</td></tr>`)
    .join("")}</tbody></table></div>`;
}

function historyTrendTable(rows) {
  return `<div class="table-wrap"><table><thead><tr><th>Kind</th><th>Target</th><th>Metric</th><th class="num">First</th><th class="num">Last</th><th class="num">Δ</th><th>Direction</th></tr></thead><tbody>${rows
    .map((row) => {
      const tone = row.direction === "improving" ? "ok" : row.direction === "degrading" ? "err" : "muted";
      return `<tr><td>${badge("muted", row.kind)}</td><td class="mono">${esc(row.target)}</td><td>${esc(row.metric)}</td><td class="num">${fmtTrendValue(row)}</td><td class="num">${fmtTrendValue(row, true)}</td><td class="num">${row.delta_pct > 0 ? "+" : ""}${row.delta_pct}%</td><td>${badge(tone, row.direction)}</td></tr>`;
    })
    .join("")}</tbody></table></div>`;
}

function fmtTrendValue(row, last = false) {
  const value = last ? row.last : row.first;
  if (row.metric === "success") return `${value}%`;
  return fmtMs(value);
}

function renderHistory() {
  setTitle("History");
  const data = state.history;
  $("#view").innerHTML = `
    <div class="page-head">
      <div><h1>Observation history</h1><p>Aggregated JSONL observations from monitoring, latency sampling and availability checks.</p></div>
      <div class="filters">
        <select id="history-hours" aria-label="Time window">${["1", "6", "24", "72", "168", "720", "all"].map((value) => `<option value="${value}" ${state.historyHours === value ? "selected" : ""}>${value === "all" ? "All time" : `${value} h`}</option>`).join("")}</select>
        <input id="history-kind" type="text" placeholder="kind (http)" value="${esc(state.historyKind)}">
        <input id="history-target" type="text" placeholder="target" value="${esc(state.historyTarget)}">
        <button class="btn" id="history-apply">${icon("filter")} Apply</button>
        <button class="btn btn-ghost" id="history-refresh" title="Refresh">${icon("refresh")}</button>
      </div>
    </div>
    ${data
      ? `<div class="stats">
          ${statCard("layers", "", data.total, "observations")}
          ${statCard("activity", "ok", data.summary.reduce((sum, row) => sum + (row.samples || 0), 0), "samples in summary")}
          ${statCard("clock", "", data.summary.length, "tracked targets")}
          ${statCard("chart", "", data.records.length, "records returned")}
        </div>
        <div class="charts-grid">
          ${chartCard("Latency trend", "chart", lineChart(data.series), `<span class="faint">${(data.series || []).length} series</span>`)}
          ${chartCard("Status mix", "activity", statusBars(data.status_counts), `<span class="faint">${data.total} samples</span>`)}
        </div>
        <div class="grid-2">
          <section class="card"><div class="card-head"><h2>${icon("activity")} Summary</h2></div><div class="card-body tight">${data.summary.length ? historySummaryTable(data.summary) : '<div class="empty">No observations for this window.</div>'}</div></section>
          <section class="card"><div class="card-head"><h2>${icon("pipeline")} Trend</h2></div><div class="card-body tight">${data.trend.length ? historyTrendTable(data.trend) : '<div class="empty">Not enough samples to compute a trend.</div>'}</div></section>
        </div>
        <section class="card" style="margin-top:14px">
          <div class="card-head"><h2>${icon("history")} Recent records</h2><div class="filters"><input id="history-record-filter" type="search" placeholder="Filter records…"><span class="faint">last ${data.records.length}</span></div></div>
          <div class="card-body tight">${data.records.length ? historyRecordsTable(data.records) : '<div class="empty">No records.</div>'}</div>
        </section>`
      : '<div class="empty"><span class="spinner"></span> Loading history…</div>'}`;
  const apply = async () => {
    state.historyHours = $("#history-hours").value;
    state.historyKind = $("#history-kind").value.trim();
    state.historyTarget = $("#history-target").value.trim();
    try {
      await loadHistory();
      renderHistory();
    } catch (error) {
      toast(error.message, "err");
    }
  };
  $("#history-apply")?.addEventListener("click", apply);
  $("#history-refresh")?.addEventListener("click", apply);
  for (const id of ["history-kind", "history-target"]) {
    $(`#${id}`)?.addEventListener("keydown", (event) => {
      if (event.key === "Enter") apply();
    });
  }
  $("#history-record-filter")?.addEventListener("input", (event) => {
    const query = event.target.value.trim().toLowerCase();
    for (const row of $$("[data-history-row]")) {
      const match = !query || (row.dataset.search || row.textContent.toLowerCase()).includes(query);
      row.classList.toggle("hidden", !match);
    }
  });
}

async function loadLogs() {
  const params = new URLSearchParams({ limit: state.logLimit });
  if (state.logLevel) params.set("level", state.logLevel);
  if (state.logEvent) params.set("event", state.logEvent);
  state.logs = await api(`/api/logs?${params.toString()}`);
}

function renderLogs() {
  setTitle("Activity log");
  const data = state.logs;
  const events = ["run", "monitoring_widget", "monitoring_widget_run", "pipeline", "pipeline_run", "report", "export", "settings", "login", "login_failed", "logout"];
  $("#view").innerHTML = `
    <div class="page-head">
      <div><h1>Activity log</h1><p>Persisted audit and work log: command runs, pipelines, reports, authentication events and errors. Secrets are redacted.</p></div>
      <div class="log-controls">
        <select id="logs-limit" aria-label="Log limit">${["50", "100", "200", "500"].map((value) => `<option value="${value}" ${state.logLimit === value ? "selected" : ""}>${value} events</option>`).join("")}</select>
        <select id="logs-level" aria-label="Level"><option value="">All levels</option>${["info", "warning", "error"].map((value) => `<option value="${value}" ${state.logLevel === value ? "selected" : ""}>${value}</option>`).join("")}</select>
        <select id="logs-event" aria-label="Event"><option value="">All events</option>${events.map((value) => `<option value="${value}" ${state.logEvent === value ? "selected" : ""}>${value}</option>`).join("")}</select>
        <button class="btn" id="logs-apply">${icon("filter")} Apply</button>
        <button class="btn btn-ghost" id="logs-refresh" title="Refresh">${icon("refresh")}</button>
      </div>
    </div>
    ${data
      ? `<section class="card"><div class="card-head"><h2>${icon("logs")} Events</h2><span class="faint">${data.events.length} shown</span></div><div class="card-body tight">${data.events.length ? `<div class="table-wrap"><table><thead><tr><th>Time</th><th>Level</th><th>Event</th><th>Message</th><th>Details</th></tr></thead><tbody>${data.events
          .map((event) => {
            const detail = event.data && Object.keys(event.data).length ? `<details class="event-log-row"><summary>view</summary><div class="log-data"><pre>${esc(JSON.stringify(event.data, null, 2))}</pre></div></details>` : '<span class="faint">—</span>';
            return `<tr><td class="faint">${fmtDateLong(event.timestamp)}</td><td>${levelBadge(event.level)}</td><td class="mono">${esc(event.event)}</td><td>${esc(event.message || "")}</td><td>${detail}</td></tr>`;
          })
          .join("")}</tbody></table></div>` : '<div class="empty">No events match these filters.</div>'}</div></section>`
      : '<div class="empty"><span class="spinner"></span> Loading activity log…</div>'}`;
  const apply = async () => {
    state.logLimit = $("#logs-limit").value;
    state.logLevel = $("#logs-level").value;
    state.logEvent = $("#logs-event").value;
    try {
      await loadLogs();
      renderLogs();
    } catch (error) {
      toast(error.message, "err");
    }
  };
  $("#logs-apply")?.addEventListener("click", apply);
  $("#logs-refresh")?.addEventListener("click", apply);
}

async function loadOwasp() {
  const framework = state.owaspFramework || "all";
  const query = framework && framework !== "all" ? `?framework=${encodeURIComponent(framework)}` : "";
  state.owasp = await api(`/api/security/owasp${query}`);
}

function owaspStatusTone(status) {
  if (status === "pass") return "ok";
  if (status === "fail") return "err";
  return "warn";
}

function owaspRiskTone(level) {
  if (level === "critical") return "err";
  if (level === "high" || level === "medium") return "warn";
  return "ok";
}

async function downloadOwaspReport(format) {
  const framework = state.owaspFramework || "all";
  try {
    const data = await api(`/api/security/owasp/export?format=${encodeURIComponent(format)}&framework=${encodeURIComponent(framework)}`);
    downloadText(data.filename, data.content, data.content_type);
    toast(t("owasp.exported"), "ok");
  } catch (error) {
    toast(error.message, "err");
  }
}

function owaspAnalysisHtml(report) {
  const analysis = report?.analysis || {};
  const top = Array.isArray(analysis.top_findings) ? analysis.top_findings : [];
  const risk = analysis.risk_level || "low";
  return `<section class="card owasp-analysis">
    <div class="card-head">
      <h2>${icon("chart")} ${esc(t("owasp.analysis"))}</h2>
      ${badge(owaspRiskTone(risk), `${t("owasp.risk")}: ${t(`owasp.risk.${risk}`)}`)}
    </div>
    <div class="card-body">
      <div class="owasp-analysis-stats">
        <span>${esc(t("owasp.findings"))}: <strong>${analysis.findings ?? top.length}</strong></span>
        <span>${esc(t("owasp.project"))}: <strong>${analysis.scope?.project ?? 0}</strong></span>
        <span>${esc(t("owasp.runtime"))}: <strong>${analysis.scope?.runtime ?? 0}</strong></span>
        <span>${esc(t("owasp.recommendations"))}: <strong>${(analysis.recommendations || []).length}</strong></span>
      </div>
      ${top.length ? `<div class="owasp-findings">${top.slice(0, 8).map((finding) => `<div class="owasp-finding owasp-${esc(finding.status || "warn")}">
        ${badge(owaspStatusTone(finding.status), t(`owasp.status.${finding.status || "warn"}`))}
        ${badge(owaspRiskTone(finding.severity), finding.severity || "medium")}
        <span class="faint">${esc(finding.framework || "")}</span>
        <span class="mono">${esc(finding.category || "")}</span>
        <strong>${esc(finding.title || finding.control_id || "")}</strong>
        <span class="faint">${esc(finding.detail || "")}</span>
      </div>`).join("")}</div>` : `<div class="empty">${esc(t("owasp.noFindings"))}</div>`}
    </div>
  </section>`;
}

function renderOwasp() {
  setTitle("OWASP Top 10");
  const report = state.owasp;
  if (!report) {
    $("#view").innerHTML = `<div class="empty"><span class="spinner"></span> ${esc(t("common.loading"))}</div>`;
    return;
  }
  const summary = report.summary || {};
  const frameworks = Array.isArray(report.frameworks) && report.frameworks.length
    ? report.frameworks
    : [{
      framework: report.framework || "OWASP",
      version: report.version || "",
      status: report.status,
      score: report.score,
      summary: summary,
      categories: Array.isArray(report.categories) ? report.categories : [],
    }];
  const active = state.owaspFramework || "all";
  const filters = [
    ["all", t("owasp.filterAll")],
    ["web", t("owasp.filterWeb")],
    ["genai", t("owasp.filterGenai")],
    ["llm", t("owasp.filterLlm")],
    ["agentic", t("owasp.filterAgentic")],
  ];
  $("#view").innerHTML = `
    <div class="page-head">
      <div><h1>${esc(t("owasp.title"))}</h1><p>${esc(t("owasp.subtitle"))}</p></div>
      <div class="page-actions">
        ${badge(owaspStatusTone(report.status), t(`owasp.status.${report.status || "warn"}`))}
        <button class="btn" id="owasp-export-json" type="button">${icon("download")} <span>${esc(t("owasp.downloadJson"))}</span></button>
        <button class="btn" id="owasp-export-markdown" type="button">${icon("download")} <span>${esc(t("owasp.downloadMarkdown"))}</span></button>
        <button class="btn" id="owasp-refresh" type="button">${icon("refresh")} <span>${esc(t("owasp.refresh"))}</span></button>
      </div>
    </div>
    <div class="owasp-filters" role="tablist" aria-label="${esc(t("owasp.frameworks"))}">
      ${filters.map(([value, label]) => `<button class="btn btn-sm ${active === value ? "btn-primary" : ""}" type="button" data-owasp-framework="${value}">${esc(label)}</button>`).join("")}
    </div>
    <div class="stats">
      ${statCard("shield", owaspStatusTone(report.status), `${report.score ?? 0}%`, t("owasp.score"))}
      ${statCard("check-circle", "ok", summary.pass ?? 0, t("owasp.passCount"))}
      ${statCard("alert", "warn", summary.warn ?? 0, t("owasp.warnCount"))}
      ${statCard("x-circle", "err", summary.fail ?? 0, t("owasp.failCount"))}
      ${statCard("layers", "", summary.categories ?? 0, t("owasp.categories"))}
    </div>
    <div class="owasp-meta faint">${esc(t("owasp.generated"))}: ${esc(fmtDateLong(report.generated_at))} · ${esc(report.framework || "OWASP")} ${esc(report.version || "")} · ${esc(t("owasp.total"))}: ${summary.total ?? 0}</div>
    ${owaspAnalysisHtml(report)}
    ${frameworks.map((framework) => {
      const fwSummary = framework.summary || {};
      const categories = Array.isArray(framework.categories) ? framework.categories : [];
      return `<section class="owasp-framework">
        <div class="card owasp-framework-head">
          <div><h2>${icon("shield")} ${esc(framework.framework || "")} <span class="faint">${esc(framework.version || "")}</span></h2>
            <span class="faint">${esc(t("owasp.total"))}: ${fwSummary.total ?? 0} · ${esc(t("owasp.passCount"))}: ${fwSummary.pass ?? 0} · ${esc(t("owasp.warnCount"))}: ${fwSummary.warn ?? 0} · ${esc(t("owasp.failCount"))}: ${fwSummary.fail ?? 0}</span>
          </div>
          <div class="owasp-framework-score">${badge(owaspStatusTone(framework.status), t(`owasp.status.${framework.status || "warn"}`))}<strong>${framework.score ?? 0}%</strong></div>
        </div>
        <div class="owasp-grid">
          ${categories.map((category) => {
            const checks = Array.isArray(category.checks) ? category.checks : [];
            return `<section class="card owasp-card owasp-${esc(category.status || "warn")}">
              <div class="card-head"><h2>${icon("shield")} ${esc(category.id || "")} · ${esc(category.name || "")}</h2>${badge(owaspStatusTone(category.status), t(`owasp.status.${category.status || "warn"}`))}</div>
              <div class="card-body">
                <p class="faint">${esc(category.summary || "")}</p>
                <div class="owasp-checks">${checks.map((check) => `
                  <div class="owasp-check ${esc(check.status || "warn")}">
                    <div class="owasp-check-head">${badge(owaspStatusTone(check.status), t(`owasp.status.${check.status || "warn"}`))}<strong>${esc(check.title || check.id || "")}</strong><span class="faint">${esc(check.scope === "runtime" ? t("owasp.runtime") : t("owasp.project"))}</span></div>
                    <div class="owasp-check-detail">${esc(check.detail || "")}</div>
                    ${check.status !== "pass" && check.recommendation ? `<div class="owasp-recommendation">${icon("alert")} <span><strong>${esc(t("owasp.recommendation"))}:</strong> ${esc(check.recommendation)}</span></div>` : ""}
                  </div>`).join("")}</div>
              </div>
            </section>`;
          }).join("")}
        </div>
      </section>`;
    }).join("")}`;
  $("#owasp-refresh")?.addEventListener("click", async () => {
    try {
      await loadOwasp();
      renderOwasp();
      toast(t("owasp.refreshed"), "ok");
    } catch (error) {
      toast(error.message, "err");
    }
  });
  $("#owasp-export-json")?.addEventListener("click", () => downloadOwaspReport("json"));
  $("#owasp-export-markdown")?.addEventListener("click", () => downloadOwaspReport("markdown"));
  $$("[data-owasp-framework]").forEach((button) => {
    button.addEventListener("click", async () => {
      state.owaspFramework = button.dataset.owaspFramework || "all";
      try {
        await loadOwasp();
        renderOwasp();
      } catch (error) {
        toast(error.message, "err");
      }
    });
  });
}

function renderHelpCommandList() {
  const query = state.helpFilter.trim().toLowerCase();
  const matches = state.commands.filter((command) => !query || `${command.id} ${command.help}`.toLowerCase().includes(query)).slice(0, 120);
  $("#help-command-list").innerHTML = matches.length
    ? matches.map((command) => `<a class="help-command" href="#console?cmd=${encodeURIComponent(command.id)}"><span class="mono">${esc(command.id)}</span><span class="faint">${esc(command.group)}</span></a>`).join("")
    : '<div class="empty">No matching commands.</div>';
}

function renderHelp() {
  setTitle("Help");
  $("#view").innerHTML = `
    <div class="page-head"><div><h1>Help & security guide</h1><p>Dashboard capabilities, shortcuts, report generation, monitoring and deployment notes.</p></div><div class="page-actions"><a class="btn" href="#console">${icon("terminal")} Open console</a></div></div>
    <div class="help-grid">
      <section class="card"><div class="card-head"><h2>${icon("terminal")} Command console</h2></div><div class="card-body">
        <p>Every CLI command is discovered from Click metadata. Arguments are rendered as typed controls: flags are switches, choices are selects or checkbox pills, numbers have range inputs and bounds, paths are monospace inputs, secrets can be revealed, and repeated arguments can be added row by row or one per line.</p>
        <p>Results are validated client-side and server-side. Use the row filter, JSON view, copy/download actions, or click <strong>Generate report</strong> to save the output as HTML, CSV, JSON or Markdown.</p>
      </div></section>
      <section class="card"><div class="card-head"><h2>${icon("globe")} Network monitoring</h2></div><div class="card-body">
        <p>The <strong>Network monitoring</strong> tab groups continuous probes (<code>monitor http/tcp/cert/run/report</code>, <code>dns monitor</code>, <code>security watch-ssl</code>, <code>arp monitor-spoofing</code>, latency/leak/availability), core network diagnostics (<code>network-base ping</code>, <code>http-ping</code>, <code>traceroute</code>, <code>route</code>, <code>connections</code>, <code>interface</code>, <code>port-scan</code>, <code>bandwidth-test</code>, <code>domain-info</code>) and DNS/HTTP/TLS checks.</p>
        <p>Quick action chips switch tools instantly. Monitorable probes such as <code>network-base http-ping</code>, <code>network-base ping</code>, <code>network-base latency-trend</code>, <code>network-base bandwidth-test</code>, <code>monitor http/tcp/cert</code> can be added to <strong>Monitoring charts</strong>: the scheduler runs them on an interval, records observations and renders a live chart. Charts can be dragged or moved with the arrow buttons, assigned to groups, edited, run immediately, saved as a layout and reset to the default layout. Live chart refresh is configured in Settings.</p>
      </div></section>
      <section class="card"><div class="card-head"><h2>${icon("pipeline")} Pipelines</h2></div><div class="card-body">
        <p>Build sequential command chains, edit each step with the same typed forms, set labels, retries (0–5) and per-step or pipeline timeouts, and stop on first error when enabled.</p>
        <p>Later steps read earlier results with templates: <code>{{steps.0.data.0.field}}</code> or <code>{{steps.0.stdout}}</code>. Pipeline runs show per-step attempts, durations and structured results.</p>
      </div></section>
      <section class="card"><div class="card-head"><h2>${icon("report")} Reports</h2></div><div class="card-body">
        <p>Any command supporting output formats and <code>--save</code> can generate a stored report. Choose <code>html</code>, <code>html_table</code>, <code>json</code>, <code>csv</code> or <code>markdown</code>; artifacts are kept in the configured reports directory and can be previewed, downloaded or deleted from the Reports view.</p>
        <p>Report generation writes atomically, logs an audit event and returns the command result on failure.</p>
      </div></section>
      <section class="card"><div class="card-head"><h2>${icon("download")} Export & integrations</h2></div><div class="card-body">
        <p>Every command result has an <strong>Export</strong> control next to Copy/Download. Convert directly to Grafana-importable dashboard JSON, Prometheus exposition metrics, JSON, CSV, Markdown or YAML. The chosen format downloads immediately and is also recorded in the activity log.</p>
        <p>Prometheus output includes command success, duration, exit code and flattened numeric result metrics with identifier labels and probe latency/success gauges. Grafana dashboards include stat panels, a metrics time-series panel and a Markdown result preview using a Prometheus datasource variable.</p>
      </div></section>
      <section class="card"><div class="card-head"><h2>${icon("settings")} Dashboard settings</h2></div><div class="card-body">
        <p>The <strong>Settings</strong> tab stores preferences server-side: theme, compact density, showing charts, reduce motion, default start view, auto-refresh interval, result table and chart point limits, history/log defaults, destructive-action confirmations, command timeout, default export/report formats, monitoring chart history window and live chart refresh interval. Previews update immediately, unsaved changes are highlighted, and saving persists to owner-readable <code>preferences.json</code> in the dashboard state directory.</p>
      </div></section>
      <section class="card"><div class="card-head"><h2>${icon("shield")} Security & deployment</h2></div><div class="card-body">
        <p>Open the <a href="#owasp">OWASP 2026</a> view for a live self-audit across OWASP Top 10:2025, GenAI LLM 2026 and Agentic Applications 2026. Create a dashboard user (password + TOTP) before exposing the dashboard; the sign-in form appears only when a valid user exists:</p>
        <pre><code>nadzoring web auth setup --username admin
nadzoring web serve --host 127.0.0.1 --port 8765
# local development without authentication:
nadzoring web serve --debug</code></pre>
        <p>The server binds loopback by default. Remote binding requires <code>--allow-remote</code> and configured auth; <code>--insecure-remote</code> is an explicit unsafe override, and <code>--debug</code> is loopback-only unless combined with it. Put TLS (Caddy/nginx) in front, enable <code>--cookie-secure</code> and keep the auth file readable only by the service user. Sessions are HttpOnly, SameSite=Strict with bounded session storage; state-changing requests require a CSRF token, JSON content type and same-origin <code>Origin</code>/Fetch Metadata checks. Strict CSP, COOP/CORP, no-store API caching, rate-limited login and bounded query limits are enabled by default. Prometheus metrics are served on <code>/metrics</code> and can be protected with a bearer token via <code>NADZORING_METRICS_TOKEN</code>. Docker, Compose, Nginx, Prometheus, Grafana, Kubernetes and systemd deployment assets live in <code>deploy/</code> and are documented in the deployment guide.</p>
      </div></section>
      <section class="card"><div class="card-head"><h2>${icon("command")} Keyboard shortcuts</h2></div><div class="card-body">
        <div class="kbd-list"><kbd>Ctrl / ⌘ + K</kbd><span>Global search palette (views and commands)</span><kbd>Ctrl / ⌘ + Enter</kbd><span>Run command from console or monitoring form</span><kbd>?</kbd><span>Open help</span><kbd>Esc</kbd><span>Close dialogs</span></div>
        <p>Search also works inside the command picker, result tables, history records, activity filters and the command reference below.</p>
      </div></section>
    </div>
    <section class="card" style="margin-top:14px">
      <div class="card-head"><h2>${icon("search")} Command reference</h2><div class="filters"><input id="help-command-search" type="search" placeholder="Search ${state.commands.length} commands…" value="${esc(state.helpFilter)}"></div></div>
      <div class="card-body"><div class="help-command-list" id="help-command-list"></div></div>
    </section>`;
  renderHelpCommandList();
  $("#help-command-search")?.addEventListener("input", (event) => {
    state.helpFilter = event.target.value;
    renderHelpCommandList();
  });
}


const SETTINGS_VIEW_OPTIONS = [
  ["dashboard", "Dashboard"],
  ["monitoring", "Network monitoring"],
  ["console", "Command console"],
  ["crypto", "Cryptography"],
  ["pipelines", "Pipelines"],
  ["reports", "Reports"],
  ["history", "Observation history"],
  ["logs", "Activity log"],
  ["owasp", "OWASP Top 10"],
  ["tools", "External tools"],
  ["automation", "Automation"],
  ["mcp", "MCP server"],
  ["help", "Help"],
];

const SETTINGS_LANGUAGE_OPTIONS = [
  ["en", "English"],
  ["ru", "Русский"],
];

const SETTINGS_ACCENT_OPTIONS = [
  ["default", "Graphite"],
  ["blue", "Blue"],
  ["teal", "Teal"],
  ["violet", "Violet"],
  ["amber", "Amber"],
  ["rose", "Rose"],
  ["emerald", "Emerald"],
  ["indigo", "Indigo"],
];

const SETTINGS_SCALE_OPTIONS = [[90, "90%"], [100, "100%"], [110, "110%"], [120, "120%"]];
const SETTINGS_CORNER_OPTIONS = [["sharp", "Sharp"], ["default", "Default"], ["round", "Round"]];

function settingsDefaults() {
  return state.preferencesDefaults || {
    theme: "dark",
    accent: "default",
    language: "en",
    default_view: "dashboard",
    run_timeout: 120,
    auto_refresh_seconds: 0,
    table_rows: 250,
    compact: false,
    show_charts: true,
    default_export_format: "json",
    monitoring_history_hours: 24,
    monitoring_refresh_seconds: 5,
    history_default_hours: 24,
    logs_default_limit: 200,
    default_report_format: "html",
    confirm_destructive: true,
    chart_points: 120,
    reduce_motion: false,
    retention_days: 0,
    max_pipeline_runs: 100,
    max_artifact_mb: 100,
    crypto_mode: false,
    crypto_symmetric_cipher: "aes-256-gcm",
    crypto_key_algorithm: "rsa",
    crypto_rsa_bits: 2048,
    crypto_ec_curve: "secp256r1",
    crypto_hash_algorithm: "sha256",
    crypto_cert_days: 365,
    crypto_tls_min_version: "1.2",
    crypto_require_pfs: true,
    crypto_min_key_bits: 2048,
    crypto_allowed_hashes: ["sha256", "sha384", "sha512"],
    crypto_ssh_algorithm: "ed25519",
    ui_scale: 100,
    corner_style: "default",
    sidebar_collapsed: false,
    ui_animations: true,
    show_header_tabs: true,
    encrypt_pipelines: false,
    encrypt_results: false,
  };
}

function settingsCurrent() {
  return state.preferences || settingsDefaults();
}

function applySettingsPreview(preferences) {
  applyLanguage(preferences.language || "en");
  applyTheme(preferences.theme, false);
  applyAccent(preferences.accent, false);
  document.documentElement.dataset.density = preferences.compact ? "compact" : "comfortable";
  document.documentElement.dataset.scale = String(preferences.ui_scale || 100);
  document.documentElement.dataset.corners = preferences.corner_style || "default";
  document.documentElement.dataset.animations = preferences.ui_animations === false ? "off" : "on";
  document.documentElement.classList.toggle("hide-charts", preferences.show_charts === false);
  document.documentElement.classList.toggle("hide-header-tabs", preferences.show_header_tabs === false);
  document.documentElement.classList.toggle("reduce-motion", Boolean(preferences.reduce_motion));
  if (typeof setSidebarCollapsed === "function") setSidebarCollapsed(Boolean(preferences.sidebar_collapsed), false);
  if (typeof renderWorkspaceTabs === "function") renderWorkspaceTabs();
}

function fillSettingsForm(preferences) {
  const theme = document.querySelector(`input[name="setting-theme"][value="${preferences.theme}"]`);
  if (theme) theme.checked = true;
  const currentAccent = preferences.accent || "default";
  const isCustomAccent = /^#[0-9a-f]{6}$/i.test(currentAccent);
  const accent = document.querySelector(`input[name="setting-accent"][value="${isCustomAccent ? "custom" : currentAccent}"]`);
  if (accent) accent.checked = true;
  const accentColor = $("#setting-accent-custom");
  if (accentColor) accentColor.value = isCustomAccent ? currentAccent : "#3b82f6";
  const customSwatch = $(".accent-custom-option .accent-swatch");
  if (customSwatch) customSwatch.style.setProperty("--custom", accentColor?.value || "#3b82f6");
  const language = $("#setting-language");
  if (language) language.value = preferences.language || "en";
  const retentionDays = $("#setting-retention-days");
  if (retentionDays) retentionDays.value = preferences.retention_days ?? 0;
  const maxRuns = $("#setting-max-pipeline-runs");
  if (maxRuns) maxRuns.value = preferences.max_pipeline_runs ?? 100;
  const maxArtifacts = $("#setting-max-artifact-mb");
  if (maxArtifacts) maxArtifacts.value = preferences.max_artifact_mb ?? 100;
  const compact = $("#setting-compact");
  if (compact) compact.checked = Boolean(preferences.compact);
  const charts = $("#setting-show-charts");
  if (charts) charts.checked = preferences.show_charts !== false;
  const view = $("#setting-default-view");
  if (view) view.value = preferences.default_view || "dashboard";
  const refresh = $("#setting-auto-refresh");
  if (refresh) refresh.value = String(preferences.auto_refresh_seconds || 0);
  const rows = $("#setting-table-rows");
  if (rows) rows.value = String(preferences.table_rows || 250);
  const timeout = $("#setting-run-timeout");
  if (timeout) timeout.value = preferences.run_timeout ?? 120;
  const format = $("#setting-export-format");
  if (format) format.value = preferences.default_export_format || "json";
  const historyHours = $("#setting-monitoring-hours");
  if (historyHours) historyHours.value = String(preferences.monitoring_history_hours || 24);
  const monitoringRefresh = $("#setting-monitoring-refresh");
  if (monitoringRefresh) monitoringRefresh.value = String(preferences.monitoring_refresh_seconds ?? 5);
  const reduceMotion = $("#setting-reduce-motion");
  if (reduceMotion) reduceMotion.checked = Boolean(preferences.reduce_motion);
  const historyDefault = $("#setting-history-hours");
  if (historyDefault) historyDefault.value = String(preferences.history_default_hours || 24);
  const logsDefault = $("#setting-logs-limit");
  if (logsDefault) logsDefault.value = String(preferences.logs_default_limit || 200);
  const chartPoints = $("#setting-chart-points");
  if (chartPoints) chartPoints.value = String(preferences.chart_points || 120);
  const confirmDestructive = $("#setting-confirm-destructive");
  if (confirmDestructive) confirmDestructive.checked = preferences.confirm_destructive !== false;
  const cryptoMode = $("#setting-crypto-mode");
  if (cryptoMode) cryptoMode.checked = Boolean(preferences.crypto_mode);
  const cryptoFields = [
    ["setting-crypto-cipher", preferences.crypto_symmetric_cipher || "aes-256-gcm"],
    ["setting-crypto-key-algorithm", preferences.crypto_key_algorithm || "rsa"],
    ["setting-crypto-rsa-bits", preferences.crypto_rsa_bits ?? 2048],
    ["setting-crypto-ec-curve", preferences.crypto_ec_curve || "secp256r1"],
    ["setting-crypto-hash", preferences.crypto_hash_algorithm || "sha256"],
    ["setting-crypto-cert-days", preferences.crypto_cert_days ?? 365],
    ["setting-crypto-tls-version", preferences.crypto_tls_min_version || "1.2"],
    ["setting-crypto-min-key-bits", preferences.crypto_min_key_bits ?? 2048],
    ["setting-crypto-ssh-algorithm", preferences.crypto_ssh_algorithm || "ed25519"],
  ];
  for (const [id, value] of cryptoFields) {
    const field = $(`#${id}`);
    if (field) field.value = String(value);
  }
  const requirePfs = $("#setting-crypto-require-pfs");
  if (requirePfs) requirePfs.checked = preferences.crypto_require_pfs !== false;
  const allowedHashes = Array.isArray(preferences.crypto_allowed_hashes)
    ? preferences.crypto_allowed_hashes
    : ["sha256", "sha384", "sha512"];
  document.querySelectorAll('input[name="setting-crypto-allowed-hashes"]').forEach((input) => {
    input.checked = allowedHashes.includes(input.value);
  });
  const cryptoError = $("#setting-crypto-error");
  if (cryptoError) cryptoError.textContent = "";
  $("#setting-crypto-cert-days")?.classList.remove("invalid");
  $("#setting-crypto-min-key-bits")?.classList.remove("invalid");
  const uiScale = $("#setting-ui-scale");
  if (uiScale) uiScale.value = String(preferences.ui_scale || 100);
  const cornerStyle = $("#setting-corner-style");
  if (cornerStyle) cornerStyle.value = preferences.corner_style || "default";
  const sidebarCollapsed = $("#setting-sidebar-collapsed");
  if (sidebarCollapsed) sidebarCollapsed.checked = Boolean(preferences.sidebar_collapsed);
  const uiAnimations = $("#setting-ui-animations");
  if (uiAnimations) uiAnimations.checked = preferences.ui_animations !== false;
  const headerTabs = $("#setting-show-header-tabs");
  if (headerTabs) headerTabs.checked = preferences.show_header_tabs !== false;
  const encryptPipelines = $("#setting-encrypt-pipelines");
  if (encryptPipelines) encryptPipelines.checked = Boolean(preferences.encrypt_pipelines);
  const encryptResults = $("#setting-encrypt-results");
  if (encryptResults) encryptResults.checked = Boolean(preferences.encrypt_results);
  const reportFormat = $("#setting-report-format");
  if (reportFormat) reportFormat.value = preferences.default_report_format || "html";
  const error = $("#setting-timeout-error");
  if (error) error.textContent = "";
  $("#setting-run-timeout")?.classList.remove("invalid");
}

function readSettingsForm() {
  const checkedTheme = document.querySelector('input[name="setting-theme"]:checked');
  const checkedAccent = document.querySelector('input[name="setting-accent"]:checked');
  const timeoutInput = $("#setting-run-timeout");
  const timeoutRaw = Number(timeoutInput?.value);
  const timeoutError = !Number.isFinite(timeoutRaw) || timeoutRaw < 1 || timeoutRaw > 600
    ? "Default timeout must be a number from 1 to 600 seconds"
    : "";
  const errorNode = $("#setting-timeout-error");
  if (errorNode) errorNode.textContent = timeoutError;
  timeoutInput?.classList.toggle("invalid", Boolean(timeoutError));
  if (timeoutError) {
    return { error: timeoutError };
  }
  let accent = checkedAccent ? checkedAccent.value : "default";
  if (accent === "custom") accent = ($("#setting-accent-custom")?.value || "#3b82f6").toLowerCase();
  const retentionDays = Number($("#setting-retention-days")?.value ?? 0);
  const maxRuns = Number($("#setting-max-pipeline-runs")?.value ?? 100);
  const maxArtifacts = Number($("#setting-max-artifact-mb")?.value ?? 100);
  const retentionError = !Number.isInteger(retentionDays) || retentionDays < 0 || retentionDays > 3650
    ? "Retention days must be an integer from 0 to 3650"
    : !Number.isInteger(maxRuns) || maxRuns < 1 || maxRuns > 1000
      ? "Maximum pipeline runs must be an integer from 1 to 1000"
      : !Number.isInteger(maxArtifacts) || maxArtifacts < 1 || maxArtifacts > 10240
        ? "Artifact budget must be an integer from 1 to 10240 MB"
        : "";
  const retentionErrorNode = $("#setting-retention-error");
  if (retentionErrorNode) retentionErrorNode.textContent = retentionError;
  if (retentionError) {
    return { error: retentionError };
  }
  const certDays = Number($("#setting-crypto-cert-days")?.value ?? 365);
  const minKeyBits = Number($("#setting-crypto-min-key-bits")?.value ?? 2048);
  const allowedHashNodes = [...document.querySelectorAll('input[name="setting-crypto-allowed-hashes"]:checked')];
  const cryptoError = !Number.isInteger(certDays) || certDays < 1 || certDays > 3650
    ? "Certificate validity must be an integer from 1 to 3650 days"
    : !Number.isInteger(minKeyBits) || minKeyBits < 1024 || minKeyBits > 16384
      ? "Minimum key size must be an integer from 1024 to 16384 bits"
      : allowedHashNodes.length === 0
        ? "Select at least one allowed hash algorithm"
        : "";
  const cryptoErrorNode = $("#setting-crypto-error");
  if (cryptoErrorNode) cryptoErrorNode.textContent = cryptoError;
  $("#setting-crypto-cert-days")?.classList.toggle("invalid", cryptoError.includes("Certificate"));
  $("#setting-crypto-min-key-bits")?.classList.toggle("invalid", cryptoError.includes("Minimum key"));
  if (cryptoError) {
    return { error: cryptoError };
  }
  return {
    preferences: {
      theme: checkedTheme ? checkedTheme.value : "dark",
      accent,
      language: $("#setting-language")?.value || "en",
      compact: Boolean($("#setting-compact")?.checked),
      show_charts: Boolean($("#setting-show-charts")?.checked),
      default_view: $("#setting-default-view")?.value || "dashboard",
      auto_refresh_seconds: Number($("#setting-auto-refresh")?.value || 0),
      table_rows: Number($("#setting-table-rows")?.value || 250),
      run_timeout: timeoutRaw,
      default_export_format: $("#setting-export-format")?.value || "json",
      monitoring_history_hours: Number($("#setting-monitoring-hours")?.value || 24),
      monitoring_refresh_seconds: Number($("#setting-monitoring-refresh")?.value ?? 5),
      history_default_hours: Number($("#setting-history-hours")?.value || 24),
      logs_default_limit: Number($("#setting-logs-limit")?.value || 200),
      default_report_format: $("#setting-report-format")?.value || "html",
      confirm_destructive: Boolean($("#setting-confirm-destructive")?.checked),
      crypto_mode: Boolean($("#setting-crypto-mode")?.checked),
      chart_points: Number($("#setting-chart-points")?.value || 120),
      reduce_motion: Boolean($("#setting-reduce-motion")?.checked),
      retention_days: retentionDays,
      max_pipeline_runs: maxRuns,
      max_artifact_mb: maxArtifacts,
      crypto_symmetric_cipher: $("#setting-crypto-cipher")?.value || "aes-256-gcm",
      crypto_key_algorithm: $("#setting-crypto-key-algorithm")?.value || "rsa",
      crypto_rsa_bits: Number($("#setting-crypto-rsa-bits")?.value || 2048),
      crypto_ec_curve: $("#setting-crypto-ec-curve")?.value || "secp256r1",
      crypto_hash_algorithm: $("#setting-crypto-hash")?.value || "sha256",
      crypto_cert_days: certDays,
      crypto_tls_min_version: $("#setting-crypto-tls-version")?.value || "1.2",
      crypto_require_pfs: Boolean($("#setting-crypto-require-pfs")?.checked),
      crypto_min_key_bits: minKeyBits,
      crypto_allowed_hashes: allowedHashNodes.map((input) => input.value),
      crypto_ssh_algorithm: $("#setting-crypto-ssh-algorithm")?.value || "ed25519",
      ui_scale: Number($("#setting-ui-scale")?.value || 100),
      corner_style: $("#setting-corner-style")?.value || "default",
      sidebar_collapsed: Boolean($("#setting-sidebar-collapsed")?.checked),
      ui_animations: $("#setting-ui-animations")?.checked !== false,
      show_header_tabs: $("#setting-show-header-tabs")?.checked !== false,
      encrypt_pipelines: Boolean($("#setting-encrypt-pipelines")?.checked),
      encrypt_results: Boolean($("#setting-encrypt-results")?.checked),
    },
  };
}

function updateSettingsDirtyUI() {
  const node = $("#settings-dirty-state");
  if (node) {
    node.className = `badge ${state.settingsDirty ? "warn" : "muted"}`;
    node.textContent = state.settingsDirty ? "Unsaved changes" : "All changes saved";
  }
  const saveButton = $("#settings-save");
  if (saveButton) saveButton.classList.toggle("btn-primary", state.settingsDirty);
}

async function saveSettings(successMessage = "Settings saved") {
  const { preferences, error } = readSettingsForm();
  if (error) return toast(error, "err");
  const button = $("#settings-save");
  const original = button ? button.innerHTML : "";
  if (button) {
    button.disabled = true;
    button.innerHTML = '<span class="spinner"></span> Saving…';
  }
  try {
    const data = await api("/api/settings", { method: "PUT", body: JSON.stringify(preferences) });
    state.preferencesDefaults = data.defaults || state.preferencesDefaults;
    state.integrations = data.integrations || state.integrations || {};
    state.settingsDirty = false;
    applyPreferences(data.preferences);
    toast(successMessage, "ok");
    renderSettings();
  } catch (saveError) {
    toast(saveError.message, "err");
  } finally {
    if (button && document.contains(button)) {
      button.disabled = false;
      button.innerHTML = original;
    }
  }
}

function optionValues(choices, current) {
  const values = [...choices];
  if (!values.includes(current)) values.push(current);
  return values.sort((a, b) => a - b);
}

function renderSettings() {
  setTitle("Settings");
  state.settingsDirty = false;
  const preferences = settingsCurrent();
  const ui = state.uiState || defaultUiState();
  const settingsTab = ["appearance", "behavior", "crypto", "security", "integrations"].includes(ui.settingsTab) ? ui.settingsTab : "appearance";
  const applySettingsTab = (root, key) => {
    for (const button of $$("[data-settings-tab]", root)) {
      const active = button.dataset.settingsTab === key;
      button.classList.toggle("active", active);
      button.setAttribute("aria-selected", active ? "true" : "false");
    }
    for (const card of $$("[data-settings-group]", root)) {
      card.classList.toggle("hidden", card.dataset.settingsGroup !== key);
    }
  };
  const auth = state.auth || {};
  const formats = state.exportFormats && state.exportFormats.length
    ? state.exportFormats
    : ["json", "csv", "markdown", "yaml", "prometheus", "grafana"];
  const integrations = state.integrations || {};
  const refreshOptions = optionValues([0, 5, 10, 15, 30, 60, 120, 300], Number(preferences.auto_refresh_seconds || 0));
  const monitoringRefreshOptions = optionValues([0, 5, 10, 15, 30, 60, 120, 300], Number(preferences.monitoring_refresh_seconds ?? 5));
  const historyOptions = optionValues([1, 6, 24, 72, 168], Number(preferences.monitoring_history_hours || 24));
  const defaultHistoryOptions = optionValues([1, 6, 24, 72, 168], Number(preferences.history_default_hours || 24));
  const logLimitOptions = optionValues([50, 100, 200, 500], Number(preferences.logs_default_limit || 200));
  const chartPointOptions = optionValues([60, 120, 240, 480], Number(preferences.chart_points || 120));
  const reportFormats = ["html", "html_table", "json", "csv", "markdown"];
  const reportFormatLabels = { html: "HTML", html_table: "HTML table", json: "JSON", csv: "CSV", markdown: "Markdown" };
  const currentReportFormat = reportFormats.includes(preferences.default_report_format) ? preferences.default_report_format : "html";
  if (!reportFormats.includes(currentReportFormat)) reportFormats.push(currentReportFormat);
  $("#view").innerHTML = `
    <div class="page-head">
      <div><h1>${t("view.settings")}</h1><p>Configure appearance, accent colours, language, startup behaviour, refresh, network monitoring, command timeout, retention, tables and exports. Preferences are stored server-side in the dashboard state directory with owner-only permissions.</p></div>
      <div class="page-actions">
        <span class="badge muted" id="settings-dirty-state">All changes saved</span>
        <button class="btn" id="settings-reset" type="button">${icon("refresh")} <span>Reset defaults</span></button>
        <button class="btn" id="settings-save" type="button">${icon("save")} <span>${t("common.save")}</span></button>
      </div>
    </div>
    ${tabsHtml([
      ["appearance", "Appearance", "settings"],
      ["behavior", "Behavior & monitoring", "activity"],
      ["crypto", "Cryptography", "lock"],
      ["security", "Security & storage", "shield"],
      ["integrations", "Integrations", "globe"],
    ], settingsTab, "data-settings-tab", "Settings sections")}
    <div class="settings-grid">
      <section class="card" data-settings-group="appearance">
        <div class="card-head"><h2>${icon("settings")} ${t("settings.appearance")}</h2></div>
        <div class="card-body">
          <div class="setting-row">
            <div><strong>${t("settings.theme")}</strong><span>${t("settings.themeHint")}</span></div>
            <div class="segmented-control" role="radiogroup" aria-label="${t("settings.theme")}">
              <label class="seg-option"><input type="radio" name="setting-theme" value="dark" ${preferences.theme !== "light" ? "checked" : ""}><span>${currentLanguage === "ru" ? "Тёмная" : "Dark"}</span></label>
              <label class="seg-option"><input type="radio" name="setting-theme" value="light" ${preferences.theme === "light" ? "checked" : ""}><span>${currentLanguage === "ru" ? "Светлая" : "Light"}</span></label>
            </div>
          </div>
          <div class="setting-row">
            <div><strong>${t("settings.accent")}</strong><span>${t("settings.accentHint")}</span></div>
            <div class="accent-picker" role="radiogroup" aria-label="${t("settings.accent")}">
              ${SETTINGS_ACCENT_OPTIONS.map(([value, label]) => `<label class="accent-option" title="${label}"><input type="radio" name="setting-accent" value="${value}" aria-label="${label}" ${(!/^#[0-9a-f]{6}$/i.test(preferences.accent || "") && (preferences.accent || "default") === value) ? "checked" : ""}><span class="accent-swatch accent-${value}"></span></label>`).join("")}
              <label class="accent-option accent-custom-option" title="${t("settings.customAccent")}"><input type="radio" name="setting-accent" value="custom" aria-label="${t("settings.customAccent")}" ${/^#[0-9a-f]{6}$/i.test(preferences.accent || "") ? "checked" : ""}><span class="accent-swatch accent-custom"></span></label>
              <input class="accent-color-input" id="setting-accent-custom" type="color" value="${/^#[0-9a-f]{6}$/i.test(preferences.accent || "") ? esc(preferences.accent) : "#3b82f6"}" aria-label="${t("settings.customAccent")}" title="${t("settings.customAccent")}">
            </div>
          </div>
          <div class="setting-row">
            <div><strong>${t("settings.language")}</strong><span>${t("settings.languageHint")}</span></div>
            <select id="setting-language">${SETTINGS_LANGUAGE_OPTIONS.map(([value, label]) => `<option value="${value}" ${(preferences.language || "en") === value ? "selected" : ""}>${esc(label)}</option>`).join("")}</select>
          </div>
          <div class="setting-row">
            <div><strong>Compact density</strong><span>Reduce spacing, padding and table row height</span></div>
            <label class="switch" for="setting-compact"><input id="setting-compact" type="checkbox" ${preferences.compact ? "checked" : ""}><span class="switch-track"></span></label>
          </div>
          <div class="setting-row">
            <div><strong>Show charts</strong><span>Display latency, duration and status charts in supported views</span></div>
            <label class="switch" for="setting-show-charts"><input id="setting-show-charts" type="checkbox" ${preferences.show_charts !== false ? "checked" : ""}><span class="switch-track"></span></label>
          </div>
          <div class="setting-row">
            <div><strong>Reduce motion</strong><span>Disable view animations and transitions for calmer interaction</span></div>
            <label class="switch" for="setting-reduce-motion"><input id="setting-reduce-motion" type="checkbox" ${preferences.reduce_motion ? "checked" : ""}><span class="switch-track"></span></label>
          </div>
          <div class="setting-row">
            <div><strong>Interface scale</strong><span>Scale the whole dashboard between 90% and 120%</span></div>
            <select id="setting-ui-scale">${SETTINGS_SCALE_OPTIONS.map(([value, label]) => `<option value="${value}" ${Number(preferences.ui_scale || 100) === value ? "selected" : ""}>${label}</option>`).join("")}</select>
          </div>
          <div class="setting-row">
            <div><strong>Corner style</strong><span>Control border-radius of cards, inputs and buttons</span></div>
            <select id="setting-corner-style">${SETTINGS_CORNER_OPTIONS.map(([value, label]) => `<option value="${value}" ${(preferences.corner_style || "default") === value ? "selected" : ""}>${label}</option>`).join("")}</select>
          </div>
          <div class="setting-row">
            <div><strong>Collapsed sidebar</strong><span>Start with a compact icon-only sidebar; toggle anytime from the header button</span></div>
            <label class="switch" for="setting-sidebar-collapsed"><input id="setting-sidebar-collapsed" type="checkbox" ${preferences.sidebar_collapsed ? "checked" : ""}><span class="switch-track"></span></label>
          </div>
          <div class="setting-row">
            <div><strong>${t("settings.animations")}</strong><span>${t("settings.animationsHint")}</span></div>
            <label class="switch" for="setting-ui-animations"><input id="setting-ui-animations" type="checkbox" ${preferences.ui_animations !== false ? "checked" : ""}><span class="switch-track"></span></label>
          </div>
          <div class="setting-row">
            <div><strong>${t("settings.headerTabs")}</strong><span>${t("settings.headerTabsHint")}</span></div>
            <label class="switch" for="setting-show-header-tabs"><input id="setting-show-header-tabs" type="checkbox" ${preferences.show_header_tabs !== false ? "checked" : ""}><span class="switch-track"></span></label>
          </div>
        </div>
      </section>
      <section class="card" data-settings-group="behavior">
        <div class="card-head"><h2>${icon("dashboard")} Startup & refresh</h2></div>
        <div class="card-body">
          <div class="setting-row">
            <div><strong>Default view</strong><span>Opened when the dashboard loads without a hash</span></div>
            <select id="setting-default-view">${SETTINGS_VIEW_OPTIONS.map(([value, label]) => `<option value="${value}" ${preferences.default_view === value ? "selected" : ""}>${esc(localizeTitle(label))}</option>`).join("")}</select>
          </div>
          <div class="setting-row">
            <div><strong>Dashboard auto-refresh</strong><span>Reload overview, history, logs and reports in the background when the page is visible and idle</span></div>
            <select id="setting-auto-refresh">${refreshOptions.map((value) => `<option value="${value}" ${Number(preferences.auto_refresh_seconds || 0) === value ? "selected" : ""}>${value === 0 ? "Disabled" : `${value} s`}</option>`).join("")}</select>
          </div>
          <div class="setting-row">
            <div><strong>Result table rows</strong><span>Maximum rows rendered in structured result tables</span></div>
            <select id="setting-table-rows">${[50, 100, 250, 500].map((value) => `<option value="${value}" ${Number(preferences.table_rows || 250) === value ? "selected" : ""}>${value} rows</option>`).join("")}</select>
          </div>
          <div class="setting-row">
            <div><strong>History default window</strong><span>Initial time window loaded by the Observation history view</span></div>
            <select id="setting-history-hours">${defaultHistoryOptions.map((value) => `<option value="${value}" ${Number(preferences.history_default_hours || 24) === value ? "selected" : ""}>${value === 1 ? "1 hour" : `${value} hours`}</option>`).join("")}</select>
          </div>
          <div class="setting-row">
            <div><strong>Activity log limit</strong><span>Default number of events requested by the Activity log view</span></div>
            <select id="setting-logs-limit">${logLimitOptions.map((value) => `<option value="${value}" ${Number(preferences.logs_default_limit || 200) === value ? "selected" : ""}>${value} events</option>`).join("")}</select>
          </div>
          <div class="setting-row">
            <div><strong>Chart points</strong><span>Maximum points retained per history and monitoring series</span></div>
            <select id="setting-chart-points">${chartPointOptions.map((value) => `<option value="${value}" ${Number(preferences.chart_points || 120) === value ? "selected" : ""}>${value} points</option>`).join("")}</select>
          </div>
          <div class="setting-row">
            <div><strong>Confirm destructive actions</strong><span>Ask before deleting charts, pipelines, reports or other stored objects</span></div>
            <label class="switch" for="setting-confirm-destructive"><input id="setting-confirm-destructive" type="checkbox" ${preferences.confirm_destructive !== false ? "checked" : ""}><span class="switch-track"></span></label>
          </div>
        </div>
      </section>
      <section class="card" data-settings-group="behavior">
        <div class="card-head"><h2>${icon("globe")} Network monitoring</h2></div>
        <div class="card-body">
          <div class="setting-row">
            <div><strong>Chart history window</strong><span>Time span shown in monitoring charts and observation charts (1–168 hours)</span></div>
            <select id="setting-monitoring-hours">${historyOptions.map((value) => `<option value="${value}" ${Number(preferences.monitoring_history_hours || 24) === value ? "selected" : ""}>${value === 1 ? "1 hour" : `${value} hours`}</option>`).join("")}</select>
          </div>
          <div class="setting-row">
            <div><strong>Live chart refresh</strong><span>Poll monitoring charts and redraw them while Network monitoring is open</span></div>
            <select id="setting-monitoring-refresh">${monitoringRefreshOptions.map((value) => `<option value="${value}" ${Number(preferences.monitoring_refresh_seconds ?? 5) === value ? "selected" : ""}>${value === 0 ? "Disabled" : `${value} s`}</option>`).join("")}</select>
          </div>
        </div>
      </section>
      <section class="card" data-settings-group="behavior">
        <div class="card-head"><h2>${icon("terminal")} Execution & export</h2></div>
        <div class="card-body">
          <div class="setting-row">
            <div><strong>Default command timeout</strong><span>Applied to command runs, reports and monitoring samples (1–600 seconds)</span></div>
            <div class="setting-control">
              <input id="setting-run-timeout" type="number" min="1" max="600" step="1" value="${esc(preferences.run_timeout ?? 120)}" aria-describedby="setting-timeout-error">
              <span class="field-error" id="setting-timeout-error" aria-live="polite"></span>
            </div>
          </div>
          <div class="setting-row">
            <div><strong>Default export format</strong><span>Preselected in result Export controls</span></div>
            <select id="setting-export-format">${formats.map((value) => `<option value="${esc(value)}" ${preferences.default_export_format === value ? "selected" : ""}>${esc(exportFormatLabel(value))}</option>`).join("")}</select>
          </div>
          <div class="setting-row">
            <div><strong>Default report format</strong><span>Preselected in the report generator when supported</span></div>
            <select id="setting-report-format">${reportFormats.map((value) => `<option value="${esc(value)}" ${currentReportFormat === value ? "selected" : ""}>${esc(reportFormatLabels[value] || value)}</option>`).join("")}</select>
          </div>
        </div>
      </section>
      <section class="card settings-wide" data-settings-group="crypto">
        <div class="card-head"><h2>${icon("lock")} ${t("settings.crypto")}</h2><span class="faint">${t("settings.cryptoHint")}</span></div>
        <div class="card-body">
          <div class="setting-row">
            <div><strong>${t("settings.cryptoMode")}</strong><span>${t("settings.cryptoModeHint")}</span></div>
            <label class="switch" for="setting-crypto-mode"><input id="setting-crypto-mode" type="checkbox" ${preferences.crypto_mode ? "checked" : ""}><span class="switch-track"></span></label>
          </div>
          <div class="setting-row">
            <div><strong>${t("settings.symmetricCipher")}</strong><span>${t("settings.symmetricCipherHint")}</span></div>
            <select id="setting-crypto-cipher">${["aes-256-gcm", "chacha20-poly1305"].map((value) => `<option value="${value}" ${(preferences.crypto_symmetric_cipher || "aes-256-gcm") === value ? "selected" : ""}>${value}</option>`).join("")}</select>
          </div>
          <div class="setting-row">
            <div><strong>${t("settings.keyAlgorithm")}</strong><span>${t("settings.keyAlgorithmHint")}</span></div>
            <div class="retention-controls">
              <select id="setting-crypto-key-algorithm">${["rsa", "ec", "ed25519", "ed448"].map((value) => `<option value="${value}" ${(preferences.crypto_key_algorithm || "rsa") === value ? "selected" : ""}>${value}</option>`).join("")}</select>
              <select id="setting-crypto-rsa-bits">${[2048, 3072, 4096, 8192].map((value) => `<option value="${value}" ${Number(preferences.crypto_rsa_bits || 2048) === value ? "selected" : ""}>RSA ${value}</option>`).join("")}</select>
              <select id="setting-crypto-ec-curve">${["secp256r1", "secp384r1", "secp521r1"].map((value) => `<option value="${value}" ${(preferences.crypto_ec_curve || "secp256r1") === value ? "selected" : ""}>${value}</option>`).join("")}</select>
            </div>
          </div>
          <div class="setting-row">
            <div><strong>${t("settings.hashAlgorithm")}</strong><span>${t("settings.hashAlgorithmHint")}</span></div>
            <select id="setting-crypto-hash">${["sha256", "sha384", "sha512"].map((value) => `<option value="${value}" ${(preferences.crypto_hash_algorithm || "sha256") === value ? "selected" : ""}>${value}</option>`).join("")}</select>
          </div>
          <div class="setting-row">
            <div><strong>${t("settings.sshAlgorithm")}</strong><span>${t("settings.sshAlgorithmHint")}</span></div>
            <select id="setting-crypto-ssh-algorithm">${["ed25519", "rsa"].map((value) => `<option value="${value}" ${(preferences.crypto_ssh_algorithm || "ed25519") === value ? "selected" : ""}>${value}</option>`).join("")}</select>
          </div>
          <div class="setting-row">
            <div><strong>${t("settings.certDays")}</strong><span>${t("settings.certDaysHint")}</span></div>
            <div class="setting-control">
              <input id="setting-crypto-cert-days" type="number" min="1" max="3650" step="1" value="${esc(preferences.crypto_cert_days ?? 365)}" aria-describedby="setting-crypto-error">
              <span class="field-error" id="setting-crypto-error" aria-live="polite"></span>
            </div>
          </div>
          <div class="setting-row">
            <div><strong>${t("settings.tlsMinVersion")}</strong><span>${t("settings.tlsMinVersionHint")}</span></div>
            <div class="retention-controls">
              <select id="setting-crypto-tls-version">${["1.2", "1.3"].map((value) => `<option value="${value}" ${(preferences.crypto_tls_min_version || "1.2") === value ? "selected" : ""}>TLS ${value}</option>`).join("")}</select>
              <label><span>${t("settings.minKeyBits")}</span><input id="setting-crypto-min-key-bits" type="number" min="1024" max="16384" step="256" value="${esc(preferences.crypto_min_key_bits ?? 2048)}"></label>
            </div>
          </div>
          <div class="setting-row">
            <div><strong>${t("settings.requirePfs")}</strong><span>${t("settings.requirePfsHint")}</span></div>
            <label class="switch" for="setting-crypto-require-pfs"><input id="setting-crypto-require-pfs" type="checkbox" ${preferences.crypto_require_pfs !== false ? "checked" : ""}><span class="switch-track"></span></label>
          </div>
          <div class="setting-row">
            <div><strong>${t("settings.allowedHashes")}</strong><span>${t("settings.allowedHashesHint")}</span></div>
            <div class="retention-controls">
              ${["sha256", "sha384", "sha512"].map((value) => `<label class="check-pill"><input type="checkbox" name="setting-crypto-allowed-hashes" value="${value}" ${(Array.isArray(preferences.crypto_allowed_hashes) ? preferences.crypto_allowed_hashes : ["sha256", "sha384", "sha512"]).includes(value) ? "checked" : ""}><span>${value}</span></label>`).join("")}
            </div>
          </div>
        </div>
      </section>
      <section class="card settings-wide" data-settings-group="crypto">
        <div class="card-head"><h2>${icon("key")} ${t("settings.workbench")}</h2><span class="faint">${t("settings.workbenchHint")}</span></div>
        <div class="card-body">
          <div class="auth-note" style="margin-bottom:12px">${icon("shield")}<span>${t("settings.workbenchNote")}</span></div>
          <div class="setting-row">
            <div><strong>${t("settings.symmetricTools")}</strong><span>${t("settings.symmetricToolsHint")}</span></div>
            <div class="crypto-workbench">
              <textarea id="crypto-sym-input" rows="2" placeholder="${t("settings.cryptoTextPlaceholder")}"></textarea>
              <input id="crypto-sym-passphrase" type="password" autocomplete="off" placeholder="${t("settings.passphrasePlaceholder")}">
              <select id="crypto-sym-algorithm">
                <option value="">${t("settings.cipherFromSettings")}</option>
                <option value="aes-256-gcm">aes-256-gcm</option>
                <option value="chacha20-poly1305">chacha20-poly1305</option>
              </select>
              <div class="widget-library-actions">
                <button class="btn btn-sm btn-primary" id="crypto-encrypt-btn" type="button">${icon("lock")} <span>${t("settings.encrypt")}</span></button>
                <button class="btn btn-sm" id="crypto-decrypt-btn" type="button">${icon("key")} <span>${t("settings.decrypt")}</span></button>
                <button class="btn btn-sm" id="crypto-copy-output" type="button">${icon("copy")} <span>${t("common.copy")}</span></button>
              </div>
              <textarea id="crypto-sym-output" rows="3" readonly placeholder="${t("settings.cryptoOutputPlaceholder")}"></textarea>
            </div>
          </div>
          <div class="setting-row">
            <div><strong>${t("settings.keyAndCertTools")}</strong><span>${t("settings.keyAndCertToolsHint")}</span></div>
            <div class="crypto-workbench">
              <div class="widget-library-actions">
                <button class="btn btn-sm" id="crypto-keypair-btn" type="button">${icon("key")} <span>${t("settings.generateKeypair")}</span></button>
                <input id="crypto-cert-cn" type="text" placeholder="example.com" aria-label="Certificate common name">
                <input id="crypto-cert-san" type="text" placeholder="san1.example.com, san2.example.com" aria-label="Certificate SAN list">
                <button class="btn btn-sm" id="crypto-cert-btn" type="button">${icon("file")} <span>${t("settings.createCertificate")}</span></button>
              </div>
              <textarea id="crypto-key-output" rows="4" readonly placeholder="${t("settings.cryptoOutputPlaceholder")}"></textarea>
            </div>
          </div>
        </div>
      </section>
      <section class="card settings-wide" data-settings-group="security">
        <div class="card-head"><h2>${icon("shield")} Security & storage</h2></div>
        <div class="card-body">
          <div class="auth-note" style="margin-bottom:12px">${icon("shield")}<span>${auth.required ? `Signed in as <strong>${esc(auth.username || "admin")}</strong>. Session cookies are HttpOnly and SameSite=Strict${auth.totp_enabled ? ", TOTP is enabled" : ""}. Requests are protected with CSRF tokens, Origin checks and strict security headers.` : "Local loopback mode: authentication is disabled. Run <code>nadzoring web auth setup</code> before exposing the dashboard."}</span></div>
          <div class="setting-row">
            <div><strong>${t("settings.retention")}</strong><span>${t("settings.retentionHint")}</span></div>
            <div class="retention-controls">
              <label><span>${t("settings.retentionDays")}</span><input id="setting-retention-days" type="number" min="0" max="3650" step="1" value="${esc(preferences.retention_days ?? 0)}"></label>
              <label><span>${t("settings.maxRuns")}</span><input id="setting-max-pipeline-runs" type="number" min="1" max="1000" step="1" value="${esc(preferences.max_pipeline_runs ?? 100)}"></label>
              <label><span>${t("settings.maxArtifacts")}</span><input id="setting-max-artifact-mb" type="number" min="1" max="10240" step="1" value="${esc(preferences.max_artifact_mb ?? 100)}"></label>
              <button class="btn btn-sm" id="settings-prune-now" type="button">${icon("trash")} <span>${t("settings.pruneNow")}</span></button>
              <span class="field-error" id="setting-retention-error" aria-live="polite"></span>
            </div>
          </div>
          <div class="setting-row">
            <div><strong>${t("settings.encryptPipelines")}</strong><span>${t("settings.encryptPipelinesHint")}</span></div>
            <label class="switch" for="setting-encrypt-pipelines"><input id="setting-encrypt-pipelines" type="checkbox" ${preferences.encrypt_pipelines ? "checked" : ""}><span class="switch-track"></span></label>
          </div>
          <div class="setting-row">
            <div><strong>${t("settings.encryptResults")}</strong><span>${t("settings.encryptResultsHint")}</span></div>
            <label class="switch" for="setting-encrypt-results"><input id="setting-encrypt-results" type="checkbox" ${preferences.encrypt_results ? "checked" : ""}><span class="switch-track"></span></label>
          </div>
          <div class="auth-note" style="margin-bottom:12px">${icon("key")}<span>${t("settings.encryptionKeyNote")}</span></div>
          <div class="setting-row"><div><strong>OWASP Top 10 self-audit</strong><span>Inspect source controls and runtime hardening against OWASP Top 10:2025 + GenAI/Agentic 2026</span></div><a class="btn btn-sm" href="#owasp">Open audit</a></div>
          <div class="setting-row"><div><strong>Activity audit log</strong><span>Review command, monitoring, report, pipeline and login events</span></div><a class="btn btn-sm" href="#logs">Open log</a></div>
          <div class="setting-row"><div><strong>Deployment & security guide</strong><span>Reverse proxy, TLS, systemd and hardening notes</span></div><a class="btn btn-sm" href="#help">Open help</a></div>
          <div class="setting-row"><div><strong>Version</strong><span>Dashboard API and static bundle</span></div><span class="mono faint">v${esc(state.health?.version || "—")}</span></div>
        </div>
      </section>
      <section class="card settings-wide" data-settings-group="integrations">
        <div class="card-head"><h2>${icon("activity")} Integrations & deployment</h2><span class="faint">Prometheus, Grafana, Docker, Nginx, Kubernetes</span></div>
        <div class="card-body">
          <div class="setting-row"><div><strong>Prometheus metrics endpoint</strong><span>Scrape command, history, run and monitoring widget metrics from this dashboard.</span></div><span class="badge ${integrations.metrics_enabled ? "ok" : "muted"}">${integrations.metrics_enabled ? "Enabled" : "Disabled"}</span></div>
          <div class="setting-row"><div><strong>Metrics URL</strong><span>Set as scrape target path in Prometheus; copy the full URL for convenience.</span></div><div class="widget-library-actions"><span class="mono faint">${esc(integrations.metrics_path || "/metrics")}</span><button class="btn btn-sm" id="copy-metrics-url" type="button">${icon("copy")} <span>Copy URL</span></button></div></div>
          <div class="setting-row"><div><strong>Metrics authentication</strong><span>${integrations.metrics_token_required ? "Bearer token required via NADZORING_METRICS_TOKEN or [web].metrics_token." : "No dedicated bearer token configured; dashboard session authentication still applies when enabled."}</span></div><span class="badge ${integrations.metrics_token_configured ? "ok" : "warn"}">${integrations.metrics_token_configured ? "Token configured" : "Token not set"}</span></div>
          <div class="setting-row"><div><strong>Deployment assets</strong><span>Dockerfile, Compose, Nginx, Prometheus, Grafana, Kubernetes and systemd manifests are provided in <code>deploy/</code> with the deployment guide in Sphinx docs.</span></div><a class="btn btn-sm" href="#help">${icon("help")} Deployment guide</a></div>
        </div>
      </section>
    </div>`;
  const updatePreview = () => {
    const { preferences: preview } = readSettingsForm();
    if (preview) applySettingsPreview(preview);
    state.settingsDirty = true;
    updateSettingsDirtyUI();
  };
  $(".settings-grid")?.addEventListener("change", updatePreview);
  $(".settings-grid")?.addEventListener("input", updatePreview);
  $("#setting-accent-custom")?.addEventListener("input", (event) => {
    const custom = document.querySelector('input[name="setting-accent"][value="custom"]');
    if (custom) custom.checked = true;
    const swatch = $(".accent-custom-option .accent-swatch");
    if (swatch) swatch.style.setProperty("--custom", event.target.value);
    updatePreview();
  });
  $("#settings-prune-now")?.addEventListener("click", async () => {
    try {
      const data = await api("/api/retention/prune", { method: "POST", body: "{}" });
      const removed = data.removed || {};
      toast(`${t("settings.pruned")}: ${Object.entries(removed).map(([key, value]) => `${key} ${value}`).join(", ")}`, "ok");
    } catch (error) {
      toast(error.message, "err");
    }
  });
  $("#copy-metrics-url")?.addEventListener("click", () => copyText(`${location.origin}${integrations.metrics_path || "/metrics"}`));
  const setCryptoOutput = (value) => {
    const output = $("#crypto-key-output");
    if (output) output.value = typeof value === "string" ? value : JSON.stringify(value, null, 2);
  };
  const currentCryptoDefaults = () => {
    const { preferences: values, error } = readSettingsForm();
    if (error) {
      toast(error, "err");
      return null;
    }
    return values;
  };
  $("#crypto-encrypt-btn")?.addEventListener("click", async () => {
    const text = $("#crypto-sym-input")?.value || "";
    const passphrase = $("#crypto-sym-passphrase")?.value || "";
    const algorithm = $("#crypto-sym-algorithm")?.value || "";
    const body = { text, passphrase, ...(algorithm ? { algorithm } : {}) };
    try {
      const data = await api("/api/crypto/encrypt", { method: "POST", body: JSON.stringify(body) });
      const output = $("#crypto-sym-output");
      if (output) output.value = data.token;
      toast("Encrypted", "ok");
    } catch (error) {
      toast(error.message, "err");
    }
  });
  $("#crypto-decrypt-btn")?.addEventListener("click", async () => {
    const token = (($("#crypto-sym-input")?.value || "") || ($("#crypto-sym-output")?.value || "")).trim();
    const passphrase = $("#crypto-sym-passphrase")?.value || "";
    try {
      const data = await api("/api/crypto/decrypt", { method: "POST", body: JSON.stringify({ token, passphrase }) });
      const output = $("#crypto-sym-output");
      if (output) output.value = data.plaintext;
      toast("Decrypted", "ok");
    } catch (error) {
      toast(error.message, "err");
    }
  });
  $("#crypto-copy-output")?.addEventListener("click", () => {
    const output = $("#crypto-sym-output");
    if (output) copyText(output.value || "");
  });
  $("#crypto-keypair-btn")?.addEventListener("click", async () => {
    const values = currentCryptoDefaults();
    if (!values) return;
    try {
      const data = await api("/api/crypto/keypair", {
        method: "POST",
        body: JSON.stringify({
          algorithm: values.crypto_key_algorithm,
          key_size: values.crypto_rsa_bits,
          curve: values.crypto_ec_curve,
        }),
      });
      setCryptoOutput(data);
      toast("Key pair generated", "ok");
    } catch (error) {
      toast(error.message, "err");
    }
  });
  $("#crypto-cert-btn")?.addEventListener("click", async () => {
    const values = currentCryptoDefaults();
    if (!values) return;
    const commonName = ($("#crypto-cert-cn")?.value || "").trim();
    const san = ($("#crypto-cert-san")?.value || "").split(",").map((item) => item.trim()).filter(Boolean);
    try {
      const data = await api("/api/crypto/certificate", {
        method: "POST",
        body: JSON.stringify({
          common_name: commonName,
          ...(san.length ? { san } : {}),
          days: values.crypto_cert_days,
          algorithm: values.crypto_key_algorithm,
          key_size: values.crypto_rsa_bits,
          curve: values.crypto_ec_curve,
          hash_algorithm: values.crypto_hash_algorithm,
        }),
      });
      setCryptoOutput(data);
      toast("Certificate created", "ok");
    } catch (error) {
      toast(error.message, "err");
    }
  });
  const settingsTabs = $(".tabs[aria-label='Settings sections']");
  settingsTabs?.addEventListener("click", (event) => {
    const tab = event.target.closest("[data-settings-tab]");
    if (!tab) return;
    const key = tab.dataset.settingsTab;
    persistUiState({ settingsTab: key });
    applySettingsTab($("#view"), key);
  });
  applySettingsTab($("#view"), settingsTab);
  $("#settings-save")?.addEventListener("click", () => saveSettings());
  $("#settings-reset")?.addEventListener("click", async () => {
    const defaults = settingsDefaults();
    fillSettingsForm(defaults);
    applySettingsPreview(defaults);
    await saveSettings("Defaults restored");
  });
  updateSettingsDirtyUI();
}
