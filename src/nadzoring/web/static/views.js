"use strict";

function groupIcon(group) {
  const map = {
    dns: "layers",
    "network-base": "activity",
    security: "shield",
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
        .map((group) => `<a class="group-card" href="#console?group=${encodeURIComponent(group.name)}">${icon(groupIcon(group.name))}<span><strong>${esc(group.name)}</strong><span>${group.count} commands</span></span></a>`)
        .join("")}</div></div>
    </section>`;
  $("#dash-open-console")?.addEventListener("click", () => navigate("#console"));
  $("#dash-new-report")?.addEventListener("click", () => openReportModal());
}

function isFavoriteCommand(id) {
  return state.favoriteCommands.includes(id);
}

function persistOpenSection(sectionId, open) {
  const sections = new Set(state.uiState.open_sections || []);
  if (open) sections.add(sectionId);
  else sections.delete(sectionId);
  queueUIStateSave({ open_sections: Array.from(sections) });
}

function toggleFavoriteCommand(id, refreshList = true) {
  if (!id) return;
  if (isFavoriteCommand(id)) state.favoriteCommands = state.favoriteCommands.filter((item) => item !== id);
  else state.favoriteCommands = [id, ...state.favoriteCommands].slice(0, 50);
  queueUIStateSave({ favorite_commands: [...state.favoriteCommands] });
  const active = isFavoriteCommand(id);
  $$(`[data-favorite="${CSS.escape(id)}"]`).forEach((button) => {
    button.classList.toggle("active", active);
    button.setAttribute("aria-pressed", active ? "true" : "false");
    const label = active ? t("console.favorite_remove") : t("console.favorite_add");
    button.setAttribute("title", label);
    button.setAttribute("aria-label", label);
    const text = button.querySelector("span");
    if (text) text.textContent = active ? t("console.favorite_remove") : t("console.favorite_add");
  });
  if (refreshList && state.view === "console" && state.consoleListMode === "favorites") {
    const list = $("#picker-list");
    const scrollTop = list ? list.scrollTop : 0;
    if (list) list.innerHTML = commandPickerRows(state.commands);
    requestAnimationFrame(() => { if (list) list.scrollTop = scrollTop; });
  }
}

function rememberCommand(id) {
  if (!id || !state.byId.has(id)) return;
  state.recentCommands = [id, ...state.recentCommands.filter((item) => item !== id)].slice(0, 30);
  queueUIStateSave({ recent_commands: [...state.recentCommands] });
}

function consoleListModeLabel() {
  if (state.consoleListMode === "favorites") return t("console.favorites");
  if (state.consoleListMode === "recent") return t("console.recent");
  return t("console.all");
}

function commandPickerRows(commands) {
  const query = state.pickerFilter.trim().toLowerCase();
  let source = commands;
  if (state.consoleListMode === "favorites") source = state.favoriteCommands.map((id) => state.byId.get(id)).filter(Boolean);
  else if (state.consoleListMode === "recent") source = state.recentCommands.map((id) => state.byId.get(id)).filter(Boolean);
  const filtered = source.filter((command) => {
    if (state.pickerGroup && command.group !== state.pickerGroup) return false;
    if (!query) return true;
    return `${command.id} ${command.help}`.toLowerCase().includes(query);
  });
  if (!filtered.length) {
    if (state.consoleListMode === "favorites" && !state.favoriteCommands.length) return `<div class="empty">${esc(t("console.favorites_empty"))}</div>`;
    if (state.consoleListMode === "recent" && !state.recentCommands.length) return `<div class="empty">${esc(t("console.recent_empty"))}</div>`;
    return `<div class="empty">${esc(t("console.no_match"))}</div>`;
  }
  let currentGroup = null;
  const html = [];
  if (state.consoleListMode !== "all") html.push(`<div class="picker-group">${esc(consoleListModeLabel())}</div>`);
  for (const command of filtered) {
    if (state.consoleListMode === "all" && command.group !== currentGroup) {
      currentGroup = command.group;
      html.push(`<div class="picker-group">${esc(currentGroup)}</div>`);
    }
    const active = command.id === state.selectedCommandId;
    const favorite = isFavoriteCommand(command.id);
    const favLabel = favorite ? t("console.favorite_remove") : t("console.favorite_add");
    html.push(`<div class="picker-row"><button class="picker-item ${active ? "active" : ""}" data-command="${esc(command.id)}" aria-current="${active ? "true" : "false"}" title="${esc(command.short_help || command.help)}"><span>${esc(command.name)}</span>${command.long_running ? '<span class="tag">loop</span>' : ""}</button><button class="picker-fav ${favorite ? "active" : ""}" type="button" data-favorite="${esc(command.id)}" aria-pressed="${favorite ? "true" : "false"}" title="${esc(favLabel)}" aria-label="${esc(favLabel)}">${icon("star")}</button></div>`);
  }
  return html.join("");
}

function commandHelpDetails(command) {
  const params = command.params.filter((param) => !param.hidden);
  const rows = params.map((param) => {
    const defaultText = param.default === null || param.default === undefined ? "—" : Array.isArray(param.default) ? JSON.stringify(param.default) : String(param.default);
    return `<tr><td><code>${esc(paramLabelText(param))}</code></td><td>${esc(paramTypeLabel(param))}</td><td>${param.required ? "yes" : "no"}</td><td><code>${esc(defaultText)}</code></td><td>${esc(param.help || "")}</td></tr>`;
  }).join("");
  const open = (state.uiState.open_sections || []).includes("console-help") ? " open" : "";
  return `<details class="help-details" data-persist-section="console-help"${open}><summary>${icon("help")} ${esc(t("console.help_summary"))}</summary><div class="help-body"><p>${esc(command.help || command.short_help || "No description.")}</p>${rows ? `<div class="table-wrap"><table class="help-table"><thead><tr><th>Parameter</th><th>Type</th><th>Required</th><th>Default</th><th>Description</th></tr></thead><tbody>${rows}</tbody></table></div>` : ""}</div></details>`;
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
    return `<div class="empty" style="padding:56px 18px">${icon("terminal")}<p>${esc(t("console.select_prompt"))}</p><p class="faint">${esc(t("console.select_hint"))}</p><p class="faint">${esc(t("console.keys_hint"))}</p></div>`;
  }
  const favorite = isFavoriteCommand(selected.id);
  const favLabel = favorite ? t("console.favorite_remove") : t("console.favorite_add");
  return `
    <div class="card-head"><h2>${icon("terminal")} <span class="mono">${esc(selected.id)}</span></h2><div class="command-head-actions"><div class="command-head-meta">${commandBadges(selected)}</div><button class="btn btn-sm console-fav-btn ${favorite ? "active" : ""}" id="console-favorite" type="button" data-favorite="${esc(selected.id)}" aria-pressed="${favorite ? "true" : "false"}" title="${esc(favLabel)}">${icon("star")} <span>${esc(favLabel)}</span></button></div></div>
    <div class="card-body">
      ${selected.help ? `<p class="param-help">${esc(selected.help.split("\n")[0])}</p>` : ""}
      ${commandHelpDetails(selected)}
      ${commandForm(selected, { prefix: "", resultId: "console-result", result: state.result })}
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
    onSuccess: () => rememberCommand(selected.id),
  });
  $("#console-favorite")?.addEventListener("click", () => toggleFavoriteCommand(selected.id));
  const details = $("#console-main [data-persist-section]");
  details?.addEventListener("toggle", () => persistOpenSection(details.dataset.persistSection, details.open));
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
  bindConsoleForm(selected);
}

function renderConsole() {
  const route = parseRoute();
  const queryCommand = route.params.get("cmd");
  const queryGroup = route.params.get("group");
  if (queryGroup) state.pickerGroup = queryGroup;
  if (queryCommand && state.byId.has(queryCommand)) {
    if (state.selectedCommandId !== queryCommand) {
      state.selectedCommandId = queryCommand;
      state.result = null;
    }
  }
  if (state.selectedCommandId && !state.byId.has(state.selectedCommandId)) state.selectedCommandId = null;
  setTitle(t("console.title"));
  const selected = state.byId.get(state.selectedCommandId);
  const groupsOptions = [`<option value="">${esc(t("console.all_groups"))}</option>`, ...state.groups.map((group) => `<option value="${esc(group.name)}" ${state.pickerGroup === group.name ? "selected" : ""}>${esc(group.name)} (${group.count})</option>`)].join("");
  const modeButton = (mode, label) => `<button class="picker-mode ${state.consoleListMode === mode ? "active" : ""}" type="button" data-list-mode="${mode}" aria-pressed="${state.consoleListMode === mode ? "true" : "false"}">${esc(label)}</button>`;
  $("#view").innerHTML = `
    <div class="page-head">
      <div><h1>${esc(t("console.title"))}</h1><p>${esc(t("console.subtitle"))}</p></div>
      ${state.pickerGroup ? `<button class="btn btn-ghost" id="clear-group">${icon("x")} ${esc(state.pickerGroup)}</button>` : ""}
    </div>
    <div class="console">
      <aside class="card picker">
        <div class="search-box">${icon("search")}<input id="command-search" type="search" placeholder="${esc(t("console.search", { count: state.commands.length }))}" value="${esc(state.pickerFilter)}" autocomplete="off"></div>
        <div class="picker-modes" role="group" aria-label="${esc(t("common.filters"))}">
          ${modeButton("all", t("console.all"))}${modeButton("favorites", t("console.favorites"))}${modeButton("recent", t("console.recent"))}
        </div>
        <div class="picker-tools"><select id="picker-group" aria-label="Filter commands by group">${groupsOptions}</select></div>
        <div class="picker-list" id="picker-list">${commandPickerRows(state.commands)}</div>
        <div class="picker-hint">${esc(t("console.keys_hint"))}</div>
      </aside>
      <div class="split-resizer" id="console-resizer" role="separator" aria-orientation="vertical" aria-label="Resize command list" tabindex="0"></div>
      <section class="card" id="console-main">${consoleMainHtml(selected)}</section>
    </div>`;
  const pickerList = $("#picker-list");
  const searchInput = $("#command-search");
  const updateList = (resetScroll = true) => {
    if (!pickerList) return;
    pickerList.innerHTML = commandPickerRows(state.commands);
    if (resetScroll) {
      pickerList.scrollTop = 0;
      queueUIStateSave({ console_scroll: 0 }, 400);
    }
  };
  searchInput?.addEventListener("input", (event) => {
    state.pickerFilter = event.target.value;
    queueUIStateSave({ console_picker_filter: state.pickerFilter }, 400);
    updateList(true);
  });
  searchInput?.addEventListener("keydown", (event) => {
    if (event.key === "ArrowDown") {
      event.preventDefault();
      pickerList?.querySelector(".picker-item")?.focus();
    } else if (event.key === "Escape" && searchInput.value) {
      event.preventDefault();
      searchInput.value = "";
      state.pickerFilter = "";
      queueUIStateSave({ console_picker_filter: "" }, 300);
      updateList(true);
    }
  });
  $("#picker-group")?.addEventListener("change", (event) => {
    state.pickerGroup = event.target.value;
    queueUIStateSave({ console_picker_group: state.pickerGroup });
    updateList(true);
  });
  $(".picker-modes")?.addEventListener("click", (event) => {
    const button = event.target.closest("[data-list-mode]");
    if (!button) return;
    state.consoleListMode = button.dataset.listMode;
    queueUIStateSave({ console_list_mode: state.consoleListMode });
    $$(".picker-mode").forEach((item) => {
      const active = item.dataset.listMode === state.consoleListMode;
      item.classList.toggle("active", active);
      item.setAttribute("aria-pressed", active ? "true" : "false");
    });
    updateList(true);
  });
  pickerList?.addEventListener("scroll", () => {
    if (!pickerList) return;
    queueUIStateSave({ console_scroll: Math.round(pickerList.scrollTop) }, 500);
  });
  pickerList?.addEventListener("click", (event) => {
    const favoriteButton = event.target.closest("[data-favorite]");
    if (favoriteButton) {
      event.preventDefault();
      event.stopPropagation();
      toggleFavoriteCommand(favoriteButton.dataset.favorite);
      return;
    }
    const button = event.target.closest("[data-command]");
    if (!button) return;
    const commandId = button.dataset.command;
    if (state.selectedCommandId === commandId) return;
    state.selectedCommandId = commandId;
    state.result = null;
    rememberCommand(commandId);
    queueUIStateSave({ console_selected_command: commandId }, 150);
    const params = new URLSearchParams();
    params.set("cmd", commandId);
    if (state.pickerGroup) params.set("group", state.pickerGroup);
    history.replaceState(null, "", `#console?${params.toString()}`);
    updateConsoleSelection();
  });
  pickerList?.addEventListener("keydown", (event) => {
    if (!["ArrowDown", "ArrowUp", "Home", "End"].includes(event.key)) return;
    const items = $$(".picker-item", pickerList);
    if (!items.length) return;
    const currentIndex = items.indexOf(document.activeElement);
    let nextIndex = 0;
    if (event.key === "End") nextIndex = items.length - 1;
    else if (event.key === "ArrowDown") nextIndex = currentIndex < 0 ? 0 : Math.min(items.length - 1, currentIndex + 1);
    else if (event.key === "ArrowUp") nextIndex = currentIndex < 0 ? items.length - 1 : Math.max(0, currentIndex - 1);
    event.preventDefault();
    items[nextIndex]?.focus();
  });
  $("#clear-group")?.addEventListener("click", () => {
    state.pickerGroup = "";
    queueUIStateSave({ console_picker_group: "" });
    updateList(true);
    if (state.pickerGroup === "") history.replaceState(null, "", state.selectedCommandId ? `#console?cmd=${encodeURIComponent(state.selectedCommandId)}` : "#console");
  });
  initColumnResizer($("#console-resizer"), "console_column_width", "--console-sidebar-width", 220, 600);
  bindConsoleForm(selected);
  if (pickerList && state.uiState.console_scroll) {
    const savedScroll = Number(state.uiState.console_scroll) || 0;
    requestAnimationFrame(() => { if (pickerList) pickerList.scrollTop = savedScroll; });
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
    ? lineChart(series)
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
        <p>Set up password + TOTP before exposing the dashboard:</p>
        <pre><code>nadzoring web auth setup
nadzoring web serve --host 127.0.0.1 --port 8765</code></pre>
        <p>The server binds loopback by default. Remote binding requires <code>--allow-remote</code> and configured auth; <code>--insecure-remote</code> is an explicit unsafe override. Put TLS (Caddy/nginx) in front, enable <code>--cookie-secure</code> and keep the auth file readable only by the service user. Sessions are HttpOnly, SameSite=Strict with bounded session storage; state-changing requests require a CSRF token, JSON content type and same-origin <code>Origin</code>/Fetch Metadata checks. Strict CSP, COOP/CORP, no-store API caching, rate-limited login and bounded query limits are enabled by default. Prometheus metrics are served on <code>/metrics</code> and can be protected with a bearer token via <code>NADZORING_METRICS_TOKEN</code>. Docker, Compose, Nginx, Prometheus, Grafana, Kubernetes and systemd deployment assets live in <code>deploy/</code> and are documented in the deployment guide.</p>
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
  ["alerts", "Alerts"],
  ["pipelines", "Pipelines"],
  ["thirdparty", "External tools"],
  ["reports", "Reports"],
  ["history", "Observation history"],
  ["logs", "Activity log"],
  ["help", "Help"],
];

const SETTINGS_ACCENT_OPTIONS = [
  ["default", "Graphite"],
  ["blue", "Blue"],
  ["teal", "Teal"],
  ["violet", "Violet"],
  ["amber", "Amber"],
  ["rose", "Rose"],
];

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
    retention_runs: 100,
    retention_artifact_days: 30,
    retention_report_days: 30,
    telegram_enabled: false,
    telegram_bot_token: "",
    telegram_chat_id: "",
    telegram_events: ["pipeline_failed", "alert_triggered"],
    ui_state: {},
  };
}

function settingsCurrent() {
  return state.preferences || settingsDefaults();
}

function applySettingsPreview(preferences) {
  applyTheme(preferences.theme, false);
  applyAccent(preferences.accent, false);
  applyLanguage(preferences.language || "en", false);
  document.documentElement.dataset.density = preferences.compact ? "compact" : "comfortable";
  document.documentElement.classList.toggle("hide-charts", preferences.show_charts === false);
  document.documentElement.classList.toggle("reduce-motion", Boolean(preferences.reduce_motion));
}

function fillSettingsForm(preferences) {
  const theme = document.querySelector(`input[name="setting-theme"][value="${preferences.theme}"]`);
  if (theme) theme.checked = true;
  const accentValue = preferences.accent || "default";
  const customAccent = /^#[0-9a-f]{6}$/i.test(accentValue);
  const accent = document.querySelector(`input[name="setting-accent"][value="${customAccent ? "custom" : accentValue}"]`);
  if (accent) accent.checked = true;
  const customColor = $("#setting-accent-custom");
  if (customColor) customColor.value = customAccent ? accentValue.toLowerCase() : "#7c3aed";
  const customSwatch = $(".accent-custom");
  if (customSwatch) customSwatch.style.background = customColor ? customColor.value : "#7c3aed";
  const language = $("#setting-language");
  if (language) language.value = preferences.language || "en";
  const retentionRuns = $("#setting-retention-runs");
  if (retentionRuns) retentionRuns.value = String(preferences.retention_runs ?? 100);
  const retentionArtifacts = $("#setting-retention-artifacts");
  if (retentionArtifacts) retentionArtifacts.value = String(preferences.retention_artifact_days ?? 30);
  const retentionReports = $("#setting-retention-reports");
  if (retentionReports) retentionReports.value = String(preferences.retention_report_days ?? 30);
  const telegramEnabled = $("#setting-telegram-enabled");
  if (telegramEnabled) telegramEnabled.checked = Boolean(preferences.telegram_enabled);
  const telegramToken = $("#setting-telegram-token");
  if (telegramToken) telegramToken.value = preferences.telegram_bot_token || "";
  const telegramChat = $("#setting-telegram-chat");
  if (telegramChat) telegramChat.value = preferences.telegram_chat_id || "";
  const telegramEvents = preferences.telegram_events || ["pipeline_failed", "alert_triggered"];
  $$("[data-telegram-event]").forEach((checkbox) => {
    checkbox.checked = telegramEvents.includes(checkbox.value);
  });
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
  const accentChoice = checkedAccent ? checkedAccent.value : "default";
  return {
    preferences: {
      theme: checkedTheme ? checkedTheme.value : "dark",
      accent: accentChoice === "custom" ? ($("#setting-accent-custom")?.value || "#7c3aed") : accentChoice,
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
      chart_points: Number($("#setting-chart-points")?.value || 120),
      reduce_motion: Boolean($("#setting-reduce-motion")?.checked),
      retention_runs: Number($("#setting-retention-runs")?.value || 100),
      retention_artifact_days: Number($("#setting-retention-artifacts")?.value || 30),
      retention_report_days: Number($("#setting-retention-reports")?.value || 30),
      telegram_enabled: Boolean($("#setting-telegram-enabled")?.checked),
      telegram_bot_token: String($("#setting-telegram-token")?.value || "").trim(),
      telegram_chat_id: String($("#setting-telegram-chat")?.value || "").trim(),
      telegram_events: $$("[data-telegram-event]:checked").map((checkbox) => checkbox.value),
    },
  };
}

function updateSettingsDirtyUI() {
  const node = $("#settings-dirty-state");
  if (node) {
    node.className = `badge ${state.settingsDirty ? "warn" : "muted"}`;
    node.textContent = state.settingsDirty ? t("settings.unsaved") : t("settings.saved");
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

function tokensRowsHtml() {
  const tokens = state.tokens || [];
  if (!tokens.length) return `<div class="empty small-empty">No API tokens yet.</div>`;
  return `<div class="table-wrap"><table class="result-table token-table"><thead><tr><th>${esc(t("common.name"))}</th><th>${esc(t("settings.token_role"))}</th><th>Prefix</th><th>Created</th><th>Last used</th><th>Expires</th><th></th></tr></thead><tbody>${tokens.map((token) => `<tr><td><strong>${esc(token.name)}</strong></td><td>${badge(token.role === "admin" ? "accent" : "muted", token.role)}</td><td><code>${esc(token.prefix)}…</code></td><td class="faint">${esc(fmtDate(token.created_at))}</td><td class="faint">${esc(token.last_used_at ? fmtDate(token.last_used_at) : "—")}</td><td class="faint">${esc(token.expires_at ? fmtDate(token.expires_at) : "—")}</td><td><button class="btn btn-sm btn-danger" type="button" data-revoke-token="${esc(token.id)}">${esc(t("settings.token_revoke"))}</button></td></tr>`).join("")}</tbody></table></div>`;
}

function openTokenSecretModal(token, secret) {
  const body = openModal(t("settings.token_secret_title"), `
    <p>${esc(t("settings.token_secret_hint"))}</p>
    <div class="token-secret-wrap"><pre class="token-secret" id="token-secret-value">${esc(secret)}</pre><button class="btn btn-sm" type="button" id="copy-token-secret">${icon("copy")} <span>${esc(t("common.copy"))}</span></button></div>
    <p class="faint">${esc(token.name)} · ${esc(token.role)} · ${esc(token.prefix)}…</p>
    <div class="modal-actions"><button class="btn btn-primary" type="button" data-close>${esc(t("common.close"))}</button></div>`);
  $("#copy-token-secret", body)?.addEventListener("click", () => copyText(secret));
}

async function createTokenFromSettings() {
  const name = String($("#token-name")?.value || "").trim();
  const role = $("#token-role")?.value || "viewer";
  const expiryRaw = String($("#token-expiry")?.value || "").trim();
  if (!name) return toast("Token name is required", "err");
  let expiresInDays = null;
  if (expiryRaw) {
    expiresInDays = Number(expiryRaw);
    if (!Number.isInteger(expiresInDays) || expiresInDays < 1 || expiresInDays > 3650) {
      return toast("Expiry must be an integer from 1 to 3650 days", "err");
    }
  }
  try {
    const data = await api("/api/tokens", {
      method: "POST",
      body: JSON.stringify({ name, role, expires_in_days: expiresInDays }),
    });
    state.tokens = [...(state.tokens || []), data.token];
    const list = $("#tokens-list");
    if (list) list.innerHTML = tokensRowsHtml();
    if ($("#token-name")) $("#token-name").value = "";
    if ($("#token-expiry")) $("#token-expiry").value = "";
    openTokenSecretModal(data.token, data.secret);
  } catch (error) {
    toast(error.message, "err");
  }
}

async function revokeTokenFromSettings(tokenId) {
  if (!confirmDestructive("Revoke this API token?")) return;
  try {
    await api(`/api/tokens/${encodeURIComponent(tokenId)}`, { method: "DELETE", body: "{}" });
    state.tokens = (state.tokens || []).filter((token) => token.id !== tokenId);
    const list = $("#tokens-list");
    if (list) list.innerHTML = tokensRowsHtml();
    toast("API token revoked", "ok");
  } catch (error) {
    toast(error.message, "err");
  }
}

async function createBackupExport() {
  try {
    const data = await api("/api/backup/export");
    downloadText("nadzoring-backup.json", JSON.stringify(data, null, 2));
    toast("Backup exported", "ok");
  } catch (error) {
    toast(error.message, "err");
  }
}

async function importBackupFromSettings() {
  const file = $("#backup-import-file")?.files?.[0];
  if (!file) return toast("Choose a backup file", "err");
  const mode = $("#backup-import-mode")?.value || "merge";
  try {
    const backup = JSON.parse(await file.text());
    const result = await api("/api/backup/import", {
      method: "POST",
      body: JSON.stringify({ mode, backup }),
    });
    toast(t("settings.backup_imported"), "ok");
    await loadSettings();
    renderSettings();
    setTimeout(() => {
      const counts = result.counts || {};
      toast(`Pipelines: ${counts.pipelines || 0}, runs: ${counts.pipeline_runs || 0}, widgets: ${counts.widgets || 0}, alerts: ${counts.alerts || 0}`, "ok");
    }, 150);
  } catch (error) {
    toast(error.message, "err");
  }
}

async function runRetentionNow() {
  try {
    const stats = await api("/api/retention/run", { method: "POST", body: "{}" });
    toast(`${t("settings.cleanup_done")}: ${stats.runs_removed} runs, ${stats.artifacts_removed} artifacts, ${stats.reports_removed} reports`, "ok");
  } catch (error) {
    toast(error.message, "err");
  }
}

function renderSettings() {
  setTitle(t("settings.title"));
  state.settingsDirty = false;
  const preferences = settingsCurrent();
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
  const accentValue = preferences.accent || "default";
  const customAccent = /^#[0-9a-f]{6}$/i.test(accentValue) ? accentValue.toLowerCase() : "#7c3aed";
  const telegramEvents = preferences.telegram_events || ["pipeline_failed", "alert_triggered"];
  const telegramEventLabels = {
    pipeline_failed: "Pipeline failed",
    pipeline_passed: "Pipeline passed",
    command_failed: "Command failed",
    alert_triggered: "Alert triggered",
  };
  const viewLabels = {
    dashboard: "Dashboard",
    monitoring: "Network monitoring",
    console: "Command console",
    alerts: "Alerts",
    pipelines: "Pipelines",
    thirdparty: "External tools",
    reports: "Reports",
    history: "Observation history",
    logs: "Activity log",
    help: "Help",
  };
  $("#view").innerHTML = `
    <div class="page-head">
      <div><h1>${esc(t("settings.title"))}</h1><p>${esc(t("settings.subtitle"))}</p></div>
      <div class="page-actions">
        <span class="badge muted" id="settings-dirty-state">${esc(t("settings.saved"))}</span>
        <button class="btn" id="settings-reset" type="button">${icon("refresh")} <span>${esc(t("settings.reset"))}</span></button>
        <button class="btn" id="settings-save" type="button">${icon("save")} <span>${esc(t("settings.save"))}</span></button>
      </div>
    </div>
    <div class="settings-grid">
      <section class="card">
        <div class="card-head"><h2>${icon("settings")} ${esc(t("settings.appearance"))}</h2></div>
        <div class="card-body">
          <div class="setting-row">
            <div><strong>${esc(t("settings.theme"))}</strong><span>${esc(t("settings.theme_hint"))}</span></div>
            <div class="segmented-control" role="radiogroup" aria-label="${esc(t("settings.theme"))}">
              <label class="seg-option"><input type="radio" name="setting-theme" value="dark" ${preferences.theme !== "light" ? "checked" : ""}><span>${esc(t("settings.dark"))}</span></label>
              <label class="seg-option"><input type="radio" name="setting-theme" value="light" ${preferences.theme === "light" ? "checked" : ""}><span>${esc(t("settings.light"))}</span></label>
            </div>
          </div>
          <div class="setting-row">
            <div><strong>${esc(t("settings.accent"))}</strong><span>${esc(t("settings.accent_hint"))}</span></div>
            <div class="accent-picker" role="radiogroup" aria-label="${esc(t("settings.accent"))}">
              ${SETTINGS_ACCENT_OPTIONS.map(([value, label]) => `<label class="accent-option" title="${label}"><input type="radio" name="setting-accent" value="${value}" aria-label="${label}" ${accentValue === value ? "checked" : ""}><span class="accent-swatch accent-${value}"></span></label>`).join("")}
              <label class="accent-option accent-custom-option" title="${esc(t("settings.custom_accent"))}"><input type="radio" name="setting-accent" value="custom" aria-label="${esc(t("settings.custom_accent"))}" ${customAccent === accentValue ? "checked" : ""}><span class="accent-swatch accent-custom" style="background:${customAccent}"></span></label>
              <input class="accent-color-input" id="setting-accent-custom" type="color" value="${customAccent}" aria-label="${esc(t("settings.custom_accent"))}" title="${esc(t("settings.custom_accent"))}">
            </div>
          </div>
          <div class="setting-row">
            <div><strong>${esc(t("settings.language"))}</strong><span>${esc(t("settings.language_hint"))}</span></div>
            <select id="setting-language" aria-label="${esc(t("settings.language"))}">
              <option value="en" ${(preferences.language || "en") === "en" ? "selected" : ""}>English</option>
              <option value="ru" ${preferences.language === "ru" ? "selected" : ""}>Русский</option>
            </select>
          </div>
          <div class="setting-row">
            <div><strong>${esc(t("settings.compact"))}</strong><span>${esc(t("settings.compact_hint"))}</span></div>
            <label class="switch" for="setting-compact"><input id="setting-compact" type="checkbox" ${preferences.compact ? "checked" : ""}><span class="switch-track"></span></label>
          </div>
          <div class="setting-row">
            <div><strong>${esc(t("settings.charts"))}</strong><span>${esc(t("settings.charts_hint"))}</span></div>
            <label class="switch" for="setting-show-charts"><input id="setting-show-charts" type="checkbox" ${preferences.show_charts !== false ? "checked" : ""}><span class="switch-track"></span></label>
          </div>
          <div class="setting-row">
            <div><strong>${esc(t("settings.motion"))}</strong><span>${esc(t("settings.motion_hint"))}</span></div>
            <label class="switch" for="setting-reduce-motion"><input id="setting-reduce-motion" type="checkbox" ${preferences.reduce_motion ? "checked" : ""}><span class="switch-track"></span></label>
          </div>
        </div>
      </section>
      <section class="card">
        <div class="card-head"><h2>${icon("dashboard")} ${esc(t("settings.behaviour"))}</h2></div>
        <div class="card-body">
          <div class="setting-row">
            <div><strong>${esc(t("settings.default_view"))}</strong><span>${esc(t("settings.default_view_hint"))}</span></div>
            <select id="setting-default-view">${SETTINGS_VIEW_OPTIONS.map(([value, label]) => `<option value="${value}" ${preferences.default_view === value ? "selected" : ""}>${esc(value === "default_view" ? label : (viewLabels[value] || label))}</option>`).join("")}</select>
          </div>
          <div class="setting-row">
            <div><strong>${esc(t("settings.auto_refresh"))}</strong><span>${esc(t("settings.auto_refresh_hint"))}</span></div>
            <select id="setting-auto-refresh">${refreshOptions.map((value) => `<option value="${value}" ${Number(preferences.auto_refresh_seconds || 0) === value ? "selected" : ""}>${value === 0 ? esc(t("common.disabled")) : `${value} s`}</option>`).join("")}</select>
          </div>
          <div class="setting-row">
            <div><strong>${esc(t("settings.table_rows"))}</strong><span>${esc(t("settings.table_rows_hint"))}</span></div>
            <select id="setting-table-rows">${[50, 100, 250, 500].map((value) => `<option value="${value}" ${Number(preferences.table_rows || 250) === value ? "selected" : ""}>${value}</option>`).join("")}</select>
          </div>
          <div class="setting-row">
            <div><strong>${esc(t("settings.history_hours"))}</strong><span>${esc(t("settings.history_hours_hint"))}</span></div>
            <select id="setting-history-hours">${defaultHistoryOptions.map((value) => `<option value="${value}" ${Number(preferences.history_default_hours || 24) === value ? "selected" : ""}>${value} h</option>`).join("")}</select>
          </div>
          <div class="setting-row">
            <div><strong>${esc(t("settings.logs_limit"))}</strong><span>${esc(t("settings.logs_limit_hint"))}</span></div>
            <select id="setting-logs-limit">${logLimitOptions.map((value) => `<option value="${value}" ${Number(preferences.logs_default_limit || 200) === value ? "selected" : ""}>${value}</option>`).join("")}</select>
          </div>
          <div class="setting-row">
            <div><strong>${esc(t("settings.chart_points"))}</strong><span>${esc(t("settings.chart_points_hint"))}</span></div>
            <select id="setting-chart-points">${chartPointOptions.map((value) => `<option value="${value}" ${Number(preferences.chart_points || 120) === value ? "selected" : ""}>${value}</option>`).join("")}</select>
          </div>
          <div class="setting-row">
            <div><strong>${esc(t("settings.confirm_destructive"))}</strong><span>${esc(t("settings.confirm_hint"))}</span></div>
            <label class="switch" for="setting-confirm-destructive"><input id="setting-confirm-destructive" type="checkbox" ${preferences.confirm_destructive !== false ? "checked" : ""}><span class="switch-track"></span></label>
          </div>
        </div>
      </section>
      <section class="card">
        <div class="card-head"><h2>${icon("globe")} ${esc(t("settings.monitoring"))}</h2></div>
        <div class="card-body">
          <div class="setting-row">
            <div><strong>${esc(t("settings.monitoring_hours"))}</strong><span>${esc(t("settings.monitoring_hours_hint"))}</span></div>
            <select id="setting-monitoring-hours">${historyOptions.map((value) => `<option value="${value}" ${Number(preferences.monitoring_history_hours || 24) === value ? "selected" : ""}>${value} h</option>`).join("")}</select>
          </div>
          <div class="setting-row">
            <div><strong>${esc(t("settings.monitoring_refresh"))}</strong><span>${esc(t("settings.monitoring_refresh_hint"))}</span></div>
            <select id="setting-monitoring-refresh">${monitoringRefreshOptions.map((value) => `<option value="${value}" ${Number(preferences.monitoring_refresh_seconds ?? 5) === value ? "selected" : ""}>${value === 0 ? esc(t("common.disabled")) : `${value} s`}</option>`).join("")}</select>
          </div>
        </div>
      </section>
      <section class="card">
        <div class="card-head"><h2>${icon("terminal")} ${esc(t("settings.execution"))}</h2></div>
        <div class="card-body">
          <div class="setting-row">
            <div><strong>${esc(t("settings.timeout"))}</strong><span>${esc(t("settings.timeout_hint"))}</span></div>
            <div class="setting-control">
              <input id="setting-run-timeout" type="number" min="1" max="600" step="1" value="${esc(preferences.run_timeout ?? 120)}" aria-describedby="setting-timeout-error">
              <span class="field-error" id="setting-timeout-error" aria-live="polite"></span>
            </div>
          </div>
          <div class="setting-row">
            <div><strong>${esc(t("settings.export_format"))}</strong><span>${esc(t("settings.export_hint"))}</span></div>
            <select id="setting-export-format">${formats.map((value) => `<option value="${esc(value)}" ${preferences.default_export_format === value ? "selected" : ""}>${esc(exportFormatLabel(value))}</option>`).join("")}</select>
          </div>
          <div class="setting-row">
            <div><strong>${esc(t("settings.report_format"))}</strong><span>${esc(t("settings.report_hint"))}</span></div>
            <select id="setting-report-format">${reportFormats.map((value) => `<option value="${esc(value)}" ${currentReportFormat === value ? "selected" : ""}>${esc(reportFormatLabels[value] || value)}</option>`).join("")}</select>
          </div>
        </div>
      </section>
      <section class="card settings-wide">
        <div class="card-head"><h2>${icon("clock")} ${esc(t("settings.retention"))}</h2></div>
        <div class="card-body">
          <div class="settings-grid settings-grid-inner">
            <div class="setting-row">
              <div><strong>${esc(t("settings.retention_runs"))}</strong><span>${esc(t("settings.retention_runs_hint"))}</span></div>
              <input id="setting-retention-runs" type="number" min="1" max="1000" step="1" value="${esc(preferences.retention_runs ?? 100)}">
            </div>
            <div class="setting-row">
              <div><strong>${esc(t("settings.retention_artifact_days"))}</strong><span>${esc(t("settings.retention_artifact_hint"))}</span></div>
              <input id="setting-retention-artifacts" type="number" min="1" max="365" step="1" value="${esc(preferences.retention_artifact_days ?? 30)}">
            </div>
            <div class="setting-row">
              <div><strong>${esc(t("settings.retention_report_days"))}</strong><span>${esc(t("settings.retention_report_hint"))}</span></div>
              <input id="setting-retention-reports" type="number" min="1" max="365" step="1" value="${esc(preferences.retention_report_days ?? 30)}">
            </div>
            <div class="setting-row">
              <div><strong>${esc(t("settings.cleanup_now"))}</strong><span>${esc(t("settings.retention"))}</span></div>
              <button class="btn" id="run-retention" type="button">${icon("trash")} <span>${esc(t("settings.cleanup_now"))}</span></button>
            </div>
          </div>
        </div>
      </section>
      <section class="card settings-wide">
        <div class="card-head"><h2>${icon("bell")} ${esc(t("settings.telegram"))}</h2></div>
        <div class="card-body">
          <div class="setting-row">
            <div><strong>${esc(t("settings.telegram_enabled"))}</strong><span>${esc(t("settings.telegram_enabled_hint"))}</span></div>
            <label class="switch" for="setting-telegram-enabled"><input id="setting-telegram-enabled" type="checkbox" ${preferences.telegram_enabled ? "checked" : ""}><span class="switch-track"></span></label>
          </div>
          <div class="setting-row">
            <div><strong>${esc(t("settings.telegram_token"))}</strong><span>${esc(t("settings.telegram_token_hint"))}</span></div>
            <div class="secret-wrap settings-secret"><input id="setting-telegram-token" type="password" autocomplete="off" value="${esc(preferences.telegram_bot_token || "")}"><button class="icon-btn" type="button" data-toggle-secret data-target="setting-telegram-token" aria-label="Show value">${icon("eye")}</button></div>
          </div>
          <div class="setting-row">
            <div><strong>${esc(t("settings.telegram_chat"))}</strong><span>${esc(t("settings.telegram_chat_hint"))}</span></div>
            <input id="setting-telegram-chat" type="text" value="${esc(preferences.telegram_chat_id || "")}" placeholder="123456789 or @channel">
          </div>
          <div class="setting-row">
            <div><strong>${esc(t("settings.telegram_events"))}</strong><span>${esc(t("settings.telegram_events_hint"))}</span></div>
            <div class="telegram-events">${Object.entries(telegramEventLabels).map(([value, label]) => `<label class="checkbox"><input type="checkbox" data-telegram-event value="${value}" ${telegramEvents.includes(value) ? "checked" : ""}> ${esc(label)}</label>`).join("")}</div>
          </div>
        </div>
      </section>
      <section class="card settings-wide">
        <div class="card-head"><h2>${icon("upload")} ${esc(t("settings.backup"))}</h2></div>
        <div class="card-body">
          <p class="faint">${esc(t("settings.backup_hint"))}</p>
          <div class="backup-actions">
            <button class="btn" id="backup-export" type="button">${icon("download")} <span>${esc(t("settings.backup_export"))}</span></button>
            <input id="backup-import-file" type="file" accept=".json,application/json">
            <select id="backup-import-mode" aria-label="${esc(t("settings.backup_mode"))}">
              <option value="merge">${esc(t("settings.merge"))}</option>
              <option value="replace">${esc(t("settings.replace"))}</option>
            </select>
            <button class="btn" id="backup-import-btn" type="button">${icon("upload")} <span>${esc(t("settings.backup_import"))}</span></button>
          </div>
        </div>
      </section>
      <section class="card settings-wide">
        <div class="card-head"><h2>${icon("key")} ${esc(t("settings.tokens"))}</h2></div>
        <div class="card-body">
          <p class="faint">${esc(t("settings.tokens_hint"))}</p>
          <div class="token-create-row">
            <input id="token-name" type="text" placeholder="${esc(t("settings.token_name"))}" aria-label="${esc(t("settings.token_name"))}">
            <select id="token-role" aria-label="${esc(t("settings.token_role"))}"><option value="viewer">viewer</option><option value="operator">operator</option><option value="admin">admin</option></select>
            <input id="token-expiry" type="number" min="1" max="3650" step="1" placeholder="${esc(t("settings.token_expiry"))}" aria-label="${esc(t("settings.token_expiry"))}">
            <button class="btn btn-primary" id="token-create" type="button">${icon("plus")} <span>${esc(t("settings.token_create"))}</span></button>
          </div>
          <div id="tokens-list">${tokensRowsHtml()}</div>
        </div>
      </section>
      <section class="card settings-wide">
        <div class="card-head"><h2>${icon("shield")} Security & storage</h2></div>
        <div class="card-body">
          <div class="auth-note" style="margin-bottom:12px">${icon("shield")}<span>${auth.required ? `Signed in as <strong>${esc(auth.username || "admin")}</strong>. Session cookies are HttpOnly and SameSite=Strict${auth.totp_enabled ? ", TOTP is enabled" : ""}. Requests are protected with CSRF tokens, Origin checks and strict security headers.` : "Local loopback mode: authentication is disabled. Run <code>nadzoring web auth setup</code> before exposing the dashboard."}</span></div>
          <div class="setting-row"><div><strong>Activity audit log</strong><span>Review command, monitoring, report, pipeline and login events</span></div><a class="btn btn-sm" href="#logs">Open log</a></div>
          <div class="setting-row"><div><strong>Deployment & security guide</strong><span>Reverse proxy, TLS, systemd and hardening notes</span></div><a class="btn btn-sm" href="#help">Open help</a></div>
          <div class="setting-row"><div><strong>Version</strong><span>Dashboard API and static bundle</span></div><span class="mono faint">v${esc(state.health?.version || "—")}</span></div>
        </div>
      </section>
      <section class="card settings-wide">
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
    const radio = document.querySelector('input[name="setting-accent"][value="custom"]');
    if (radio) radio.checked = true;
    const swatch = $(".accent-custom");
    if (swatch) swatch.style.background = event.target.value;
  });
  $("#copy-metrics-url")?.addEventListener("click", () => copyText(`${location.origin}${integrations.metrics_path || "/metrics"}`));
  $("#settings-save")?.addEventListener("click", () => saveSettings());
  $("#settings-reset")?.addEventListener("click", async () => {
    const defaults = settingsDefaults();
    fillSettingsForm(defaults);
    applySettingsPreview(defaults);
    await saveSettings("Defaults restored");
  });
  $("#run-retention")?.addEventListener("click", () => runRetentionNow());
  $("#backup-export")?.addEventListener("click", () => createBackupExport());
  $("#backup-import-btn")?.addEventListener("click", () => importBackupFromSettings());
  $("#token-create")?.addEventListener("click", () => createTokenFromSettings());
  $("#tokens-list")?.addEventListener("click", (event) => {
    const button = event.target.closest("[data-revoke-token]");
    if (button) revokeTokenFromSettings(button.dataset.revokeToken);
  });
  updateSettingsDirtyUI();
}

async function loadAlerts() {
  const data = await api("/api/alerts");
  state.alerts = data.rules || [];
  state.alertEvents = data.events || [];
  return state.alerts;
}

function alertMetricsForSource(source) {
  return source === "runs"
    ? [["ok", "alerts.metric_ok"], ["duration_ms", "alerts.metric_duration"], ["exit_code", "alerts.metric_exit"]]
    : [["status", "alerts.metric_status"], ["latency_ms", "alerts.metric_latency"]];
}

function alertOperatorsForMetric(metric) {
  if (metric === "ok") return ["==", "!="];
  if (metric === "status") return ["==", "!=", "contains", "not_contains"];
  return [">", ">=", "<", "<=", "==", "!="];
}

function alertRuleCard(rule) {
  const valueLabel = rule.last_value !== null && rule.last_value !== undefined ? ` · ${String(rule.last_value)}` : "";
  const last = rule.last_triggered_at ? fmtDate(rule.last_triggered_at) : "—";
  return `<div class="alert-card ${rule.enabled ? "" : "disabled"}">
    <div class="alert-card-icon ${esc(rule.severity)}">${icon("bell")}</div>
    <div class="alert-card-main">
      <div class="alert-card-title"><strong>${esc(rule.name)}</strong>${badge(rule.severity === "critical" ? "err" : rule.severity === "warning" ? "warn" : "info", rule.severity)}${rule.enabled ? "" : badge("muted", t("common.disabled"))}</div>
      <div class="alert-rule-expression"><span class="mono">${esc(rule.source)}:${esc(rule.metric)}</span> ${esc(rule.operator)} <strong>${esc(String(rule.threshold))}</strong>${rule.target ? ` @ ${esc(rule.target)}` : ""}</div>
      <div class="faint">Last: ${esc(last)}${esc(valueLabel)} · ${t("alerts.cooldown")}: ${rule.cooldown_minutes}m</div>
    </div>
    <div class="alert-card-actions">
      <button class="icon-btn" type="button" data-alert-toggle="${esc(rule.id)}" title="${rule.enabled ? t("common.disabled") : t("common.enabled")}">${icon(rule.enabled ? "eye" : "eye-off")}</button>
      <button class="icon-btn" type="button" data-alert-edit="${esc(rule.id)}" title="${t("common.edit")}">${icon("edit")}</button>
      <button class="icon-btn" type="button" data-alert-delete="${esc(rule.id)}" title="${t("common.delete")}">${icon("trash")}</button>
    </div>
  </div>`;
}

function renderAlerts() {
  setTitle(t("alerts.title"));
  const rules = state.alerts || [];
  const events = state.alertEvents || [];
  $("#view").innerHTML = `
    <div class="page-head">
      <div><h1>${esc(t("alerts.title"))}</h1><p>${esc(t("alerts.subtitle"))}</p></div>
      <div class="page-actions">
        <button class="btn" id="alerts-check" type="button">${icon("refresh")} <span>${esc(t("alerts.check_now"))}</span></button>
        <button class="btn btn-primary" id="alerts-new" type="button">${icon("plus")} <span>${esc(t("alerts.new"))}</span></button>
      </div>
    </div>
    <div class="alerts-layout">
      <section class="stack">
        ${rules.length ? rules.map(alertRuleCard).join("") : `<div class="empty card">${icon("bell")}${esc(t("alerts.empty"))}</div>`}
      </section>
      <aside class="card">
        <div class="card-head"><h2>${icon("activity")} ${esc(t("alerts.events"))}</h2></div>
        <div class="card-body tight">${events.length ? `<div class="alert-event-list">${events.map((event) => {
          const data = event.data && typeof event.data === "object" ? event.data : {};
          const severity = String(data.severity || "info");
          return `<div class="alert-event ${esc(severity)}"><div>${badge(severity === "critical" ? "err" : severity === "warning" ? "warn" : "info", severity)}<strong>${esc(event.message || "Alert")}</strong></div><small class="faint">${esc(fmtDateLong(event.timestamp))}</small></div>`;
        }).join("")}</div>` : `<div class="empty">${esc(t("alerts.no_events"))}</div>`}</div>
      </aside>
    </div>`;
  $("#alerts-new")?.addEventListener("click", () => openAlertModal());
  $("#alerts-check")?.addEventListener("click", async (event) => {
    const button = event.currentTarget;
    button.disabled = true;
    try {
      await api("/api/alerts/check", { method: "POST", body: "{}" });
      await loadAlerts();
      toast(t("alerts.checked"), "ok");
      renderAlerts();
    } catch (error) {
      toast(error.message, "err");
    } finally {
      button.disabled = false;
    }
  });
  $(".alerts-layout")?.addEventListener("click", async (event) => {
    const edit = event.target.closest("[data-alert-edit]");
    if (edit) {
      const rule = (state.alerts || []).find((item) => item.id === edit.dataset.alertEdit);
      if (rule) openAlertModal(rule);
      return;
    }
    const toggle = event.target.closest("[data-alert-toggle]");
    if (toggle) {
      const rule = (state.alerts || []).find((item) => item.id === toggle.dataset.alertToggle);
      if (!rule) return;
      try {
        await api(`/api/alerts/${encodeURIComponent(rule.id)}`, { method: "PUT", body: JSON.stringify({ enabled: !rule.enabled }) });
        await loadAlerts();
        renderAlerts();
      } catch (error) {
        toast(error.message, "err");
      }
      return;
    }
    const remove = event.target.closest("[data-alert-delete]");
    if (remove) {
      const rule = (state.alerts || []).find((item) => item.id === remove.dataset.alertDelete);
      if (!rule || !confirmDestructive(`Delete alert rule “${rule.name}”?`)) return;
      try {
        await api(`/api/alerts/${encodeURIComponent(rule.id)}`, { method: "DELETE", body: "{}" });
        await loadAlerts();
        toast(t("alerts.deleted"), "ok");
        renderAlerts();
      } catch (error) {
        toast(error.message, "err");
      }
    }
  });
}

function openAlertModal(rule = null) {
  const initial = rule || {
    name: "", enabled: true, source: "history", metric: "status", target: "",
    operator: "==", threshold: "", severity: "warning", cooldown_minutes: 15,
  };
  const body = openModal(rule ? t("alerts.edit_title") : t("alerts.create_title"), `
    <div class="form-grid">
      <div class="field"><label class="field-label" for="alert-name"><span class="label-main">${esc(t("common.name"))}</span></label><input id="alert-name" type="text" value="${esc(initial.name)}"></div>
      <div class="field"><label class="field-label" for="alert-target"><span class="label-main">${esc(t("alerts.target"))}</span><span class="type-tag">${esc(t("common.optional"))}</span></label><input id="alert-target" type="text" value="${esc(initial.target || "")}" placeholder="${esc(t("alerts.target_hint"))}"></div>
      <div class="field"><label class="field-label" for="alert-source"><span class="label-main">${esc(t("alerts.source"))}</span></label><select id="alert-source"><option value="history">${esc(t("alerts.source_history"))}</option><option value="runs">${esc(t("alerts.source_runs"))}</option></select></div>
      <div class="field"><label class="field-label" for="alert-metric"><span class="label-main">${esc(t("alerts.metric"))}</span></label><select id="alert-metric"></select></div>
      <div class="field"><label class="field-label" for="alert-operator"><span class="label-main">${esc(t("alerts.operator"))}</span></label><select id="alert-operator"></select></div>
      <div class="field"><label class="field-label" for="alert-threshold"><span class="label-main">${esc(t("alerts.threshold"))}</span></label><div id="alert-threshold-wrap"></div></div>
      <div class="field"><label class="field-label" for="alert-severity"><span class="label-main">${esc(t("alerts.severity"))}</span></label><select id="alert-severity"><option value="info">info</option><option value="warning">warning</option><option value="critical">critical</option></select></div>
      <div class="field"><label class="field-label" for="alert-cooldown"><span class="label-main">${esc(t("alerts.cooldown"))}</span></label><input id="alert-cooldown" type="number" min="0" max="1440" step="1" value="${esc(initial.cooldown_minutes ?? 15)}"></div>
      <div class="field"><label class="checkbox"><input id="alert-enabled" type="checkbox" ${initial.enabled ? "checked" : ""}> ${esc(t("alerts.enabled"))}</label></div>
    </div>
    <div class="modal-actions"><button class="btn" type="button" data-close>${esc(t("common.cancel"))}</button><button class="btn btn-primary" type="button" id="confirm-alert">${icon("check")} ${esc(rule ? t("common.update") : t("common.create"))}</button></div>`, { wide: true });
  const sourceSelect = $("#alert-source", body);
  const metricSelect = $("#alert-metric", body);
  const operatorSelect = $("#alert-operator", body);
  const thresholdWrap = $("#alert-threshold-wrap", body);
  const severitySelect = $("#alert-severity", body);
  sourceSelect.value = initial.source;
  severitySelect.value = initial.severity;
  const syncFields = () => {
    const source = sourceSelect.value;
    metricSelect.innerHTML = alertMetricsForSource(source).map(([value, key]) => `<option value="${value}">${esc(t(key))}</option>`).join("");
    const preferredMetric = initial.metric && alertMetricsForSource(source).some(([value]) => value === initial.metric) ? initial.metric : metricSelect.options[0].value;
    metricSelect.value = preferredMetric;
    syncOperators();
  };
  const syncOperators = (preserve = false) => {
    const metric = metricSelect.value;
    const operators = alertOperatorsForMetric(metric);
    const previous = preserve ? operatorSelect.value : initial.operator;
    operatorSelect.innerHTML = operators.map((value) => `<option value="${esc(value)}">${esc(value)}</option>`).join("");
    operatorSelect.value = operators.includes(previous) ? previous : operators[0];
    const currentThreshold = thresholdWrap.querySelector("input, select");
    const previousThreshold = preserve && currentThreshold ? currentThreshold.value : initial.threshold;
    if (metric === "ok") {
      thresholdWrap.innerHTML = `<select id="alert-threshold"><option value="true">true</option><option value="false">false</option></select>`;
      thresholdWrap.querySelector("select").value = previousThreshold === false || previousThreshold === "false" ? "false" : "true";
    } else {
      thresholdWrap.innerHTML = `<input id="alert-threshold" type="${metric === "status" ? "text" : "number"}" step="any" value="${esc(previousThreshold ?? "")}">`;
    }
  };
  syncFields();
  sourceSelect.addEventListener("change", () => { initial.metric = null; initial.operator = null; initial.threshold = ""; syncFields(); });
  metricSelect.addEventListener("change", () => { initial.threshold = ""; syncOperators(false); });
  $("#confirm-alert", body).addEventListener("click", async () => {
    const name = $("#alert-name", body).value.trim();
    if (!name) return toast(t("common.name") + " is required", "err");
    const source = sourceSelect.value;
    const metric = metricSelect.value;
    const rawThreshold = $("#alert-threshold", body).value;
    let threshold;
    if (metric === "ok") threshold = rawThreshold === "true";
    else if (metric === "status") threshold = rawThreshold.trim();
    else threshold = Number(rawThreshold);
    const cooldown = Number($("#alert-cooldown", body).value || 0);
    const payload = {
      name,
      enabled: $("#alert-enabled", body).checked,
      source,
      metric,
      target: $("#alert-target", body).value.trim(),
      operator: operatorSelect.value,
      threshold,
      severity: severitySelect.value,
      cooldown_minutes: cooldown,
    };
    try {
      if (rule) await api(`/api/alerts/${encodeURIComponent(rule.id)}`, { method: "PUT", body: JSON.stringify(payload) });
      else await api("/api/alerts", { method: "POST", body: JSON.stringify(payload) });
      closeModal();
      await loadAlerts();
      toast(t("alerts.saved"), "ok");
      renderAlerts();
    } catch (error) {
      toast(error.message, "err");
    }
  });
}

async function loadThirdparty() {
  const data = await api("/api/thirdparty");
  state.thirdpartyTools = data.tools || [];
  state.thirdpartyDefaultTimeout = data.default_timeout ?? 30;
  state.thirdpartyDirty = false;
  return state.thirdpartyTools;
}

function thirdpartySummary(tool) {
  const args = (tool.args || []).map((item) => `<code>${esc(item)}</code>`).join(" ") || `<span class="faint">none</span>`;
  const presets = Object.keys(tool.presets || {});
  return `<div class="tool-card ${tool.enabled ? "" : "disabled"}">
    <div class="tool-icon">${icon("tool")}</div>
    <div class="tool-main">
      <div class="tool-title"><strong>${esc(tool.name)}</strong><span class="mono faint">${esc(tool.binary)}</span>${badge(tool.enabled ? "ok" : "muted", tool.enabled ? t("common.enabled") : t("common.disabled"))}${tool.timeout ? badge("muted", `${tool.timeout}s`) : ""}</div>
      <p class="tool-description">${esc(tool.description || "—")}</p>
      <div class="tool-meta"><span>${esc(t("thirdparty.args"))}: ${args}</span>${presets.length ? `<span>${esc(t("thirdparty.presets"))}: ${presets.map(esc).join(", ")}</span>` : ""}</div>
    </div>
    <div class="tool-actions">
      <button class="icon-btn" type="button" data-tool-edit="${esc(tool.name)}" title="${esc(t("common.edit"))}">${icon("edit")}</button>
      <button class="icon-btn" type="button" data-tool-delete="${esc(tool.name)}" title="${esc(t("common.delete"))}">${icon("trash")}</button>
    </div>
  </div>`;
}

function renderThirdparty() {
  setTitle(t("thirdparty.title"));
  const tools = state.thirdpartyTools || [];
  $("#view").innerHTML = `
    <div class="page-head">
      <div><h1>${esc(t("thirdparty.title"))}</h1><p>${esc(t("thirdparty.subtitle"))}</p></div>
      <div class="page-actions">
        <button class="btn" id="thirdparty-reload" type="button">${icon("refresh")} <span>${esc(t("thirdparty.reset"))}</span></button>
        <button class="btn" id="thirdparty-add" type="button">${icon("plus")} <span>${esc(t("thirdparty.add"))}</span></button>
        <button class="btn btn-primary" id="thirdparty-save" type="button">${icon("save")} <span>${esc(t("thirdparty.save"))}</span></button>
      </div>
    </div>
    <div class="card thirdparty-default-row">
      <div><strong>${esc(t("thirdparty.default_timeout"))}</strong><span class="faint">${esc(t("thirdparty.hint"))}</span></div>
      <input id="thirdparty-default-timeout" type="number" min="1" max="3600" step="any" value="${esc(state.thirdpartyDefaultTimeout)}">
    </div>
    <div class="tool-list">${tools.length ? tools.map(thirdpartySummary).join("") : `<div class="empty card">${icon("tool")}${esc(t("thirdparty.empty"))}</div>`}</div>`;
  $("#thirdparty-reload")?.addEventListener("click", async () => {
    try { await loadThirdparty(); renderThirdparty(); } catch (error) { toast(error.message, "err"); }
  });
  $("#thirdparty-add")?.addEventListener("click", () => openToolModal());
  $("#thirdparty-save")?.addEventListener("click", () => saveThirdparty());
  $("#thirdparty-default-timeout")?.addEventListener("input", () => { state.thirdpartyDirty = true; });
  $(".tool-list")?.addEventListener("click", (event) => {
    const edit = event.target.closest("[data-tool-edit]");
    if (edit) {
      const tool = (state.thirdpartyTools || []).find((item) => item.name === edit.dataset.toolEdit);
      if (tool) openToolModal(tool);
      return;
    }
    const remove = event.target.closest("[data-tool-delete]");
    if (remove) {
      const tool = (state.thirdpartyTools || []).find((item) => item.name === remove.dataset.toolDelete);
      if (!tool || !confirmDestructive(`Delete external tool “${tool.name}”?`)) return;
      state.thirdpartyTools = state.thirdpartyTools.filter((item) => item.name !== tool.name);
      state.thirdpartyDirty = true;
      renderThirdparty();
    }
  });
}

function listTextToArray(value) {
  return String(value || "").split(/[\n,]+/).map((item) => item.trim()).filter(Boolean);
}

function presetsToText(presets) {
  return Object.entries(presets || {}).map(([name, args]) => `${name}: ${Array.isArray(args) ? args.join(", ") : ""}`).join("\n");
}

function parsePresetsText(text) {
  const presets = {};
  for (const line of String(text || "").split(/\r?\n/).map((item) => item.trim()).filter(Boolean)) {
    const index = line.indexOf(":");
    if (index <= 0) return { error: `Preset line must use name: args — ${line}` };
    const name = line.slice(0, index).trim();
    if (!/^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$/.test(name)) return { error: `Invalid preset name: ${name}` };
    if (presets[name]) return { error: `Duplicate preset: ${name}` };
    presets[name] = line.slice(index + 1).split(",").map((item) => item.trim()).filter(Boolean);
  }
  return { presets };
}

function openToolModal(tool = null) {
  const initial = tool || { name: "", binary: "", description: "", enabled: true, args: [], allowed_args: [], blocked_args: [], timeout: null, presets: {} };
  const body = openModal(tool ? t("thirdparty.edit_title") : t("thirdparty.add_title"), `
    <div class="form-grid">
      <div class="field"><label class="field-label" for="tool-name"><span class="label-main">${esc(t("thirdparty.tool"))}</span></label><input id="tool-name" type="text" value="${esc(initial.name)}" placeholder="nmap / my-tool" ${tool ? "disabled" : ""}></div>
      <div class="field"><label class="field-label" for="tool-binary"><span class="label-main">${esc(t("thirdparty.binary"))}</span></label><input id="tool-binary" type="text" value="${esc(initial.binary)}" placeholder="/usr/bin/nmap"></div>
      <div class="field"><label class="field-label" for="tool-description"><span class="label-main">${esc(t("thirdparty.description"))}</span><span class="type-tag">${esc(t("common.optional"))}</span></label><input id="tool-description" type="text" value="${esc(initial.description || "")}"></div>
      <div class="field"><label class="field-label" for="tool-timeout"><span class="label-main">${esc(t("thirdparty.timeout"))}</span><span class="type-tag">${esc(t("common.optional"))}</span></label><input id="tool-timeout" type="number" min="0" max="3600" step="any" value="${esc(initial.timeout ?? "")}" placeholder="inherit"></div>
      <div class="field"><label class="checkbox"><input id="tool-enabled" type="checkbox" ${initial.enabled ? "checked" : ""}> ${esc(t("thirdparty.enabled"))}</label></div>
    </div>
    <div class="form-grid" style="margin-top:12px">
      <div class="field"><label class="field-label" for="tool-args"><span class="label-main">${esc(t("thirdparty.args"))}</span><span class="type-tag">1 per line / comma</span></label><textarea id="tool-args" rows="3">${esc((initial.args || []).join("\n"))}</textarea></div>
      <div class="field"><label class="field-label" for="tool-allowed"><span class="label-main">${esc(t("thirdparty.allowed"))}</span><span class="type-tag">${esc(t("common.optional"))}</span></label><textarea id="tool-allowed" rows="3">${esc((initial.allowed_args || []).join("\n"))}</textarea></div>
      <div class="field"><label class="field-label" for="tool-blocked"><span class="label-main">${esc(t("thirdparty.blocked"))}</span><span class="type-tag">${esc(t("common.optional"))}</span></label><textarea id="tool-blocked" rows="3">${esc((initial.blocked_args || []).join("\n"))}</textarea></div>
      <div class="field"><label class="field-label" for="tool-presets"><span class="label-main">${esc(t("thirdparty.presets"))}</span><span class="type-tag">${esc(t("common.optional"))}</span></label><textarea id="tool-presets" rows="3" placeholder="quick: -T4, -F">${esc(presetsToText(initial.presets || {}))}</textarea></div>
    </div>
    <p class="faint">${esc(t("thirdparty.hint"))}</p>
    <div class="modal-actions"><button class="btn" type="button" data-close>${esc(t("common.cancel"))}</button><button class="btn btn-primary" type="button" id="confirm-tool">${icon("check")} ${esc(tool ? t("common.update") : t("common.create"))}</button></div>`, { wide: true });
  $("#confirm-tool", body).addEventListener("click", () => {
    const name = $("#tool-name", body).value.trim();
    const binary = $("#tool-binary", body).value.trim();
    if (!/^[a-z0-9][a-z0-9_-]{0,31}$/.test(name)) return toast("Invalid tool name", "err");
    if (!binary) return toast("Binary is required", "err");
    const timeoutRaw = $("#tool-timeout", body).value.trim();
    const timeout = timeoutRaw === "" ? null : Number(timeoutRaw);
    if (timeout !== null && (!Number.isFinite(timeout) || timeout <= 0 || timeout > 3600)) return toast("Timeout must be between 0 and 3600 seconds", "err");
    const parsedPresets = parsePresetsText($("#tool-presets", body).value);
    if (parsedPresets.error) return toast(parsedPresets.error, "err");
    const updated = {
      name,
      binary,
      description: $("#tool-description", body).value.trim(),
      enabled: $("#tool-enabled", body).checked,
      args: listTextToArray($("#tool-args", body).value),
      allowed_args: listTextToArray($("#tool-allowed", body).value),
      blocked_args: listTextToArray($("#tool-blocked", body).value),
      timeout,
      presets: parsedPresets.presets,
    };
    if (!tool && (state.thirdpartyTools || []).some((item) => item.name === name)) return toast("Tool already exists", "err");
    state.thirdpartyTools = tool
      ? state.thirdpartyTools.map((item) => (item.name === tool.name ? updated : item))
      : [...(state.thirdpartyTools || []), updated];
    state.thirdpartyDirty = true;
    closeModal();
    renderThirdparty();
  });
}

async function saveThirdparty() {
  const defaultTimeout = Number($("#thirdparty-default-timeout")?.value || state.thirdpartyDefaultTimeout || 30);
  if (!Number.isFinite(defaultTimeout) || defaultTimeout <= 0 || defaultTimeout > 3600) return toast("Default timeout must be between 0 and 3600 seconds", "err");
  try {
    const payload = await api("/api/thirdparty", {
      method: "PUT",
      body: JSON.stringify({ tools: state.thirdpartyTools || [], default_timeout: defaultTimeout }),
    });
    state.thirdpartyTools = payload.tools || state.thirdpartyTools;
    state.thirdpartyDefaultTimeout = payload.default_timeout ?? defaultTimeout;
    state.thirdpartyDirty = false;
    toast(t("thirdparty.saved"), "ok");
    renderThirdparty();
  } catch (error) {
    toast(error.message, "err");
  }
}
