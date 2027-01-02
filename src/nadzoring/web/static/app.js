"use strict";

const PALETTE_VIEWS = [
  { view: "dashboard", title: "Dashboard", icon: "dashboard" },
  { view: "console", title: "Command console", icon: "terminal" },
  { view: "monitoring", title: "Network monitoring", icon: "globe" },
  { view: "crypto", title: "Cryptography", icon: "graph" },
  { view: "pipelines", title: "Pipelines", icon: "pipeline" },
  { view: "reports", title: "Reports", icon: "report" },
  { view: "history", title: "Observation history", icon: "history" },
  { view: "logs", title: "Activity log", icon: "logs" },
  { view: "owasp", title: "OWASP Top 10", icon: "shield" },
  { view: "tools", title: "External tools", icon: "tool" },
  { view: "automation", title: "Automation", icon: "bell" },
  { view: "mcp", title: "MCP server", icon: "graph" },
  { view: "help", title: "Help & security guide", icon: "help" },
  { view: "settings", title: "Dashboard settings", icon: "settings" },
];

function showLogin(status = {}) {
  const authScreen = $("#auth-screen");
  const app = $("#app");
  if (!authScreen || !app) return;
  app.classList.add("hidden");
  authScreen.classList.remove("hidden");
  state.auth = { ...state.auth, required: true, authenticated: false, totp_enabled: Boolean(status.totp_enabled) };
  const totpField = $("#login-totp-field");
  if (totpField) totpField.classList.toggle("hidden", !status.totp_enabled);
  const error = $("#login-error");
  if (error) error.classList.add("hidden");
  const username = $("#login-username");
  if (username && !username.value) username.focus();
  else $("#login-password")?.focus();
}

function showApp() {
  $("#auth-screen")?.classList.add("hidden");
  $("#boot-error")?.classList.add("hidden");
  $("#app")?.classList.remove("hidden");
}

function showBootError(message) {
  $("#auth-screen")?.classList.add("hidden");
  $("#app")?.classList.add("hidden");
  const screen = $("#boot-error");
  const text = $("#boot-error-message");
  if (text) text.textContent = message;
  if (screen) screen.classList.remove("hidden");
}

function updateAuthUI() {
  const required = state.auth.required;
  const authenticated = state.auth.authenticated;
  const userPill = $("#user-pill");
  const logout = $("#logout-btn");
  if (userPill) userPill.classList.toggle("hidden", !(required && authenticated));
  if (logout) logout.classList.toggle("hidden", !(required && authenticated));
  if (required && authenticated) $("#user-name").textContent = state.auth.username || "";
  const pill = $("#health-pill");
  if (pill) {
    pill.classList.remove("err");
    pill.innerHTML = `<span class="dot"></span>${esc(t(required ? "shell.protected" : "shell.local"))}`;
  }
}

function renderGroupNav() {
  const root = $("#group-nav");
  if (!root) return;
  root.innerHTML = state.groups
    .map((group) => `<a class="group-link" href="#console?group=${encodeURIComponent(group.name)}" title="${esc(group.description || "")}"><span>${esc(group.name)}</span><span class="count">${group.count}</span></a>`)
    .join("");
}

function renderLoading() {
  const view = $("#view");
  if (view) view.innerHTML = `<div class="empty"><span class="spinner"></span> ${esc(t("common.loading"))}</div>`;
}

async function loadOverview() {
  state.overview = await api("/api/overview");
  if (state.overview?.version) $("#server-version").textContent = `v${state.overview.version}`;
}

async function loadSettings() {
  const data = await api("/api/settings");
  state.preferencesDefaults = data.defaults || null;
  state.preferences = data.preferences || null;
  state.integrations = data.integrations || state.integrations || {};
  applyPreferences(state.preferences);
  return data;
}

function setupAutoRefresh() {
  if (state.autoRefreshTimer) {
    clearInterval(state.autoRefreshTimer);
    state.autoRefreshTimer = null;
  }
  const seconds = Number(state.preferences?.auto_refresh_seconds || 0);
  if (!seconds) return;
  state.autoRefreshTimer = setInterval(() => {
    maybeAutoRefresh();
  }, seconds * 1000);
}

function maybeAutoRefresh() {
  if (document.hidden || isModalOpen() || state.running) return;
  const active = document.activeElement;
  if (active && active.closest && active.closest("input, textarea, select, [contenteditable='true']")) return;
  const view = state.view;
  if (!["dashboard", "monitoring", "history", "logs", "reports"].includes(view)) return;
  const run = view === "dashboard"
    ? loadOverview().then(() => { if (state.view === "dashboard") renderDashboard(); })
    : view === "monitoring"
      ? Promise.all([
        loadMonitorHistory(),
        loadMonitoringWidgets({ preserveDirty: state.monitoringDirty }),
      ]).then(() => {
        if (state.view === "monitoring") {
          updateMonitoringData();
          updateMonitoringWidgets();
        }
      })
      : view === "history"
        ? loadHistory().then(() => { if (state.view === "history") renderHistory(); })
        : view === "logs"
          ? loadLogs().then(() => { if (state.view === "logs") renderLogs(); })
          : loadReports().then(() => { if (state.view === "reports") renderReports(); });
  run.catch(() => {});
}

async function refreshCurrent() {
  try {
    if (state.view === "dashboard") {
      await loadOverview();
      renderDashboard();
    } else if (state.view === "console") {
      renderConsole();
    } else if (state.view === "monitoring") {
      await Promise.all([loadMonitorHistory(), loadMonitoringWidgets({ preserveDirty: state.monitoringDirty })]);
      renderMonitoring();
    } else if (state.view === "crypto") {
      await loadCrypto();
      renderCrypto();
    } else if (state.view === "pipelines") {
      await loadPipelines();
      renderPipelines();
    } else if (state.view === "reports") {
      await loadReports();
      renderReports();
    } else if (state.view === "history") {
      await loadHistory();
      renderHistory();
    } else if (state.view === "logs") {
      await loadLogs();
      renderLogs();
    } else if (state.view === "owasp") {
      await loadOwasp();
      renderOwasp();
    } else if (state.view === "settings") {
      await loadSettings();
      renderSettings();
    } else if (state.view === "tools") {
      await loadThirdpartyTools();
      renderTools();
    } else if (state.view === "automation") {
      await loadAutomation();
      renderAutomation();
    } else if (state.view === "mcp") {
      await loadMcp();
      renderMcp();
    } else {
      renderHelp();
    }
  } catch (error) {
    toast(error.message, "err");
  }
}

async function route() {
  const app = $("#app");
  if (!app || app.classList.contains("hidden")) return;
  const { view } = parseRoute();
  const allowed = ["dashboard", "console", "monitoring", "crypto", "pipelines", "reports", "history", "logs", "owasp", "tools", "automation", "mcp", "help", "settings"];
  const nextView = allowed.includes(view) ? view : "dashboard";
  if (state.view === "monitoring" && nextView !== "monitoring" && typeof stopMonitoringPolling === "function") {
    stopMonitoringPolling();
  }
  state.view = nextView;
  markActiveNav(state.view);
  if (typeof ensureWorkspaceTab === "function") ensureWorkspaceTab(state.view, { render: false });
  if (typeof renderWorkspaceTabs === "function") renderWorkspaceTabs();
  closeSidebar();
  try {
    if (state.view === "dashboard") {
      if (!state.overview) renderLoading();
      await loadOverview();
      renderDashboard();
    } else if (state.view === "console") {
      renderConsole();
    } else if (state.view === "monitoring") {
      if (!state.monitorHistory) renderLoading();
      await Promise.all([
        loadMonitorHistory(),
        loadMonitoringWidgets({ preserveDirty: state.monitoringDirty }),
      ]);
      renderMonitoring();
    } else if (state.view === "crypto") {
      if (!state.cryptoStatus) renderLoading();
      await loadCrypto();
      renderCrypto();
    } else if (state.view === "pipelines") {
      await loadPipelines();
      renderPipelines();
    } else if (state.view === "reports") {
      if (!state.reports) renderLoading();
      await loadReports();
      renderReports();
    } else if (state.view === "history") {
      if (!state.history) renderLoading();
      await loadHistory();
      renderHistory();
    } else if (state.view === "logs") {
      if (!state.logs) renderLoading();
      await loadLogs();
      renderLogs();
    } else if (state.view === "owasp") {
      if (!state.owasp) renderLoading();
      await loadOwasp();
      renderOwasp();
    } else if (state.view === "settings") {
      if (!state.preferences) renderLoading();
      await loadSettings();
      renderSettings();
    } else if (state.view === "tools") {
      if (!state.thirdparty) renderLoading();
      await loadThirdpartyTools();
      renderTools();
    } else if (state.view === "automation") {
      if (!state.automation) renderLoading();
      await loadAutomation();
      renderAutomation();
    } else if (state.view === "mcp") {
      if (!state.mcpStatus) renderLoading();
      await loadMcp();
      renderMcp();
    } else {
      renderHelp();
    }
  } catch (error) {
    if (error.status === 401) return;
    $("#view").innerHTML = `<div class="empty">${icon("alert")} ${esc(error.message)}</div>`;
    toast(error.message, "err");
  }
}

function renderPalette() {
  const list = $("#palette-list");
  if (!list) return;
  const query = state.paletteQuery.trim().toLowerCase();
  const views = PALETTE_VIEWS.filter((item) => {
    const title = localizeTitle(item.title);
    return !query || title.toLowerCase().includes(query) || item.title.toLowerCase().includes(query) || item.view.includes(query);
  });
  const commands = state.commands
    .filter((command) => !query || `${command.id} ${command.help} ${command.group}`.toLowerCase().includes(query))
    .slice(0, 60);
  const html = [];
  if (views.length) {
    html.push('<div class="palette-group">Views</div>');
    html.push(...views.map((item) => `<button class="palette-item" type="button" data-palette-view="${esc(item.view)}"><span>${icon(item.icon)} ${esc(localizeTitle(item.title))}</span><span class="faint">open</span></button>`));
  }
  if (commands.length) {
    html.push('<div class="palette-group">Commands</div>');
    html.push(...commands.map((command) => `<button class="palette-item" type="button" data-palette-command="${esc(command.id)}"><span class="mono">${esc(command.id)}</span><span class="faint">${esc(command.group)}</span></button>`));
  }
  list.innerHTML = html.length ? html.join("") : '<div class="empty">No matches. Try another query.</div>';
}

function openPalette() {
  state.paletteQuery = "";
  const body = openModal("Search", `<input class="palette-input" id="palette-input" type="search" placeholder="Jump to a view or search ${state.commands.length} commands…" autocomplete="off"><div class="palette-list" id="palette-list"></div>`);
  const input = $("#palette-input", body);
  renderPalette();
  input.focus();
  input.addEventListener("input", () => {
    state.paletteQuery = input.value;
    renderPalette();
  });
  const movePalette = (direction) => {
    const items = $$("#palette-list .palette-item");
    if (!items.length) return;
    const currentIndex = items.indexOf(document.activeElement);
    let next = currentIndex + direction;
    if (currentIndex < 0) next = direction > 0 ? 0 : items.length - 1;
    next = Math.max(0, Math.min(items.length - 1, next));
    items[next].focus();
  };
  input.addEventListener("keydown", (event) => {
    if (event.key === "ArrowDown") {
      event.preventDefault();
      movePalette(1);
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      movePalette(-1);
    } else if (event.key === "Enter") {
      event.preventDefault();
      const active = document.activeElement?.closest?.(".palette-item");
      const first = active || $("#palette-list .palette-item");
      first?.click();
    }
  });
  $("#palette-list", body).addEventListener("keydown", (event) => {
    if (!event.target.closest(".palette-item")) return;
    if (event.key === "ArrowDown") {
      event.preventDefault();
      movePalette(1);
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      movePalette(-1);
    } else if (event.key === "Escape") {
      closeModal();
    }
  });
  $("#palette-list", body).addEventListener("click", (event) => {
    const viewButton = event.target.closest("[data-palette-view]");
    const commandButton = event.target.closest("[data-palette-command]");
    if (!viewButton && !commandButton) return;
    closeModal();
    if (viewButton) navigate(`#${viewButton.dataset.paletteView}`);
    else navigate(`#console?cmd=${encodeURIComponent(commandButton.dataset.paletteCommand)}`);
  });
}

async function onLoginSubmit(event) {
  event.preventDefault();
  const button = $("#login-submit");
  const errorNode = $("#login-error");
  const username = $("#login-username").value.trim();
  const password = $("#login-password").value;
  const totp = $("#login-totp").value.trim();
  if (!username || !password) {
    errorNode.textContent = "Enter your username and password.";
    errorNode.classList.remove("hidden");
    return;
  }
  if (state.auth.totp_enabled && !/^\d{6}$/.test(totp)) {
    errorNode.textContent = "Enter the 6-digit authenticator code.";
    errorNode.classList.remove("hidden");
    return;
  }
  errorNode.classList.add("hidden");
  const original = button.innerHTML;
  button.disabled = true;
  button.innerHTML = '<span class="spinner"></span><span>Signing in…</span>';
  try {
    const result = await api("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ username, password, totp: totp || undefined }),
    });
    state.csrf = result.csrf_token;
    state.auth = {
      required: true,
      authenticated: true,
      username: result.username,
      totp_enabled: state.auth.totp_enabled,
      csrf: result.csrf_token,
    };
    $("#login-password").value = "";
    $("#login-totp").value = "";
    showApp();
    updateAuthUI();
    await startApp();
  } catch (error) {
    errorNode.textContent = error.message;
    errorNode.classList.remove("hidden");
  } finally {
    button.disabled = false;
    button.innerHTML = original;
  }
}

async function logout() {
  try {
    await api("/api/auth/logout", { method: "POST", body: "{}" });
  } catch (error) {
    if (error.status !== 401) toast(error.message, "err");
  }
  if (state.autoRefreshTimer) {
    clearInterval(state.autoRefreshTimer);
    state.autoRefreshTimer = null;
  }
  if (typeof stopMonitoringPolling === "function") stopMonitoringPolling();
  state.csrf = null;
  state.preferences = null;
  state.preferencesDefaults = null;
  state.integrations = {};
  state.overview = null;
  state.result = null;
  state.monitorHistory = null;
  state.monitorResult = null;
  state.monitoringWidgets = [];
  state.monitoringGroups = [];
  state.monitoringAvailableCommands = [];
  state.monitoringDirty = false;
  state.dragWidgetId = null;
  state.pipelines = [];
  state.pipelineRuns = [];
  state.pipelineResult = null;
  state.pipelineResultPipelineId = null;
  state.cryptoStatus = null;
  state.cryptoResult = null;
  state.cryptoTemplates = null;
  state.pipelineConvert = null;
  state.automationHistory = null;
  state.reports = null;
  state.logs = null;
  state.auth = { ...state.auth, authenticated: false, username: null, csrf: null };
  closeModal();
  showLogin({ totp_enabled: state.auth.totp_enabled });
}

async function startApp() {
  const [catalog, overview, pipelineData, health, settingsData] = await Promise.all([
    api("/api/commands"),
    api("/api/overview"),
    api("/api/pipelines"),
    api("/api/health"),
    api("/api/settings"),
  ]);
  state.commands = catalog.commands || [];
  state.groups = catalog.groups || [];
  state.runtimes = catalog.runtimes || state.runtimes;
  state.nativeAvailable = Boolean(catalog.native && catalog.native.available);
  state.nativeFunctions = (catalog.native && catalog.native.functions) || [];
  state.byId = new Map(state.commands.map((command) => [command.id, command]));
  state.exportFormats = catalog.export_formats && catalog.export_formats.length
    ? catalog.export_formats
    : state.exportFormats;
  state.monitoringAvailableCommands = catalog.monitorable_commands || [];
  state.overview = overview;
  state.pipelines = pipelineData.pipelines || [];
  state.health = health;
  state.preferencesDefaults = settingsData.defaults || null;
  state.preferences = settingsData.preferences || null;
  state.integrations = settingsData.integrations || state.integrations || {};
  applyPreferences(state.preferences);
  if (health.version) $("#server-version").textContent = `v${health.version}`;
  renderGroupNav();
  updateAuthUI();
  if (!location.hash) location.hash = `#${state.preferences?.default_view || "dashboard"}`;
  await route();
}

async function boot() {
  initTheme();
  bindGlobalUI();
  $("#login-form")?.addEventListener("submit", onLoginSubmit);
  window.addEventListener("hashchange", () => {
    if ($("#app") && !$("#app").classList.contains("hidden")) route();
  });
  try {
    const status = await api("/api/auth/status");
    state.auth = {
      required: Boolean(status.auth_required),
      authenticated: Boolean(status.authenticated),
      username: status.username || null,
      totp_enabled: Boolean(status.totp_enabled),
      csrf: status.csrf_token || null,
    };
    state.csrf = state.auth.csrf;
    if (state.auth.required && !state.auth.authenticated) {
      showLogin(status);
      return;
    }
    showApp();
    updateAuthUI();
    await startApp();
  } catch (error) {
    showBootError(`Cannot initialize the dashboard: ${error.message}`);
  }
}

document.addEventListener("DOMContentLoaded", boot);
