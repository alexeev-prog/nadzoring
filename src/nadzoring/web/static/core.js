"use strict";

const state = {
  commands: [],
  groups: [],
  byId: new Map(),
  view: "dashboard",
  overview: null,
  pipelines: [],
  selectedPipelineId: null,
  pipelineRuns: [],
  pipelineResult: null,
  pipelineResultPipelineId: null,
  selectedCommandId: null,
  pickerFilter: "",
  pickerGroup: "",
  result: null,
  savedResults: null,
  savedResultCommands: [],
  savedResultCommand: "",
  savedResultDetail: null,
  running: false,
  history: null,
  historyHours: "24",
  historyKind: "",
  historyTarget: "",
  monitorHistory: null,
  monitorCommandId: "monitor http",
  monitorResult: null,
  monitoringWidgets: [],
  monitoringGroups: [],
  monitoringAvailableCommands: [],
  monitoringDirty: false,
  monitoringPollTimer: null,
  dragWidgetId: null,
  settingsDirty: false,
  reports: null,
  logs: null,
  owasp: null,
  owaspFramework: "all",
  logLimit: "200",
  logLevel: "",
  logEvent: "",
  health: null,
  auth: { required: false, authenticated: true, username: null, totp_enabled: false },
  csrf: null,
  helpFilter: "",
  paletteQuery: "",
  preferences: null,
  preferencesDefaults: null,
  integrations: {},
  exportFormats: ["json", "csv", "markdown", "yaml", "prometheus", "grafana"],
  runtimes: ["auto", "native", "python"],
  nativeAvailable: false,
  nativeFunctions: [],
  autoRefreshTimer: null,
  uiState: null,
  uiStateTimer: null,
  consoleDraftValues: null,
  consoleRestored: false,
  focusConsoleSearch: false,
  thirdparty: null,
  automation: null,
  automationHistory: null,
  mcpStatus: null,
  mcpCatalog: null,
  mcpTokens: [],
  mcpRoles: [],
  mcpQuery: "",
  cryptoStatus: null,
  cryptoResult: null,
  cryptoTemplates: null,
  cryptoForm: null,
  cryptoScenarioId: null,
  pipelineConvert: null,
  pipelineRuns: [],
};

const ACCENT_CHOICES = ["default", "blue", "teal", "violet", "amber", "rose", "emerald", "indigo"];
const WORKSPACE_VIEWS = [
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
const WORKSPACE_TAB_LIMIT = 8;

const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));

function esc(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function icon(name, cls = "") {
  return `<svg class="icon ${cls}" aria-hidden="true"><use href="#i-${name}"/></svg>`;
}

function fmtMs(value) {
  if (value === null || value === undefined || Number.isNaN(Number(value))) return "—";
  const n = Number(value);
  if (n >= 1000) return `${(n / 1000).toFixed(2)} s`;
  return `${n.toFixed(n < 10 ? 2 : 0)} ms`;
}

function fmtDate(value) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return date.toLocaleString(undefined, { month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit" });
}

function fmtDateLong(value) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return date.toLocaleString(undefined, {
    month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit",
  });
}

function fmtBytes(value) {
  const n = Number(value || 0);
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

function fmtCell(value) {
  if (value === null || value === undefined || value === "") return '<span class="faint">—</span>';
  if (typeof value === "object") return `<span class="mono">${esc(JSON.stringify(value))}</span>`;
  return esc(value);
}

function badge(kind, text) {
  return `<span class="badge ${kind}">${esc(text)}</span>`;
}

function statusBadge(ok, exitCode) {
  if (ok) return badge("ok", "ok");
  return badge("err", exitCode === null || exitCode === undefined ? "error" : `exit ${exitCode}`);
}

function levelBadge(level) {
  const normalized = String(level || "info").toLowerCase();
  const kind = normalized === "error" ? "err" : normalized === "warning" ? "warn" : "muted";
  return badge(kind, normalized);
}

function confirmDestructive(message) {
  if (state.preferences && state.preferences.confirm_destructive === false) return true;
  return window.confirm(message);
}

function toast(message, kind = "") {
  const root = $("#toast-root");
  if (!root) return;
  const node = document.createElement("div");
  node.className = `toast ${kind}`;
  node.textContent = message;
  root.appendChild(node);
  setTimeout(() => node.remove(), 4200);
}

const safeStorage = {
  get(key) {
    try {
      return localStorage.getItem(key);
    } catch {
      return null;
    }
  },
  set(key, value) {
    try {
      localStorage.setItem(key, value);
    } catch {
      /* storage can be unavailable in private previews */
    }
  },
};

async function api(path, options = {}) {
  const method = (options.method || "GET").toUpperCase();
  const headers = { ...(options.headers || {}) };
  if (options.body !== undefined && options.body !== null) headers["Content-Type"] = "application/json";
  if (method !== "GET" && method !== "HEAD" && state.csrf) headers["X-CSRF-Token"] = state.csrf;
  const response = await fetch(path, { ...options, method, headers, credentials: "same-origin" });
  const text = await response.text();
  let data = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = { error: text };
    }
  }
  if (!response.ok) {
    if (response.status === 401 && state.auth.required && !path.startsWith("/api/auth/")) {
      showLogin({ totp_enabled: state.auth.totp_enabled });
    }
    const error = new Error((data && data.error) || `HTTP ${response.status}`);
    error.status = response.status;
    error.data = data;
    throw error;
  }
  return data;
}

function setTitle(title) {
  const display = typeof localizeTitle === "function" ? localizeTitle(title) : title;
  const node = $("#page-title");
  if (node) node.textContent = display;
  document.title = `${display} · Nadzoring`;
}

function navigate(hash) {
  if (location.hash === hash) route();
  else location.hash = hash;
}

function parseRoute() {
  const raw = location.hash.replace(/^#/, "") || "dashboard";
  const [path, query] = raw.split("?");
  const params = new URLSearchParams(query || "");
  const [view, ...rest] = path.split("/").filter(Boolean);
  return { view: view || "dashboard", rest, params };
}

function markActiveNav(view) {
  $$(".nav-item").forEach((item) => item.classList.toggle("active", item.dataset.nav === view));
}

function openSidebar() {
  $("#sidebar")?.classList.add("open");
  $("#sidebar-backdrop")?.classList.add("show");
  document.body.classList.add("nav-open");
  $("#menu-toggle")?.setAttribute("aria-expanded", "true");
}

function closeSidebar() {
  $("#sidebar")?.classList.remove("open");
  $("#sidebar-backdrop")?.classList.remove("show");
  document.body.classList.remove("nav-open");
  $("#menu-toggle")?.setAttribute("aria-expanded", "false");
}

function toggleSidebar() {
  if ($("#sidebar")?.classList.contains("open")) closeSidebar();
  else openSidebar();
}

function applyTheme(theme, persist = true) {
  const chosen = theme === "light" ? "light" : "dark";
  document.documentElement.dataset.theme = chosen;
  safeStorage.set("nadzoring-theme", chosen);
  if (document.documentElement.dataset.accent === "custom") {
    applyAccent(safeStorage.get("nadzoring-accent") || "default", false);
  }
  if (persist && state.preferences && state.preferences.theme !== chosen) {
    state.preferences = { ...state.preferences, theme: chosen };
    api("/api/settings", { method: "PUT", body: JSON.stringify({ theme: chosen }) }).catch(() => {});
  }
}

const CUSTOM_ACCENT_VARS = ["--accent", "--accent-hover", "--accent-contrast", "--accent-soft"];

function hexToRgb(hex) {
  const value = String(hex || "").replace("#", "");
  return {
    r: parseInt(value.slice(0, 2), 16),
    g: parseInt(value.slice(2, 4), 16),
    b: parseInt(value.slice(4, 6), 16),
  };
}

function mixHex(hex, target, amount) {
  const { r, g, b } = hexToRgb(hex);
  const tr = target === "white" ? 255 : 0;
  const mix = (channel) => Math.round(channel + (tr - channel) * amount);
  return `#${[mix(r), mix(g), mix(b)].map((part) => part.toString(16).padStart(2, "0")).join("")}`;
}

function relativeLuminance(hex) {
  const { r, g, b } = hexToRgb(hex);
  const channel = (value) => {
    const normalized = value / 255;
    return normalized <= 0.03928 ? normalized / 12.92 : ((normalized + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b);
}

function contrastRatio(first, second) {
  const a = relativeLuminance(first);
  const b = relativeLuminance(second);
  return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
}

function applyCustomAccent(hex) {
  const { r, g, b } = hexToRgb(hex);
  const darkTheme = document.documentElement.dataset.theme !== "light";
  const root = document.documentElement.style;
  const darkContrast = contrastRatio(hex, "#111111");
  const lightContrast = contrastRatio(hex, "#ffffff");
  const contrast = darkContrast >= lightContrast ? "#111111" : "#ffffff";
  root.setProperty("--accent", hex);
  root.setProperty("--accent-hover", mixHex(hex, darkTheme ? "white" : "black", 0.18));
  root.setProperty("--accent-contrast", contrast);
  root.setProperty("--accent-soft", `rgba(${r}, ${g}, ${b}, ${darkTheme ? 0.17 : 0.11})`);
}

function clearCustomAccent() {
  for (const variable of CUSTOM_ACCENT_VARS) document.documentElement.style.removeProperty(variable);
}

function normaliseAccent(accent) {
  const chosen = String(accent || "default").trim().toLowerCase();
  if (ACCENT_CHOICES.includes(chosen)) return chosen;
  if (/^#[0-9a-f]{6}$/.test(chosen)) return chosen;
  return "default";
}

function applyAccent(accent, persist = true) {
  const chosen = normaliseAccent(accent);
  const isCustom = chosen.startsWith("#");
  document.documentElement.dataset.accent = isCustom ? "custom" : chosen;
  if (isCustom) applyCustomAccent(chosen);
  else clearCustomAccent();
  safeStorage.set("nadzoring-accent", chosen);
  const currentAccent = (state.preferences && state.preferences.accent) || "default";
  if (persist && state.preferences && currentAccent !== chosen) {
    state.preferences = { ...state.preferences, accent: chosen };
    api("/api/settings", { method: "PUT", body: JSON.stringify({ accent: chosen }) }).catch(() => {});
  }
}

function defaultUiState() {
  return {
    favorites: [],
    consoleHistory: [],
    consoleMode: "all",
    consoleCommand: null,
    consoleGroup: "",
    consoleSearch: "",
    consoleWidth: 285,
    pipelinesWidth: 270,
    sidebarWidth: 228,
    monitorWidth: 250,
    cryptoPreviewWidth: 380,
    cryptoTab: "workflow",
    automationTab: "alerts",
    pipelinePanel: "builder",
    pipelineConvertTarget: "github",
    settingsTab: "appearance",
    toolsTab: "tools",
    openTabs: ["dashboard"],
    previewTab: null,
    tableWidths: {},
  };
}

function sanitiseTableWidths(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return {};
  const result = {};
  for (const [key, value] of Object.entries(raw)) {
    if (!value || typeof value !== "object" || Array.isArray(value)) continue;
    const columns = {};
    for (const [column, width] of Object.entries(value)) {
      const numeric = Number(width);
      if (Number.isFinite(numeric) && numeric >= 56 && numeric <= 1400) columns[String(column).slice(0, 80)] = Math.round(numeric);
    }
    if (Object.keys(columns).length) result[String(key).slice(0, 180)] = columns;
  }
  return result;
}

function readLocalUiState() {
  const raw = safeStorage.get("nadzoring-ui-state");
  if (!raw) return {};
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {};
  } catch {
    return {};
  }
}

function loadUiState() {
  const local = readLocalUiState();
  const server = state.preferences && state.preferences.ui_state && typeof state.preferences.ui_state === "object"
    ? state.preferences.ui_state
    : {};
  const merged = { ...defaultUiState(), ...local, ...server };
  for (const key of ["consoleWidth", "pipelinesWidth", "sidebarWidth", "monitorWidth", "cryptoPreviewWidth"]) {
    const width = Number(merged[key]);
    merged[key] = Number.isFinite(width) && width > 0 ? width : defaultUiState()[key];
  }
  merged.tableWidths = sanitiseTableWidths(merged.tableWidths);
  merged.openTabs = sanitiseOpenTabs(merged.openTabs);
  merged.previewTab = sanitisePreviewTab(merged.previewTab, merged.openTabs);
  return merged;
}

function workspaceViewMeta(view) {
  return WORKSPACE_VIEWS.find((item) => item.view === view) || null;
}

function sanitiseOpenTabs(raw) {
  const allowed = new Set(WORKSPACE_VIEWS.map((item) => item.view));
  const result = [];
  if (Array.isArray(raw)) {
    for (const item of raw) {
      if (typeof item === "string" && allowed.has(item) && !result.includes(item) && result.length < WORKSPACE_TAB_LIMIT) {
        result.push(item);
      }
    }
  }
  if (!result.includes("dashboard")) result.unshift("dashboard");
  return result.slice(0, WORKSPACE_TAB_LIMIT);
}

function sanitisePreviewTab(raw, tabs = []) {
  if (typeof raw !== "string" || !workspaceViewMeta(raw) || raw === "dashboard" || tabs.includes(raw)) return null;
  return raw;
}

function visibleWorkspaceTabs() {
  const ui = state.uiState || defaultUiState();
  const tabs = sanitiseOpenTabs(ui.openTabs);
  const preview = sanitisePreviewTab(ui.previewTab, tabs);
  return { tabs, preview, all: preview ? [...tabs, preview] : [...tabs] };
}

function ensureWorkspaceTab(view, { render = true, promote = false } = {}) {
  if (!workspaceViewMeta(view)) return;
  const ui = state.uiState || defaultUiState();
  const tabs = sanitiseOpenTabs(ui.openTabs);
  const preview = sanitisePreviewTab(ui.previewTab, tabs);
  if (promote) {
    const nextTabs = tabs.includes(view) ? tabs : [...tabs, view];
    while (nextTabs.length > WORKSPACE_TAB_LIMIT) {
      const removable = nextTabs.findIndex((item) => item !== "dashboard" && item !== view);
      if (removable < 0) break;
      nextTabs.splice(removable, 1);
    }
    persistUiState({ openTabs: nextTabs, previewTab: null });
  } else if (tabs.includes(view)) {
    if (preview !== null) persistUiState({ openTabs: tabs, previewTab: null });
  } else if (preview !== view) {
    persistUiState({ openTabs: tabs, previewTab: view });
  } else if (!(state.uiState && Array.isArray(state.uiState.openTabs))) {
    persistUiState({ openTabs: tabs, previewTab: preview });
  }
  if (render) renderWorkspaceTabs();
}

function promoteWorkspaceTab(view) {
  if (!workspaceViewMeta(view)) return false;
  const ui = state.uiState || defaultUiState();
  const tabs = sanitiseOpenTabs(ui.openTabs);
  const preview = sanitisePreviewTab(ui.previewTab, tabs);
  if (tabs.includes(view) || preview !== view) return false;
  ensureWorkspaceTab(view, { render: true, promote: true });
  return true;
}

function promotePreviewTab() {
  const ui = state.uiState || defaultUiState();
  if (ui.previewTab && ui.previewTab === state.view) promoteWorkspaceTab(state.view);
}

function closeWorkspaceTabs(views) {
  const ui = state.uiState || defaultUiState();
  const tabs = sanitiseOpenTabs(ui.openTabs);
  const preview = sanitisePreviewTab(ui.previewTab, tabs);
  const targets = new Set(views.filter((item) => typeof item === "string" && item !== "dashboard" && workspaceViewMeta(item)));
  if (!targets.size) return;
  const remainingTabs = tabs.filter((item) => !targets.has(item));
  const remainingPreview = preview && !targets.has(preview) ? preview : null;
  persistUiState({ openTabs: remainingTabs, previewTab: remainingPreview });
  if (targets.has(state.view)) {
    const next = remainingPreview || remainingTabs[remainingTabs.length - 1] || "dashboard";
    navigate(`#${next}`);
  } else {
    renderWorkspaceTabs();
  }
}

function closeWorkspaceTab(view) {
  closeWorkspaceTabs([view]);
}

function closeAllWorkspaceTabs() {
  const { all } = visibleWorkspaceTabs();
  closeWorkspaceTabs(all.filter((view) => view !== "dashboard"));
}

function renderWorkspaceTabs() {
  const container = $("#workspace-tabs");
  if (!container) return;
  const visible = visibleWorkspaceTabs();
  let { tabs, preview } = visible;
  let all = [...visible.all];
  if (workspaceViewMeta(state.view) && !all.includes(state.view)) {
    if (state.view === "dashboard") {
      all = [...tabs];
    } else {
      preview = state.view;
      all = [...tabs, preview];
    }
  }
  const tFn = (key, fallback) => (typeof t === "function" ? t(key) : fallback);
  container.innerHTML = `
    ${all.map((view) => {
      const meta = workspaceViewMeta(view);
      if (!meta) return "";
      const active = view === state.view;
      const isPreview = view === preview && !tabs.includes(view);
      const title = typeof localizeTitle === "function" ? localizeTitle(meta.title) : meta.title;
      const tabTitle = isPreview ? `${title} · ${tFn("tabs.preview", "Preview")}` : title;
      const closeButton = view !== "dashboard"
        ? `<button class="workspace-tab-close" type="button" data-close-tab="${esc(view)}" aria-label="${esc(tFn("tabs.close", "Close tab"))}" title="${esc(tFn("tabs.close", "Close tab"))}">${icon("x")}</button>`
        : "";
      return `<div class="workspace-tab ${active ? "active" : ""} ${isPreview ? "preview" : ""}" role="presentation" data-tab-preview="${isPreview ? "1" : "0"}">
        <a class="workspace-tab-link" href="#${esc(view)}" role="tab" aria-selected="${active ? "true" : "false"}" data-tab-view="${esc(view)}" title="${esc(tabTitle)}">${icon(meta.icon)}<span>${esc(title)}</span>${isPreview ? `<span class="workspace-tab-preview-dot" title="${esc(tFn("tabs.preview", "Preview"))}"></span>` : ""}</a>
        ${closeButton}
      </div>`;
    }).join("")}
    <button class="workspace-tab-add" id="workspace-tab-add" type="button" title="${esc(tFn("tabs.add", "Add tab"))}" aria-label="${esc(tFn("tabs.add", "Add tab"))}">${icon("plus")}</button>
    <button class="workspace-tab-manage" id="workspace-tabs-manage" type="button" title="${esc(tFn("tabs.manage", "Manage tabs"))}" aria-label="${esc(tFn("tabs.manage", "Manage tabs"))}">${icon("layers")}</button>
    <button class="workspace-tab-manage" id="workspace-tabs-close-all" type="button" title="${esc(tFn("tabs.closeAllTabs", "Close all tabs"))}" aria-label="${esc(tFn("tabs.closeAllTabs", "Close all tabs"))}">${icon("trash")}</button>`;
  if (!container.dataset.tabsBound) {
    container.dataset.tabsBound = "1";
    container.addEventListener("click", (event) => {
      const closeButton = event.target.closest("[data-close-tab]");
      if (closeButton) {
        event.preventDefault();
        event.stopPropagation();
        closeWorkspaceTab(closeButton.dataset.closeTab);
        return;
      }
      const addButton = event.target.closest("#workspace-tab-add");
      if (addButton) {
        event.preventDefault();
        openTabPickerModal();
        return;
      }
      const manageButton = event.target.closest("#workspace-tabs-manage");
      if (manageButton) {
        event.preventDefault();
        openTabManagerModal();
        return;
      }
      const closeAllButton = event.target.closest("#workspace-tabs-close-all");
      if (closeAllButton) {
        event.preventDefault();
        closeAllWorkspaceTabs();
        return;
      }
      const link = event.target.closest("[data-tab-view]");
      if (link) {
        event.preventDefault();
        navigate(`#${link.dataset.tabView}`);
      }
    });
  }
}

function openTabPickerModal() {
  if (typeof openModal !== "function") return;
  const { tabs, preview } = visibleWorkspaceTabs();
  const tFn = (key, fallback) => (typeof t === "function" ? t(key) : fallback);
  const body = openModal(tFn("tabs.add", "Add tab"), `
    <p class="muted">${esc(tFn("tabs.choose", "Choose a view to open as a tab"))}</p>
    <div class="tab-picker-grid">${WORKSPACE_VIEWS.map((meta) => {
      const open = tabs.includes(meta.view) || preview === meta.view;
      const title = typeof localizeTitle === "function" ? localizeTitle(meta.title) : meta.title;
      return `<button class="tab-picker-item ${open ? "open" : ""}" type="button" data-pick-tab="${esc(meta.view)}">${icon(meta.icon)}<span><strong>${esc(title)}</strong><small>${esc(open ? tFn("tabs.alreadyOpen", "Already open") : tFn("tabs.open", "Open"))}</small></span></button>`;
    }).join("")}</div>
    <div class="modal-actions"><button class="btn" type="button" data-tab-reset>${esc(tFn("tabs.reset", "Reset to dashboard"))}</button><button class="btn" type="button" data-close>${esc(tFn("common.close", "Close"))}</button></div>`);
  body.querySelector(".tab-picker-grid")?.addEventListener("click", (event) => {
    const button = event.target.closest("[data-pick-tab]");
    if (!button) return;
    const view = button.dataset.pickTab;
    if (!workspaceViewMeta(view)) return;
    ensureWorkspaceTab(view, { render: false, promote: true });
    closeModal();
    navigate(`#${view}`);
    renderWorkspaceTabs();
  });
  body.querySelector("[data-tab-reset]")?.addEventListener("click", () => {
    persistUiState({ openTabs: ["dashboard"], previewTab: null });
    closeModal();
    navigate("#dashboard");
    renderWorkspaceTabs();
  });
}

function openTabManagerModal() {
  if (typeof openModal !== "function") return;
  const { tabs, preview, all } = visibleWorkspaceTabs();
  const tFn = (key, fallback) => (typeof t === "function" ? t(key) : fallback);
  const body = openModal(tFn("tabs.manage", "Manage tabs"), `
    <p class="muted">${esc(tFn("tabs.manageHint", "Select tabs to close, close others or close all non-dashboard tabs."))}</p>
    <div class="tab-manager-list">${all.map((view) => {
      const meta = workspaceViewMeta(view);
      if (!meta) return "";
      const title = typeof localizeTitle === "function" ? localizeTitle(meta.title) : meta.title;
      const isPreview = view === preview && !tabs.includes(view);
      const fixed = view === "dashboard";
      return `<label class="tab-manager-row">
        <input type="checkbox" data-tab-manage-item value="${esc(view)}" ${fixed ? "checked disabled" : ""}>
        <span class="tab-manager-label">${icon(meta.icon)} ${esc(title)}${isPreview ? ` <small>${esc(tFn("tabs.preview", "Preview"))}</small>` : ""}</span>
      </label>`;
    }).join("")}</div>
    <div class="modal-actions">
      <button class="btn" type="button" data-tab-close-others>${esc(tFn("tabs.closeOthers", "Close others"))}</button>
      <button class="btn" type="button" data-tab-close-all>${esc(tFn("tabs.closeAllTabs", "Close all tabs"))}</button>
      <span class="spacer"></span>
      <button class="btn" type="button" data-close>${esc(tFn("common.close", "Close"))}</button>
      <button class="btn btn-primary" type="button" data-tab-close-selected>${esc(tFn("tabs.closeSelected", "Close selected"))}</button>
    </div>`);
  body.querySelector("[data-tab-close-selected]")?.addEventListener("click", () => {
    const selected = $$("[data-tab-manage-item]:checked:not(:disabled)", body).map((input) => input.value);
    closeWorkspaceTabs(selected);
    closeModal();
  });
  body.querySelector("[data-tab-close-others]")?.addEventListener("click", () => {
    const current = state.view;
    const { all: currentTabs } = visibleWorkspaceTabs();
    closeWorkspaceTabs(currentTabs.filter((view) => view !== "dashboard" && view !== current));
    promoteWorkspaceTab(current);
    closeModal();
  });
  body.querySelector("[data-tab-close-all]")?.addEventListener("click", () => {
    closeAllWorkspaceTabs();
    closeModal();
  });
}

function applyLayoutState() {
  const ui = state.uiState || defaultUiState();
  const root = document.documentElement.style;
  root.setProperty("--console-picker-width", `${Math.max(220, Math.min(520, Number(ui.consoleWidth) || 285))}px`);
  root.setProperty("--pipelines-list-width", `${Math.max(220, Math.min(460, Number(ui.pipelinesWidth) || 270))}px`);
  root.setProperty("--sidebar-width", `${Math.max(180, Math.min(420, Number(ui.sidebarWidth) || 228))}px`);
  root.setProperty("--monitor-list-width", `${Math.max(200, Math.min(420, Number(ui.monitorWidth) || 250))}px`);
  root.setProperty("--crypto-preview-width", `${Math.max(280, Math.min(620, Number(ui.cryptoPreviewWidth) || 380))}px`);
}

function setSidebarCollapsed(collapsed, persist = true) {
  const value = Boolean(collapsed);
  document.getElementById("app")?.classList.toggle("sidebar-collapsed", value);
  document.documentElement.classList.toggle("sidebar-collapsed", value);
  const button = $("#sidebar-collapse");
  if (button) {
    button.setAttribute("aria-expanded", value ? "false" : "true");
    button.title = value ? "Expand sidebar" : "Collapse sidebar";
    button.setAttribute("aria-label", button.title);
  }
  if (persist && state.preferences) {
    state.preferences = { ...state.preferences, sidebar_collapsed: value };
    api("/api/settings", { method: "PUT", body: JSON.stringify({ sidebar_collapsed: value }) }).catch(() => {});
  }
}

function tabsHtml(items, activeKey, dataAttr = "data-tab", label = "Sections") {
  return `<div class="tabs" role="tablist" aria-label="${esc(label)}">${items.map((item) => {
    const key = Array.isArray(item) ? item[0] : item.key;
    const text = Array.isArray(item) ? item[1] : item.label;
    const iconName = Array.isArray(item) ? item[2] : item.icon;
    const badge = Array.isArray(item) ? item[3] : item.badge;
    const active = key === activeKey;
    return `<button class="tab ${active ? "active" : ""}" type="button" role="tab" aria-selected="${active ? "true" : "false"}" ${dataAttr}="${esc(key)}" data-tab-key="${esc(key)}">${iconName ? icon(iconName) : ""}<span>${esc(text)}</span>${badge !== undefined && badge !== null && badge !== "" ? `<span class="tab-count">${esc(badge)}</span>` : ""}</button>`;
  }).join("")}</div>`;
}

function showTabPanel(root, dataAttr, key) {
  for (const button of $$(`[${dataAttr}]`, root)) {
    const active = button.dataset[dataAttr.replace(/^data-/, "").replace(/-([a-z])/g, (_m, c) => c.toUpperCase())] === key;
    button.classList.toggle("active", active);
    button.setAttribute("aria-selected", active ? "true" : "false");
  }
  for (const panel of $$("[data-tab-panel]", root)) {
    panel.classList.toggle("hidden", panel.dataset.tabPanel !== key);
  }
}

function persistUiState(patch = {}) {
  state.uiState = { ...(state.uiState || defaultUiState()), ...patch };
  applyLayoutState();
  safeStorage.set("nadzoring-ui-state", JSON.stringify(state.uiState));
  if (state.uiStateTimer) clearTimeout(state.uiStateTimer);
  state.uiStateTimer = setTimeout(() => {
    state.uiStateTimer = null;
    if (!state.preferences) return;
    state.preferences = { ...state.preferences, ui_state: state.uiState };
    api("/api/settings", { method: "PUT", body: JSON.stringify({ ui_state: state.uiState }) }).catch(() => {});
  }, 500);
}

function isFavoriteCommand(commandId) {
  return Boolean((state.uiState?.favorites || []).includes(commandId));
}

function toggleFavoriteCommand(commandId) {
  const favorites = Array.isArray(state.uiState?.favorites) ? state.uiState.favorites : [];
  const next = favorites.includes(commandId)
    ? favorites.filter((item) => item !== commandId)
    : [...favorites, commandId];
  persistUiState({ favorites: next });
  return next.includes(commandId);
}

function recordConsoleHistory(commandId, values) {
  const history = Array.isArray(state.uiState?.consoleHistory) ? state.uiState.consoleHistory : [];
  const snapshot = JSON.parse(JSON.stringify(values || {}));
  const entry = { command: commandId, values: snapshot, at: new Date().toISOString() };
  const signature = JSON.stringify(snapshot);
  const next = [
    entry,
    ...history.filter((item) => item.command !== commandId || JSON.stringify(item.values || {}) !== signature),
  ].slice(0, 50);
  persistUiState({ consoleHistory: next });
}

function tableHeaderCells(table) {
  return $$("thead tr:first-child th", table);
}

function tableColumnKey(cell, index) {
  if (!cell.dataset.columnKey) {
    const label = cell.textContent.trim().replace(/\s+/g, " ") || `column-${index + 1}`;
    cell.dataset.columnKey = label.slice(0, 80);
  }
  return cell.dataset.columnKey;
}

function resizableTableKey(table) {
  if (table.dataset.tableKey) return table.dataset.tableKey;
  const headers = tableHeaderCells(table).map((cell, index) => tableColumnKey(cell, index));
  const key = `${state.view || "view"}:${headers.join("|")}`.slice(0, 180);
  table.dataset.tableKey = key;
  return key;
}

function applyTableColumnWidths(table, widths = null) {
  const headers = tableHeaderCells(table);
  if (!headers.length) return;
  const stored = widths || (state.uiState?.tableWidths?.[resizableTableKey(table)] || {});
  const measured = headers.map((cell) => Math.max(64, Math.round(cell.getBoundingClientRect().width || 140)));
  const resolved = headers.map((cell, index) => {
    const value = Number(stored[tableColumnKey(cell, index)]);
    return Number.isFinite(value) && value >= 56 && value <= 1400 ? Math.round(value) : measured[index];
  });
  if (!headers.some((cell, index) => Number.isFinite(Number(stored[tableColumnKey(cell, index)])))) return;
  headers.forEach((cell, index) => { cell.style.width = `${resolved[index]}px`; });
  table.classList.add("columns-fixed");
  table.style.tableLayout = "fixed";
  table.style.width = `${resolved.reduce((sum, value) => sum + value, 0)}px`;
}

function resetTableColumnWidths(table) {
  if (!table) return;
  const key = resizableTableKey(table);
  for (const cell of tableHeaderCells(table)) {
    cell.style.width = "";
    cell.style.minWidth = "";
  }
  table.classList.remove("columns-fixed");
  table.style.tableLayout = "";
  table.style.width = "";
  const tableWidths = { ...(state.uiState?.tableWidths || {}) };
  delete tableWidths[key];
  persistUiState({ tableWidths });
}

function persistTableColumnWidths(table) {
  const headers = tableHeaderCells(table);
  if (!headers.length) return;
  const widths = {};
  headers.forEach((cell, index) => {
    const width = Math.round(cell.getBoundingClientRect().width);
    if (width > 0) widths[tableColumnKey(cell, index)] = width;
  });
  const key = resizableTableKey(table);
  persistUiState({ tableWidths: { ...(state.uiState?.tableWidths || {}), [key]: widths } });
}

function resizeTableColumn(table, columnIndex, width) {
  const headers = tableHeaderCells(table);
  const cell = headers[columnIndex];
  if (!cell) return;
  if (!table.classList.contains("columns-fixed")) {
    const initial = headers.map((item) => Math.max(64, Math.round(item.getBoundingClientRect().width || 140)));
    headers.forEach((item, index) => { item.style.width = `${initial[index]}px`; });
    table.classList.add("columns-fixed");
    table.style.tableLayout = "fixed";
  }
  const clamped = Math.max(56, Math.min(1400, Math.round(width)));
  cell.style.width = `${clamped}px`;
  const total = headers.reduce((sum, item) => sum + (parseFloat(item.style.width) || Math.round(item.getBoundingClientRect().width) || 140), 0);
  table.style.width = `${total}px`;
}

function enhanceResizableTables(root = document) {
  if (!root || typeof root.querySelectorAll !== "function") return;
  for (const table of $$("table", root)) {
    if (table.classList.contains("no-column-resize")) continue;
    const headers = tableHeaderCells(table);
    if (!headers.length) continue;
    table.classList.add("resizable-table");
    headers.forEach((cell, index) => {
      tableColumnKey(cell, index);
      if (cell.querySelector(":scope > .col-resize")) return;
      const handle = document.createElement("span");
      handle.className = "col-resize";
      handle.tabIndex = 0;
      handle.setAttribute("role", "separator");
      handle.setAttribute("aria-orientation", "vertical");
      handle.setAttribute("aria-label", `Resize column ${tableColumnKey(cell, index)}`);
      handle.dataset.colIndex = String(index);
      cell.appendChild(handle);
    });
    if (!table.dataset.widthsApplied) {
      table.dataset.widthsApplied = "1";
      applyTableColumnWidths(table);
    }
  }
}

function bindTableColumnResize() {
  document.addEventListener("pointerdown", (event) => {
    const handle = event.target.closest?.(".col-resize");
    if (!handle) return;
    const cell = handle.closest("th");
    const table = handle.closest("table");
    if (!cell || !table) return;
    event.preventDefault();
    const index = Number(handle.dataset.colIndex);
    const startX = event.clientX;
    const headers = tableHeaderCells(table);
    if (!table.classList.contains("columns-fixed")) {
      const initial = headers.map((item) => Math.max(64, Math.round(item.getBoundingClientRect().width || 140)));
      headers.forEach((item, itemIndex) => { item.style.width = `${initial[itemIndex]}px`; });
      table.classList.add("columns-fixed");
      table.style.tableLayout = "fixed";
    }
    const startWidth = Math.round(cell.getBoundingClientRect().width);
    handle.setPointerCapture?.(event.pointerId);
    handle.classList.add("dragging");
    const move = (moveEvent) => resizeTableColumn(table, index, startWidth + (moveEvent.clientX - startX));
    const finish = () => {
      handle.classList.remove("dragging");
      handle.removeEventListener("pointermove", move);
      handle.removeEventListener("pointerup", finish);
      handle.removeEventListener("pointercancel", finish);
      persistTableColumnWidths(table);
    };
    handle.addEventListener("pointermove", move);
    handle.addEventListener("pointerup", finish);
    handle.addEventListener("pointercancel", finish);
  });
  document.addEventListener("dblclick", (event) => {
    const handle = event.target.closest?.(".col-resize");
    if (handle) resetTableColumnWidths(handle.closest("table"));
  });
  document.addEventListener("keydown", (event) => {
    const handle = event.target.closest?.(".col-resize");
    if (!handle || !["ArrowLeft", "ArrowRight", "Home"].includes(event.key)) return;
    event.preventDefault();
    const table = handle.closest("table");
    if (!table) return;
    if (event.key === "Home") {
      resetTableColumnWidths(table);
      return;
    }
    const index = Number(handle.dataset.colIndex);
    const cell = tableHeaderCells(table)[index];
    if (!cell) return;
    const current = Math.round(cell.getBoundingClientRect().width);
    resizeTableColumn(table, index, current + (event.key === "ArrowRight" ? 16 : -16));
    persistTableColumnWidths(table);
  });
}

function observeTableEnhancement() {
  if (typeof MutationObserver === "undefined") return;
  let scheduled = false;
  const schedule = () => {
    if (scheduled) return;
    scheduled = true;
    requestAnimationFrame(() => {
      scheduled = false;
      enhanceResizableTables($("#view") || document);
      enhanceResizableTables($("#modal-root") || document);
    });
  };
  const observer = new MutationObserver((mutations) => {
    for (const mutation of mutations) {
      for (const node of mutation.addedNodes) {
        if (node.nodeType === 1 && !node.classList.contains("col-resize")) {
          schedule();
          return;
        }
      }
    }
  });
  observer.observe(document.body, { childList: true, subtree: true });
}

function bindSplitResize({ handle, container, cssVar, stateKey, min, max, fallback }) {
  if (!handle || !container) return;
  const currentWidth = () => {
    const value = parseFloat(getComputedStyle(document.documentElement).getPropertyValue(cssVar));
    return Number.isFinite(value) && value > 0 ? value : fallback;
  };
  const setWidth = (width, persist = true) => {
    const clamped = Math.max(min, Math.min(max, Math.round(width)));
    document.documentElement.style.setProperty(cssVar, `${clamped}px`);
    if (persist) persistUiState({ [stateKey]: clamped });
  };
  handle.addEventListener("pointerdown", (event) => {
    event.preventDefault();
    handle.setPointerCapture?.(event.pointerId);
    const startX = event.clientX;
    const startWidth = currentWidth();
    handle.classList.add("dragging");
    const move = (moveEvent) => setWidth(startWidth + (moveEvent.clientX - startX), false);
    const up = () => {
      handle.classList.remove("dragging");
      handle.removeEventListener("pointermove", move);
      handle.removeEventListener("pointerup", up);
      persistUiState({ [stateKey]: currentWidth() });
    };
    handle.addEventListener("pointermove", move);
    handle.addEventListener("pointerup", up);
  });
  handle.addEventListener("keydown", (event) => {
    if (!["ArrowLeft", "ArrowRight", "Home"].includes(event.key)) return;
    event.preventDefault();
    if (event.key === "Home") setWidth(fallback);
    else setWidth(currentWidth() + (event.key === "ArrowRight" ? 16 : -16));
  });
  handle.addEventListener("dblclick", () => setWidth(fallback));
}

function applyPreferences(preferences) {
  if (!preferences) return;
  state.preferences = { ...preferences };
  if (typeof applyLanguage === "function") applyLanguage(state.preferences.language || "en");
  applyTheme(state.preferences.theme || "dark", false);
  applyAccent(state.preferences.accent || "default", false);
  state.uiState = loadUiState();
  applyLayoutState();
  document.documentElement.dataset.density = state.preferences.compact ? "compact" : "comfortable";
  document.documentElement.dataset.scale = String(state.preferences.ui_scale || 100);
  document.documentElement.dataset.corners = state.preferences.corner_style || "default";
  document.documentElement.dataset.animations = state.preferences.ui_animations === false ? "off" : "on";
  document.documentElement.classList.toggle("hide-charts", state.preferences.show_charts === false);
  document.documentElement.classList.toggle("hide-header-tabs", state.preferences.show_header_tabs === false);
  document.documentElement.classList.toggle("reduce-motion", Boolean(state.preferences.reduce_motion));
  setSidebarCollapsed(Boolean(state.preferences.sidebar_collapsed), false);
  if (typeof renderWorkspaceTabs === "function") renderWorkspaceTabs();
  if (state.preferences.history_default_hours) state.historyHours = String(state.preferences.history_default_hours);
  if (state.preferences.logs_default_limit) state.logLimit = String(state.preferences.logs_default_limit);
  if (typeof setupAutoRefresh === "function") setupAutoRefresh();
  if (typeof setupMonitoringPolling === "function") setupMonitoringPolling();
}

function initTheme() {
  const stored = safeStorage.get("nadzoring-theme");
  applyTheme(stored || "dark", false);
  const storedAccent = safeStorage.get("nadzoring-accent");
  applyAccent(storedAccent || "default", false);
  if (typeof applyLanguage === "function") applyLanguage(safeStorage.get("nadzoring-language") || "en");
  const toggle = () => applyTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark");
  $("#theme-toggle")?.addEventListener("click", toggle);
  $("#auth-theme-toggle")?.addEventListener("click", toggle);
}

let modalReturnFocus = null;

function openModal(title, body, options = {}) {
  const wide = options.wide ? " wide" : "";
  modalReturnFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
  $("#modal-root").innerHTML = `
    <div class="modal-backdrop" id="modal-backdrop">
      <div class="modal${wide}" role="dialog" aria-modal="true" aria-label="${esc(title)}">
        <div class="modal-head"><h2>${esc(title)}</h2><button class="icon-btn" type="button" data-close aria-label="Close">${icon("x")}</button></div>
        <div class="modal-body" id="modal-body">${body}</div>
      </div>
    </div>`;
  $("#modal-backdrop").addEventListener("click", (event) => {
    if (event.target === event.currentTarget || event.target.closest("[data-close]")) closeModal();
  });
  document.addEventListener("keydown", modalKeyHandler);
  requestAnimationFrame(() => {
    const target = $("#modal-body input, #modal-body select, #modal-body textarea, #modal-body button");
    target?.focus();
  });
  return $("#modal-body");
}

function closeModal() {
  const root = $("#modal-root");
  if (root) root.innerHTML = "";
  document.removeEventListener("keydown", modalKeyHandler);
  if (modalReturnFocus && document.contains(modalReturnFocus)) modalReturnFocus.focus();
  modalReturnFocus = null;
}

function modalKeyHandler(event) {
  if (event.key === "Escape") {
    event.preventDefault();
    closeModal();
    return;
  }
  if (event.key !== "Tab") return;
  const dialog = $("#modal-root .modal");
  if (!dialog) return;
  const focusable = $$('a[href], button:not([disabled]), input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])', dialog)
    .filter((node) => node.offsetParent !== null);
  if (!focusable.length) {
    event.preventDefault();
    return;
  }
  const first = focusable[0];
  const last = focusable[focusable.length - 1];
  if (event.shiftKey && (document.activeElement === first || !dialog.contains(document.activeElement))) {
    event.preventDefault();
    last.focus();
  } else if (!event.shiftKey && document.activeElement === last) {
    event.preventDefault();
    first.focus();
  }
}

function isModalOpen() {
  return Boolean($("#modal-backdrop"));
}

async function copyText(text) {
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
      toast("Copied to clipboard", "ok");
      return;
    }
  } catch {
    /* fall through to legacy fallback */
  }
  const area = document.createElement("textarea");
  area.value = text;
  area.style.position = "fixed";
  area.style.opacity = "0";
  document.body.appendChild(area);
  area.select();
  let ok = false;
  try {
    ok = document.execCommand("copy");
  } catch {
    ok = false;
  }
  area.remove();
  toast(ok ? "Copied to clipboard" : "Clipboard unavailable", ok ? "ok" : "err");
}

function downloadText(filename, text, contentType = "application/json") {
  const blob = new Blob([text], { type: contentType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}

let customSelectObserver = null;

function syncCustomSelect(shell) {
  const select = shell?.querySelector("select");
  const trigger = shell?.querySelector(".select-trigger");
  const menu = shell?.querySelector(".select-menu");
  if (!select || !trigger || !menu) return;
  const options = Array.from(select.options);
  const selected = options[select.selectedIndex] || null;
  const label = selected ? selected.textContent : "";
  const valueNode = trigger.querySelector(".select-value");
  if (valueNode) valueNode.textContent = label;
  trigger.disabled = select.disabled;
  trigger.title = label;
  trigger.setAttribute("aria-label", select.getAttribute("aria-label") || label || "Select option");
  menu.innerHTML = options.map((option, index) => `<button class="select-option" type="button" role="option" data-select-index="${index}" aria-selected="${index === select.selectedIndex}" ${option.disabled ? "disabled" : ""}><span class="select-option-label">${esc(option.textContent)}</span>${index === select.selectedIndex ? `<span class="select-check">${icon("check")}</span>` : ""}</button>`).join("");
  shell.dataset.value = select.value;
}

function closeCustomSelects(except = null) {
  for (const shell of $$(".custom-select.open")) {
    if (shell === except) continue;
    shell.classList.remove("open");
    shell.querySelector(".select-trigger")?.setAttribute("aria-expanded", "false");
  }
}

function setCustomSelectOpen(shell, open, focusMenu = false) {
  if (!shell) return;
  const trigger = shell.querySelector(".select-trigger");
  if (open) {
    closeCustomSelects(shell);
    syncCustomSelect(shell);
    shell.classList.add("open");
    trigger?.setAttribute("aria-expanded", "true");
    if (focusMenu) {
      const target = shell.querySelector('.select-option[aria-selected="true"]:not([disabled])') || shell.querySelector(".select-option:not([disabled])");
      target?.focus({ preventScroll: true });
    }
  } else {
    shell.classList.remove("open");
    trigger?.setAttribute("aria-expanded", "false");
  }
}

function enhanceSelect(select) {
  if (!select || select.multiple || select.dataset.customSelect === "1") return;
  const parent = select.parentNode;
  if (!parent) return;
  const nextSibling = select.nextSibling;
  select.dataset.customSelect = "1";
  const shell = document.createElement("div");
  shell.className = "custom-select";
  const trigger = document.createElement("button");
  trigger.type = "button";
  trigger.className = "select-trigger";
  trigger.setAttribute("aria-haspopup", "listbox");
  trigger.setAttribute("aria-expanded", "false");
  trigger.innerHTML = `<span class="select-value"></span>${icon("down")}`;
  const menu = document.createElement("div");
  menu.className = "select-menu";
  menu.setAttribute("role", "listbox");
  shell.append(select, trigger, menu);
  parent.insertBefore(shell, nextSibling);
  select.tabIndex = -1;
  select.setAttribute("aria-hidden", "true");
  trigger.addEventListener("click", (event) => {
    event.preventDefault();
    event.stopPropagation();
    setCustomSelectOpen(shell, !shell.classList.contains("open"), true);
  });
  trigger.addEventListener("keydown", (event) => {
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      setCustomSelectOpen(shell, true, true);
    } else if (event.key === "Escape") {
      setCustomSelectOpen(shell, false);
    }
  });
  menu.addEventListener("click", (event) => {
    const option = event.target.closest(".select-option");
    if (!option || option.disabled) return;
    event.preventDefault();
    event.stopPropagation();
    const index = Number(option.dataset.selectIndex);
    if (!Number.isInteger(index)) return;
    const changed = select.selectedIndex !== index;
    select.selectedIndex = index;
    syncCustomSelect(shell);
    setCustomSelectOpen(shell, false);
    trigger.focus();
    if (changed) select.dispatchEvent(new Event("change", { bubbles: true }));
  });
  menu.addEventListener("keydown", (event) => {
    const options = $$(".select-option:not([disabled])", menu);
    const currentIndex = options.indexOf(document.activeElement);
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      if (!options.length) return;
      const delta = event.key === "ArrowDown" ? 1 : -1;
      const nextIndex = currentIndex < 0 ? 0 : (currentIndex + delta + options.length) % options.length;
      options[nextIndex]?.focus();
    } else if (event.key === "Home" || event.key === "End") {
      event.preventDefault();
      options[event.key === "Home" ? 0 : options.length - 1]?.focus();
    } else if (event.key === "Enter" || event.key === " ") {
      if (document.activeElement?.matches(".select-option")) {
        event.preventDefault();
        document.activeElement.click();
      }
    } else if (event.key === "Escape") {
      event.preventDefault();
      event.stopPropagation();
      setCustomSelectOpen(shell, false);
      trigger.focus();
    } else if (event.key === "Tab") {
      setCustomSelectOpen(shell, false);
    }
  });
  select.addEventListener("change", () => syncCustomSelect(shell));
  syncCustomSelect(shell);
}

function enhanceCustomSelects(root = document) {
  if (!root || typeof root.querySelectorAll !== "function") return;
  if (root.matches?.("select")) enhanceSelect(root);
  for (const select of $$("select", root)) enhanceSelect(select);
}

function observeCustomSelects() {
  if (typeof MutationObserver === "undefined" || customSelectObserver) return;
  customSelectObserver = new MutationObserver((mutations) => {
    for (const mutation of mutations) {
      for (const node of mutation.addedNodes) {
        if (node.nodeType !== 1) continue;
        if (node.closest?.(".custom-select")) continue;
        if (node.matches("select")) {
          enhanceSelect(node);
          continue;
        }
        if (node.matches("option, optgroup")) {
          const select = node.closest("select");
          const shell = select?.closest(".custom-select");
          if (shell) syncCustomSelect(shell);
          continue;
        }
        for (const select of $$("select", node)) enhanceSelect(select);
      }
    }
  });
  customSelectObserver.observe(document.body, { childList: true, subtree: true });
}

function initCustomSelects() {
  enhanceCustomSelects(document);
  observeCustomSelects();
  document.addEventListener("click", (event) => {
    if (!event.target.closest?.(".custom-select")) closeCustomSelects();
  });
}

function bindSecretToggles() {
  document.addEventListener("click", (event) => {
    const button = event.target.closest("[data-toggle-secret]");
    if (!button) return;
    const input = document.getElementById(button.dataset.target);
    if (!input) return;
    const reveal = input.type === "password";
    input.type = reveal ? "text" : "password";
    button.innerHTML = icon(reveal ? "eye-off" : "eye");
    button.setAttribute("aria-label", reveal ? "Hide password" : "Show password");
  });
}

function bindGlobalUI() {
  bindSecretToggles();
  initCustomSelects();
  const viewRoot = $("#view");
  if (viewRoot) {
    const promote = () => {
      if (typeof promotePreviewTab === "function") promotePreviewTab();
    };
    viewRoot.addEventListener("pointerdown", promote, true);
    viewRoot.addEventListener("keydown", promote, true);
  }
  bindTableColumnResize();
  observeTableEnhancement();
  bindSplitResize({
    handle: $("#sidebar-resize"),
    container: $("#app"),
    cssVar: "--sidebar-width",
    stateKey: "sidebarWidth",
    min: 180,
    max: 420,
    fallback: 228,
  });
  $("#sidebar-collapse")?.addEventListener("click", (event) => {
    event.stopPropagation();
    if (window.innerWidth <= 1024) {
      toggleSidebar();
      return;
    }
    setSidebarCollapsed(!document.getElementById("app")?.classList.contains("sidebar-collapsed"));
  });
  $("#menu-toggle")?.addEventListener("click", (event) => {
    event.stopPropagation();
    toggleSidebar();
  });
  $("#sidebar-close")?.addEventListener("click", closeSidebar);
  $("#sidebar-backdrop")?.addEventListener("click", closeSidebar);
  $("#sidebar")?.addEventListener("click", (event) => {
    if (event.target.closest("a.nav-item, a.group-link, a.brand")) closeSidebar();
  });
  $("#refresh-btn")?.addEventListener("click", () => refreshCurrent());
  $("#logout-btn")?.addEventListener("click", () => logout());
  $("#search-trigger")?.addEventListener("click", () => openPalette());
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && !isModalOpen() && $("#sidebar")?.classList.contains("open")) {
      closeSidebar();
      return;
    }
    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
      event.preventDefault();
      openPalette();
      return;
    }
    if (isModalOpen()) return;
    if (event.altKey && !event.ctrlKey && !event.metaKey && /^[0-9]$/.test(event.key)) {
      const views = ["dashboard", "console", "monitoring", "crypto", "pipelines", "reports", "history", "logs", "tools", "automation", "mcp", "settings"];
      const index = Number(event.key) - 1;
      if (views[index]) {
        event.preventDefault();
        navigate(`#${views[index]}`);
        return;
      }
    }
    const tag = (event.target && event.target.tagName) || "";
    if ((event.ctrlKey || event.metaKey) && event.key === "Enter" && ["console", "monitoring"].includes(state.view)) {
      event.preventDefault();
      const form = $(state.view === "console" ? ".command-form" : "#monitor-command-form");
      form?.requestSubmit();
    }
    if (event.key === "?" && !["INPUT", "TEXTAREA", "SELECT"].includes(tag)) {
      navigate("#help");
      return;
    }
    if (event.key === "/" && !event.ctrlKey && !event.metaKey && !event.altKey && !["INPUT", "TEXTAREA", "SELECT"].includes(tag)) {
      event.preventDefault();
      if (state.view === "console" && $("#command-search")) {
        $("#command-search").focus();
      } else {
        state.focusConsoleSearch = true;
        navigate("#console");
      }
    }
  });
}
