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
  uiState: {},
  uiStateTimer: null,
  favoriteCommands: [],
  recentCommands: [],
  consoleListMode: "all",
  language: "en",
  alerts: null,
  alertEvents: [],
  tokens: [],
  thirdpartyTools: null,
  thirdpartyDefaultTimeout: 30,
  thirdpartyDirty: false,
  pipelineStreaming: false,
  reports: null,
  logs: null,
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
  autoRefreshTimer: null,
};

const ACCENT_CHOICES = ["default", "blue", "teal", "violet", "amber", "rose"];
const DEFAULT_UI_STATE = {
  console_selected_command: "",
  console_picker_group: "",
  console_picker_filter: "",
  console_list_mode: "all",
  console_scroll: 0,
  console_column_width: 285,
  pipeline_column_width: 270,
  monitor_column_width: 250,
  favorite_commands: [],
  recent_commands: [],
  open_sections: [],
  selected_pipeline_id: "",
};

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
    if (response.status === 401 && !path.startsWith("/api/auth/")) {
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
  const node = $("#page-title");
  if (node) node.textContent = title;
  document.title = `${title} · Nadzoring`;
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
  if (document.documentElement.style.getPropertyValue("--accent")) {
    const custom = (state.preferences && state.preferences.accent) || safeStorage.get("nadzoring-accent") || "default";
    if (String(custom).startsWith("#")) applyAccent(custom, false);
  }
  if (persist && state.preferences && state.preferences.theme !== chosen) {
    state.preferences = { ...state.preferences, theme: chosen };
    api("/api/settings", { method: "PUT", body: JSON.stringify({ theme: chosen }) }).catch(() => {});
  }
}

function normaliseAccent(accent) {
  const chosen = String(accent || "default").trim().toLowerCase();
  if (ACCENT_CHOICES.includes(chosen)) return chosen;
  return /^#[0-9a-f]{6}$/.test(chosen) ? chosen : "default";
}

function hexToRgb(hex) {
  const value = String(hex || "#000000").replace("#", "");
  return [parseInt(value.slice(0, 2), 16), parseInt(value.slice(2, 4), 16), parseInt(value.slice(4, 6), 16)];
}

function mixHex(hex, target, amount) {
  const source = hexToRgb(hex);
  const destination = hexToRgb(target);
  const mixed = source.map((channel, index) => Math.round(channel * (1 - amount) + destination[index] * amount));
  return `#${mixed.map((channel) => channel.toString(16).padStart(2, "0")).join("")}`;
}

function applyAccent(accent, persist = true) {
  const chosen = normaliseAccent(accent);
  const root = document.documentElement;
  root.dataset.accent = chosen.startsWith("#") ? "custom" : chosen;
  for (const property of ["--accent", "--accent-hover", "--accent-contrast", "--accent-soft"]) {
    root.style.removeProperty(property);
  }
  if (chosen.startsWith("#")) {
    const [red, green, blue] = hexToRgb(chosen);
    const luminance = (0.2126 * red + 0.7152 * green + 0.0722 * blue) / 255;
    const bright = luminance > 0.62;
    root.style.setProperty("--accent", chosen);
    root.style.setProperty("--accent-hover", mixHex(chosen, bright ? "#000000" : "#ffffff", 0.18));
    root.style.setProperty("--accent-contrast", bright ? "#111111" : "#ffffff");
    root.style.setProperty("--accent-soft", `rgba(${red}, ${green}, ${blue}, ${root.dataset.theme === "light" ? 0.12 : 0.16})`);
  }
  safeStorage.set("nadzoring-accent", chosen);
  const currentAccent = (state.preferences && state.preferences.accent) || "default";
  if (persist && state.preferences && currentAccent !== chosen) {
    state.preferences = { ...state.preferences, accent: chosen };
    api("/api/settings", { method: "PUT", body: JSON.stringify({ accent: chosen }) }).catch(() => {});
  }
}

function applyLanguage(language, persist = true) {
  const chosen = language === "ru" ? "ru" : "en";
  state.language = chosen;
  document.documentElement.lang = chosen;
  safeStorage.set("nadzoring-language", chosen);
  if (typeof applyStaticTranslations === "function") applyStaticTranslations();
  if (persist && state.preferences && (state.preferences.language || "en") !== chosen) {
    state.preferences = { ...state.preferences, language: chosen };
    api("/api/settings", { method: "PUT", body: JSON.stringify({ language: chosen }) }).catch(() => {});
  }
}

function applyColumnWidths() {
  const root = document.documentElement;
  const widths = state.uiState || DEFAULT_UI_STATE;
  root.style.setProperty("--console-sidebar-width", `${Number(widths.console_column_width) || 285}px`);
  root.style.setProperty("--pipeline-sidebar-width", `${Number(widths.pipeline_column_width) || 270}px`);
  root.style.setProperty("--monitor-sidebar-width", `${Number(widths.monitor_column_width) || 250}px`);
}

function syncUIStateMirrors() {
  state.uiState.favorite_commands = [...state.favoriteCommands];
  state.uiState.recent_commands = [...state.recentCommands];
  state.uiState.console_list_mode = state.consoleListMode;
}

function hydrateUIState(raw) {
  const merged = { ...DEFAULT_UI_STATE, ...(raw && typeof raw === "object" ? raw : {}) };
  state.uiState = merged;
  state.favoriteCommands = Array.isArray(merged.favorite_commands) ? [...merged.favorite_commands] : [];
  state.recentCommands = Array.isArray(merged.recent_commands) ? [...merged.recent_commands] : [];
  state.consoleListMode = ["all", "favorites", "recent"].includes(merged.console_list_mode) ? merged.console_list_mode : "all";
  if (typeof merged.console_selected_command === "string" && merged.console_selected_command) state.selectedCommandId = merged.console_selected_command;
  if (typeof merged.console_picker_group === "string") state.pickerGroup = merged.console_picker_group;
  if (typeof merged.console_picker_filter === "string") state.pickerFilter = merged.console_picker_filter;
  if (merged.selected_pipeline_id && !state.selectedPipelineId) state.selectedPipelineId = merged.selected_pipeline_id;
  applyColumnWidths();
}

function queueUIStateSave(patch, delay = 250) {
  if (!state.uiState || typeof state.uiState !== "object") state.uiState = { ...DEFAULT_UI_STATE };
  Object.assign(state.uiState, patch);
  syncUIStateMirrors();
  if (state.uiStateTimer) clearTimeout(state.uiStateTimer);
  const payload = { ...patch };
  if (Array.isArray(payload.favorite_commands)) payload.favorite_commands = [...state.favoriteCommands];
  if (Array.isArray(payload.recent_commands)) payload.recent_commands = [...state.recentCommands];
  state.uiStateTimer = setTimeout(() => {
    state.uiStateTimer = null;
    api("/api/ui-state", { method: "PUT", body: JSON.stringify(payload) }).catch(() => {});
  }, delay);
}

function applyPreferences(preferences) {
  if (!preferences) return;
  state.preferences = { ...preferences };
  hydrateUIState(state.preferences.ui_state || {});
  applyTheme(state.preferences.theme || "dark", false);
  applyAccent(state.preferences.accent || "default", false);
  applyLanguage(state.preferences.language || "en", false);
  document.documentElement.dataset.density = state.preferences.compact ? "compact" : "comfortable";
  document.documentElement.classList.toggle("hide-charts", state.preferences.show_charts === false);
  document.documentElement.classList.toggle("reduce-motion", Boolean(state.preferences.reduce_motion));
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
  applyLanguage(safeStorage.get("nadzoring-language") || "en", false);
  applyColumnWidths();
  const toggle = () => applyTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark");
  $("#theme-toggle")?.addEventListener("click", toggle);
  $("#auth-theme-toggle")?.addEventListener("click", toggle);
}

function initColumnResizer(handle, stateKey, variableName, min, max) {
  if (!handle) return;
  const applyWidth = (width, persist) => {
    const clamped = Math.max(min, Math.min(max, Math.round(width)));
    document.documentElement.style.setProperty(variableName, `${clamped}px`);
    state.uiState[stateKey] = clamped;
    handle.setAttribute("aria-valuenow", String(clamped));
    if (persist) queueUIStateSave({ [stateKey]: clamped }, 150);
  };
  const currentWidth = () => parseInt(getComputedStyle(document.documentElement).getPropertyValue(variableName), 10) || min;
  handle.setAttribute("aria-valuenow", String(currentWidth()));
  handle.addEventListener("pointerdown", (event) => {
    if (event.button !== 0) return;
    event.preventDefault();
    const startX = event.clientX;
    const startWidth = currentWidth();
    let latest = startWidth;
    handle.classList.add("dragging");
    handle.setPointerCapture?.(event.pointerId);
    const move = (moveEvent) => {
      latest = Math.max(min, Math.min(max, startWidth + moveEvent.clientX - startX));
      applyWidth(latest, false);
    };
    const finish = () => {
      window.removeEventListener("pointermove", move);
      handle.classList.remove("dragging");
      applyWidth(latest, true);
    };
    window.addEventListener("pointermove", move);
    window.addEventListener("pointerup", finish, { once: true });
    window.addEventListener("pointercancel", finish, { once: true });
  });
  handle.addEventListener("keydown", (event) => {
    if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(event.key)) return;
    event.preventDefault();
    if (event.key === "Home") applyWidth(min, true);
    else if (event.key === "End") applyWidth(max, true);
    else applyWidth(currentWidth() + (event.key === "ArrowRight" ? 16 : -16), true);
  });
  handle.addEventListener("dblclick", () => applyWidth(stateKey === "pipeline_column_width" ? 270 : stateKey === "monitor_column_width" ? 250 : 285, true));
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
  if (event.key === "Escape") closeModal();
}

function isModalOpen() {
  return Boolean($("#modal-backdrop"));
}

async function copyText(text) {
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
      toast(typeof t === "function" ? t("copied") : "Copied to clipboard", "ok");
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
  toast(ok ? (typeof t === "function" ? t("copied") : "Copied to clipboard") : "Clipboard unavailable", ok ? "ok" : "err");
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
    if (event.key === "/" && !["INPUT", "TEXTAREA", "SELECT"].includes(tag) && !event.ctrlKey && !event.metaKey && !event.altKey) {
      const search = $("#command-search");
      if (search) {
        event.preventDefault();
        search.focus();
        search.select?.();
      }
    }
  });
}
