"use strict";

async function loadThirdpartyTools() {
  const data = await api("/api/thirdparty/tools");
  state.thirdparty = data;
  state.thirdpartyDraft = null;
}

function presetsToText(presets) {
  return Object.entries(presets || {}).map(([name, args]) => `${name} = ${(args || []).join(" ")}`).join("\n");
}

function parseArgsText(value) {
  return String(value || "").split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
}

function parsePresetsText(value) {
  const presets = {};
  for (const line of String(value || "").split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const separator = trimmed.includes("=") ? trimmed.indexOf("=") : trimmed.indexOf(":");
    if (separator < 1) continue;
    const name = trimmed.slice(0, separator).trim();
    const args = trimmed.slice(separator + 1).trim().split(/\s+/).filter(Boolean);
    if (name) presets[name] = args;
  }
  return presets;
}

function toolsDraft() {
  if (!state.thirdpartyDraft) {
    const source = state.thirdparty || { tools: [], default_timeout: 30 };
    state.thirdpartyDraft = {
      default_timeout: Number(source.default_timeout || 30),
      tools: JSON.parse(JSON.stringify(source.tools || [])),
    };
  }
  return state.thirdpartyDraft;
}

function collectToolsForm(root = document) {
  const tools = [];
  for (const card of $$("[data-tool-card]", root)) {
    const field = (name) => card.querySelector(`[data-tool-field="${name}"]`);
    tools.push({
      name: (field("name")?.value || "").trim(),
      binary: (field("binary")?.value || "").trim(),
      description: (field("description")?.value || "").trim(),
      enabled: Boolean(field("enabled")?.checked),
      args: parseArgsText(field("args")?.value),
      allowed_args: parseArgsText(field("allowed_args")?.value),
      blocked_args: parseArgsText(field("blocked_args")?.value),
      timeout: field("timeout")?.value ? Number(field("timeout").value) : null,
      presets: parsePresetsText(field("presets")?.value),
      available: card.dataset.available === "true",
    });
  }
  return tools;
}

function renderTools() {
  setTitle("External tools");
  const draft = toolsDraft();
  const timeout = draft.default_timeout || 30;
  const toolsUi = state.uiState || defaultUiState();
  const toolsTab = toolsUi.toolsTab === "json" ? "json" : "tools";
  const cards = draft.tools.map((tool, index) => `
    <section class="card tool-card" data-tool-card data-index="${index}" data-available="${tool.available ? "true" : "false"}">
      <div class="card-head">
        <h2>${icon("tool")} <span class="mono">${esc(tool.name || "new-tool")}</span>
          <span class="badge ${tool.enabled ? "ok" : "muted"}">${tool.enabled ? t("tools.enabled") : "Disabled"}</span>
          ${tool.available ? `<span class="badge ok">${icon("check")} ${t("tools.available")}</span>` : `<span class="badge warn">${t("tools.unavailable")}</span>`}
        </h2>
        <button class="icon-btn" type="button" data-remove-tool="${index}" title="${t("common.delete")}" aria-label="${t("common.delete")}">${icon("trash")}</button>
      </div>
      <div class="card-body tool-fields">
        <div class="form-grid tool-primary-grid">
          <div class="field tool-name"><label>Name</label><input type="text" data-tool-field="name" value="${esc(tool.name || "")}" placeholder="nmap"></div>
          <div class="field tool-binary"><label>${t("tools.binary")}</label><input type="text" data-tool-field="binary" value="${esc(tool.binary || "")}" placeholder="/usr/bin/nmap"></div>
          <div class="field tool-timeout"><label>Timeout (s)</label><input type="number" data-tool-field="timeout" min="0.1" step="0.1" value="${tool.timeout ?? ""}" placeholder="default"></div>
          <div class="field tool-description"><label>Description</label><input type="text" data-tool-field="description" value="${esc(tool.description || "")}" placeholder="What this tool is used for"></div>
        </div>
        <div class="tool-option-row">
          <label class="checkbox"><input data-tool-field="enabled" type="checkbox" ${tool.enabled ? "checked" : ""}> <span>${t("tools.enabled")}</span></label>
        </div>
        <div class="form-grid tool-lists">
          <div class="field"><label>Default args (one per line)</label><textarea data-tool-field="args" rows="2">${esc((tool.args || []).join("\n"))}</textarea></div>
          <div class="field"><label>Allowed args</label><textarea data-tool-field="allowed_args" rows="2">${esc((tool.allowed_args || []).join("\n"))}</textarea></div>
          <div class="field"><label>Blocked args</label><textarea data-tool-field="blocked_args" rows="2">${esc((tool.blocked_args || []).join("\n"))}</textarea></div>
          <div class="field"><label>${t("tools.presets")}</label><textarea data-tool-field="presets" rows="2" placeholder="quick = -F -T4">${esc(presetsToText(tool.presets))}</textarea></div>
        </div>
      </div>
    </section>`).join("");
  $("#view").innerHTML = `
    <div class="page-head">
      <div><h1>${t("tools.title")}</h1><p>${t("tools.subtitle")}</p></div>
      <div class="page-actions">
        <input id="tools-filter" class="tools-filter" type="search" placeholder="Filter tools…" aria-label="Filter tools">
        <button class="btn" id="add-tool" type="button">${icon("plus")} <span>${t("tools.add")}</span></button>
        <button class="btn btn-primary" id="save-tools" type="button">${icon("save")} <span>${t("tools.save")}</span></button>
      </div>
    </div>
    ${tabsHtml([["tools", "Tool cards", "tool", draft.tools.length], ["json", "Raw JSON", "file"]], toolsTab, "data-tools-tab", "Tools editor sections")}
    <div class="card tool-default-timeout">
      <div class="card-body"><div class="setting-row">
        <div><strong>Default external tool timeout</strong><span>Used when an individual tool has no timeout override</span></div>
        <input id="tools-default-timeout" type="number" min="0.1" max="3600" step="0.1" value="${esc(timeout)}">
      </div></div>
    </div>
    <div class="tab-panel ${toolsTab === "tools" ? "" : "hidden"}" data-tab-panel="tools">
      <div class="tools-grid">${cards || `<div class="empty">No third-party tools configured.</div>`}</div>
    </div>
    <div class="tab-panel ${toolsTab === "json" ? "" : "hidden"}" data-tab-panel="json">
      <section class="card"><div class="card-head"><h2>${icon("file")} Configuration JSON</h2><span class="faint">editable · validated on save</span></div>
      <div class="card-body">
        <textarea id="tools-json" class="tools-json" rows="18" spellcheck="false">${esc(JSON.stringify({ default_timeout: timeout, tools: draft.tools.map(({ available: _available, ...tool }) => tool) }, null, 2))}</textarea>
        <div class="form-actions" style="margin-top:10px">
          <button class="btn" id="apply-tools-json" type="button">${icon("check")} <span>Apply JSON</span></button>
          <button class="btn" id="reload-tools-json" type="button">${icon("refresh")} <span>Reload from editor</span></button>
        </div>
      </div></section>
    </div>`;
  const updateDraft = () => {
    state.thirdpartyDraft = {
      default_timeout: Number($("#tools-default-timeout")?.value || 30),
      tools: collectToolsForm(),
    };
  };
  const toolsTabs = $(".tabs[aria-label='Tools editor sections']");
  toolsTabs?.addEventListener("click", (event) => {
    const tab = event.target.closest("[data-tools-tab]");
    if (!tab) return;
    const key = tab.dataset.toolsTab === "json" ? "json" : "tools";
    persistUiState({ toolsTab: key });
    showTabPanel($("#view"), "data-tools-tab", key);
  });
  showTabPanel($("#view"), "data-tools-tab", toolsTab);
  $("#tools-filter")?.addEventListener("input", (event) => {
    const query = event.target.value.trim().toLowerCase();
    for (const card of $$("[data-tool-card]")) {
      const name = (card.querySelector('[data-tool-field="name"]')?.value || "").toLowerCase();
      const binary = (card.querySelector('[data-tool-field="binary"]')?.value || "").toLowerCase();
      card.classList.toggle("hidden", Boolean(query) && !`${name} ${binary}`.includes(query));
    }
  });
  $("#apply-tools-json")?.addEventListener("click", () => {
    try {
      const parsed = JSON.parse($("#tools-json")?.value || "{}");
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed) || !Array.isArray(parsed.tools)) {
        throw new Error("Configuration must be an object with a tools array");
      }
      state.thirdpartyDraft = {
        default_timeout: Number(parsed.default_timeout || 30),
        tools: parsed.tools,
      };
      toast("JSON applied to editor", "ok");
      renderTools();
    } catch (error) {
      toast(error.message, "err");
    }
  });
  $("#reload-tools-json")?.addEventListener("click", () => {
    updateDraft();
    renderTools();
  });
  $("#add-tool")?.addEventListener("click", () => {
    updateDraft();
    state.thirdpartyDraft.tools.push({
      name: "new-tool",
      binary: "",
      description: "",
      enabled: true,
      args: [],
      allowed_args: [],
      blocked_args: [],
      timeout: null,
      presets: {},
      available: false,
    });
    renderTools();
  });
  $(".tools-grid")?.addEventListener("click", (event) => {
    const remove = event.target.closest("[data-remove-tool]");
    if (!remove) return;
    updateDraft();
    state.thirdpartyDraft.tools.splice(Number(remove.dataset.removeTool), 1);
    renderTools();
  });
  $("#save-tools")?.addEventListener("click", async () => {
    updateDraft();
    const payload = state.thirdpartyDraft;
    const button = $("#save-tools");
    if (button) button.disabled = true;
    try {
      const updated = await api("/api/thirdparty/tools", { method: "PUT", body: JSON.stringify(payload) });
      state.thirdparty = updated;
      state.thirdpartyDraft = null;
      toast("External tools saved", "ok");
      renderTools();
    } catch (error) {
      toast(error.message, "err");
    } finally {
      if (button) button.disabled = false;
    }
  });
}

async function loadAutomation() {
  const [alerts, notifications, tokens, history] = await Promise.all([
    api("/api/alerts"),
    api("/api/notifications"),
    api("/api/tokens"),
    api("/api/alerts/history?limit=50").catch(() => ({ events: [] })),
  ]);
  state.automation = {
    alerts: alerts.alerts || [],
    notifications: notifications.notifications || {},
    events: notifications.events || [],
    tokens: tokens.tokens || [],
    roles: tokens.roles || ["admin", "operator", "viewer"],
  };
  state.automationHistory = history.events || [];
}

function alertRows(alerts) {
  if (!alerts.length) return `<div class="empty">No alert rules configured.</div>`;
  return alerts.map((alert) => {
    const tone = alert.enabled ? "ok" : "muted";
    const severityTone = alert.severity === "critical" ? "err" : alert.severity === "info" ? "info" : "warn";
    return `
    <div class="alert-row" data-alert="${esc(alert.id)}">
      <span class="run-status-icon ${alert.enabled ? "passed" : "skipped"}">${icon(alert.enabled ? "bell" : "skip")}</span>
      <div class="alert-main">
        <strong>${esc(alert.name)} ${badge(severityTone, alert.severity || "warning")} ${alert.notify_telegram ? badge("muted", "telegram") : ""}</strong>
        <small>${esc(alert.kind)}${alert.target ? ` · ${esc(alert.target)}` : ""}${alert.threshold ? ` · ${esc(alert.operator || ">=")} ${esc(alert.threshold)} ms` : ""} · cooldown ${esc(alert.cooldown_seconds)}s${alert.last_triggered_at ? ` · last ${fmtDate(alert.last_triggered_at)}` : ""}</small>
        ${alert.description ? `<small class="alert-description">${esc(alert.description)}</small>` : ""}
      </div>
      <div class="alert-actions">
        <button class="btn btn-sm" type="button" data-test-alert="${esc(alert.id)}">${icon("play")} <span>Test</span></button>
        <button class="btn btn-sm" type="button" data-toggle-alert="${esc(alert.id)}" data-enabled="${alert.enabled ? "false" : "true"}">${alert.enabled ? "Disable" : "Enable"}</button>
        <button class="btn btn-sm" type="button" data-edit-alert="${esc(alert.id)}">${icon("edit")} <span>${t("common.edit")}</span></button>
        <button class="btn btn-sm btn-danger" type="button" data-delete-alert="${esc(alert.id)}">${icon("trash")} <span>${t("common.delete")}</span></button>
      </div>
    </div>`;
  }).join("");
}

function alertHistoryRows(events) {
  if (!events.length) return '<div class="empty small-empty">No alert events recorded yet.</div>';
  return `<div class="alert-history">${events.map((event) => {
    const data = event.data || {};
    return `<div class="alert-history-row">
      <span class="faint">${fmtDateLong(event.timestamp)}</span>
      ${badge(event.level === "error" ? "err" : event.level === "warning" ? "warn" : "muted", event.level || "info")}
      ${data.test ? badge("info", "test") : ""}
      <span class="alert-history-message"><strong>${esc(data.name || event.event || "alert")}</strong> ${esc(event.message || "")}</span>
      <span class="faint">${esc(data.kind || "")}</span>
    </div>`;
  }).join("")}</div>`;
}

function tokenRows(tokens) {
  if (!tokens.length) return `<div class="empty small-empty">No API tokens created.</div>`;
  return tokens.map((token) => `
    <div class="token-row" data-token="${esc(token.id)}">
      <div class="token-main">
        <strong>${esc(token.name)}</strong>
        <small><code>${esc(token.prefix)}…</code> · ${esc(token.role)}${token.expires_at ? ` · expires ${fmtDate(token.expires_at)}` : ""}${token.last_used_at ? ` · used ${fmtDate(token.last_used_at)}` : ""}</small>
      </div>
      <span class="badge ${token.enabled ? "ok" : "muted"}">${token.enabled ? "active" : "disabled"}</span>
      <div class="token-actions">
        <button class="btn btn-sm" type="button" data-toggle-token="${esc(token.id)}" data-enabled="${token.enabled ? "false" : "true"}">${token.enabled ? "Disable" : "Enable"}</button>
        <button class="btn btn-sm btn-danger" type="button" data-revoke-token="${esc(token.id)}">${icon("trash")} <span>${t("automation.revoke")}</span></button>
      </div>
    </div>`).join("");
}

function renderAutomation() {
  setTitle("Automation");
  const data = state.automation || { alerts: [], notifications: {}, events: [], tokens: [], roles: [] };
  const notifications = data.notifications || {};
  const events = data.events || ["pipeline_failure", "monitoring_failure", "command_failure", "alert"];
  const eventLabels = {
    pipeline_failure: "Pipeline failure",
    monitoring_failure: "Monitoring widget failure",
    command_failure: "Command failure",
    alert: "Alert triggered",
  };
  const ui = state.uiState || defaultUiState();
  const activeTab = ["alerts", "notifications", "tokens", "backup", "history"].includes(ui.automationTab) ? ui.automationTab : "alerts";
  const historyEvents = state.automationHistory || [];
  $("#view").innerHTML = `
    <div class="page-head">
      <div><h1>${t("automation.title")}</h1><p>${t("automation.subtitle")}</p></div>
      <div class="page-actions">
        <button class="btn" id="check-alerts" type="button">${icon("activity")} <span>${t("automation.checkAlerts")}</span></button>
        <a class="btn" href="/api/backup/export">${icon("download")} <span>${t("automation.exportBackup")}</span></a>
      </div>
    </div>
    ${tabsHtml([
      ["alerts", "Alerts", "bell", (data.alerts || []).length],
      ["notifications", "Notifications", "activity", notifications.telegram_enabled ? "on" : ""],
      ["tokens", "API tokens", "key", (data.tokens || []).length],
      ["history", "Alert history", "history", historyEvents.length],
      ["backup", "Backup", "package"],
    ], activeTab, "data-automation-tab", "Automation sections")}
    <div class="automation-content">
    <div class="automation-tab-panel tab-panel ${activeTab === "alerts" ? "" : "hidden"}" data-tab-panel="alerts">
      <section class="card settings-wide">
        <div class="card-head"><h2>${icon("bell")} ${t("automation.alerts")}</h2><button class="btn btn-sm btn-primary" id="new-alert" type="button">${icon("plus")} <span>${t("automation.addAlert")}</span></button></div>
        <div class="card-body alert-list">${alertRows(data.alerts || [])}</div>
      </section>
    </div>
    <div class="automation-tab-panel tab-panel ${activeTab === "notifications" ? "" : "hidden"}" data-tab-panel="notifications">
      <section class="card">
        <div class="card-head"><h2>${icon("bell")} ${t("automation.notifications")}</h2><span class="badge ${notifications.telegram_enabled ? "ok" : "muted"}">${notifications.telegram_enabled ? "enabled" : "disabled"}</span></div>
        <div class="card-body">
          <div class="field"><label for="telegram-token">Telegram bot token ${notifications.telegram_bot_token_configured ? '<span class="badge ok">configured</span>' : ""}</label><input id="telegram-token" type="password" autocomplete="off" placeholder="${notifications.telegram_bot_token_configured ? "Leave empty to keep current token" : "123456:ABC..."}"></div>
          <div class="field"><label for="telegram-chat">Telegram chat id</label><input id="telegram-chat" type="text" value="${esc(notifications.telegram_chat_id || "")}" placeholder="-1001234567890"></div>
          <div class="field"><label class="checkbox"><input id="telegram-enabled" type="checkbox" ${notifications.telegram_enabled ? "checked" : ""}> <span>Enable Telegram delivery</span></label></div>
          <div class="field"><label class="checkbox"><input id="telegram-clear" type="checkbox"> <span>Clear saved token</span></label></div>
          <div class="field"><label>Events</label><div class="event-checks">${events.map((event) => `<label class="checkbox"><input type="checkbox" data-notify-event value="${esc(event)}" ${(notifications.events || []).includes(event) ? "checked" : ""}> <span>${esc(eventLabels[event] || event)}</span></label>`).join("")}</div></div>
          <div class="form-actions">
            <button class="btn btn-primary" id="save-notifications" type="button">${icon("save")} <span>${t("common.save")}</span></button>
            <button class="btn" id="test-notifications" type="button">${icon("arrow-right")} <span>${t("automation.testTelegram")}</span></button>
          </div>
        </div>
      </section>
    </div>
    <div class="automation-tab-panel tab-panel ${activeTab === "tokens" ? "" : "hidden"}" data-tab-panel="tokens">
      <section class="card">
        <div class="card-head"><h2>${icon("key")} ${t("automation.tokens")}</h2><span class="faint">${(data.tokens || []).length}</span></div>
        <div class="card-body">
          <div class="token-create">
            <div class="field"><label for="token-name">Token name</label><input id="token-name" type="text" placeholder="CI runner"></div>
            <div class="field"><label for="token-role">Role</label><select id="token-role">${(data.roles || []).map((role) => `<option value="${esc(role)}">${esc(role)}</option>`).join("")}</select></div>
            <div class="field"><label for="token-expiry">Expires in days (optional)</label><input id="token-expiry" type="number" min="1" max="3650" placeholder="never"></div>
            <button class="btn btn-primary" id="create-token" type="button">${icon("plus")} <span>${t("automation.createToken")}</span></button>
          </div>
          <div class="token-list">${tokenRows(data.tokens || [])}</div>
        </div>
      </section>
    </div>
    <div class="automation-tab-panel tab-panel ${activeTab === "history" ? "" : "hidden"}" data-tab-panel="history">
      <section class="card">
        <div class="card-head"><h2>${icon("history")} Alert history</h2><span class="faint">${historyEvents.length} events · newest first</span></div>
        <div class="card-body">${alertHistoryRows(historyEvents)}</div>
      </section>
    </div>
    <div class="automation-tab-panel tab-panel ${activeTab === "backup" ? "" : "hidden"}" data-tab-panel="backup">
      <section class="card settings-wide">
        <div class="card-head"><h2>${icon("package")} ${t("automation.backup")}</h2><span class="faint">JSON · preferences, UI state, pipelines, versions, artifacts, widgets, alerts, tokens, tools</span></div>
        <div class="card-body backup-panel">
          <p class="muted">Export a complete backup of dashboard preferences, UI layout, pipelines, run history, artifacts, monitoring widgets, alert rules, API tokens, Telegram settings and third-party tool configuration. Import validates the whole bundle before replacing state.</p>
          <div class="form-actions">
            <a class="btn btn-primary" href="/api/backup/export">${icon("download")} <span>${t("automation.exportBackup")}</span></a>
            <label class="btn" for="backup-import-file">${icon("upload")} <span>${t("automation.importBackup")}</span></label>
            <input id="backup-import-file" class="hidden" type="file" accept="application/json,.json">
          </div>
        </div>
      </section>
    </div>
    </div>`;
  const autoTabs = $(".tabs[aria-label='Automation sections']");
  autoTabs?.addEventListener("click", (event) => {
    const tab = event.target.closest("[data-automation-tab]");
    if (!tab) return;
    const key = tab.dataset.automationTab;
    persistUiState({ automationTab: key });
    showTabPanel($("#view"), "data-automation-tab", key);
  });
  showTabPanel($("#view"), "data-automation-tab", activeTab);
  $("#check-alerts")?.addEventListener("click", async () => {
    try {
      const result = await api("/api/alerts/check", { method: "POST", body: "{}" });
      toast(`Alerts triggered: ${(result.triggered || []).length}`, "ok");
      await loadAutomation();
      renderAutomation();
    } catch (error) {
      toast(error.message, "err");
    }
  });
  $("#new-alert")?.addEventListener("click", () => openAlertModal(null));
  $(".automation-content")?.addEventListener("click", async (event) => {
    const edit = event.target.closest("[data-edit-alert]");
    const remove = event.target.closest("[data-delete-alert]");
    const toggle = event.target.closest("[data-toggle-token]");
    const revoke = event.target.closest("[data-revoke-token]");
    const testAlert = event.target.closest("[data-test-alert]");
    const toggleAlert = event.target.closest("[data-toggle-alert]");
    if (edit) {
      const alert = (state.automation.alerts || []).find((item) => item.id === edit.dataset.editAlert);
      if (alert) openAlertModal(alert);
      return;
    }
    if (testAlert) {
      try {
        await api(`/api/alerts/${encodeURIComponent(testAlert.dataset.testAlert)}/test`, { method: "POST", body: "{}" });
        toast("Test alert dispatched", "ok");
        await loadAutomation();
        renderAutomation();
      } catch (error) {
        toast(error.message, "err");
      }
      return;
    }
    if (toggleAlert) {
      try {
        await api(`/api/alerts/${encodeURIComponent(toggleAlert.dataset.toggleAlert)}`, {
          method: "PUT",
          body: JSON.stringify({ enabled: toggleAlert.dataset.enabled === "true" }),
        });
        await loadAutomation();
        renderAutomation();
      } catch (error) {
        toast(error.message, "err");
      }
      return;
    }
    if (remove) {
      if (!confirmDestructive("Delete this alert rule?")) return;
      try {
        await api(`/api/alerts/${encodeURIComponent(remove.dataset.deleteAlert)}`, { method: "DELETE", body: "{}" });
        await loadAutomation();
        renderAutomation();
        toast("Alert deleted", "ok");
      } catch (error) {
        toast(error.message, "err");
      }
      return;
    }
    if (toggle) {
      try {
        await api(`/api/tokens/${encodeURIComponent(toggle.dataset.toggleToken)}`, {
          method: "PUT",
          body: JSON.stringify({ enabled: toggle.dataset.enabled === "true" }),
        });
        await loadAutomation();
        renderAutomation();
      } catch (error) {
        toast(error.message, "err");
      }
      return;
    }
    if (revoke) {
      if (!confirmDestructive("Revoke this API token?")) return;
      try {
        await api(`/api/tokens/${encodeURIComponent(revoke.dataset.revokeToken)}`, { method: "DELETE", body: "{}" });
        await loadAutomation();
        renderAutomation();
        toast("Token revoked", "ok");
      } catch (error) {
        toast(error.message, "err");
      }
    }
  });
  $("#save-notifications")?.addEventListener("click", async () => {
    const payload = {
      telegram_enabled: Boolean($("#telegram-enabled")?.checked),
      telegram_chat_id: $("#telegram-chat")?.value.trim() || "",
      events: $$("[data-notify-event]:checked").map((input) => input.value),
      clear_telegram_token: Boolean($("#telegram-clear")?.checked),
    };
    const token = $("#telegram-token")?.value.trim();
    if (token) payload.telegram_bot_token = token;
    try {
      await api("/api/notifications", { method: "PUT", body: JSON.stringify(payload) });
      toast("Notification settings saved", "ok");
      await loadAutomation();
      renderAutomation();
    } catch (error) {
      toast(error.message, "err");
    }
  });
  $("#test-notifications")?.addEventListener("click", async () => {
    try {
      await api("/api/notifications/test", { method: "POST", body: JSON.stringify({ message: "Nadzoring test notification" }) });
      toast("Telegram test message sent", "ok");
    } catch (error) {
      toast(error.message, "err");
    }
  });
  $("#create-token")?.addEventListener("click", async () => {
    const payload = {
      name: $("#token-name")?.value.trim() || "",
      role: $("#token-role")?.value || "viewer",
    };
    const expiry = $("#token-expiry")?.value;
    if (expiry) payload.expires_days = Number(expiry);
    try {
      const created = await api("/api/tokens", { method: "POST", body: JSON.stringify(payload) });
      openModal("API token created", `
        <p>Copy this token now — it will not be shown again.</p>
        <div class="output-block"><pre id="created-token-value">${esc(created.token)}</pre></div>
        <div class="modal-actions"><button class="btn btn-primary" id="copy-created-token" type="button">${icon("copy")} <span>Copy token</span></button></div>`);
      $("#copy-created-token")?.addEventListener("click", () => { copyText(created.token); toast("Token copied", "ok"); });
      await loadAutomation();
      renderAutomation();
    } catch (error) {
      toast(error.message, "err");
    }
  });
  $("#backup-import-file")?.addEventListener("change", async (event) => {
    const file = event.target.files?.[0];
    if (!file) return;
    try {
      const parsed = JSON.parse(await file.text());
      const result = await api("/api/backup/import", { method: "POST", body: JSON.stringify({ backup: parsed }) });
      if (result.preferences) applyPreferences(result.preferences);
      state.thirdparty = null;
      state.pipelines = [];
      state.selectedPipelineId = null;
      state.automation = null;
      toast(`Backup restored: ${Object.entries(result.counts || {}).map(([key, value]) => `${key} ${value}`).join(", ")}`, "ok");
      await loadAutomation();
      renderAutomation();
    } catch (error) {
      toast(error.message, "err");
    } finally {
      event.target.value = "";
    }
  });
}

function openAlertModal(alert) {
  const editing = Boolean(alert);
  const value = alert || { name: "", kind: "pipeline_failure", target: "", threshold: "", description: "", enabled: true, notify_telegram: true, cooldown_seconds: 300, severity: "warning", operator: ">=" };
  const body = openModal(editing ? "Edit alert" : "New alert", `
    <div class="form-grid">
      <div class="field"><label for="alert-name">Name</label><input id="alert-name" type="text" value="${esc(value.name || "")}"></div>
      <div class="field"><label for="alert-kind">Condition</label><select id="alert-kind">
        ${[["pipeline_failure", "Pipeline failure"], ["monitoring_failure", "Monitoring failure"], ["latency_threshold", "Latency threshold"]].map(([kind, label]) => `<option value="${kind}" ${value.kind === kind ? "selected" : ""}>${label}</option>`).join("")}
      </select></div>
      <div class="field"><label for="alert-severity">Severity</label><select id="alert-severity">
        ${[["info", "Info"], ["warning", "Warning"], ["critical", "Critical"]].map(([level, label]) => `<option value="${level}" ${(value.severity || "warning") === level ? "selected" : ""}>${label}</option>`).join("")}
      </select></div>
      <div class="field"><label for="alert-operator">Threshold operator</label><select id="alert-operator">
        ${[">=", ">", "<=", "<"].map((operator) => `<option value="${esc(operator)}" ${(value.operator || ">=") === operator ? "selected" : ""}>${esc(operator)}</option>`).join("")}
      </select></div>
      <div class="field"><label for="alert-target">Target (pipeline/widget id or name, observation kind)</label><input id="alert-target" type="text" value="${esc(value.target || "")}" placeholder="optional"></div>
      <div class="field"><label for="alert-threshold">Latency threshold (ms)</label><input id="alert-threshold" type="number" min="0.1" step="0.1" value="${value.threshold ?? ""}"></div>
      <div class="field"><label for="alert-cooldown">Cooldown (seconds)</label><input id="alert-cooldown" type="number" min="0" max="86400" step="1" value="${value.cooldown_seconds ?? 300}"></div>
      <div class="field wide"><label for="alert-description">Description <span class="type-tag">optional, max 240 chars</span></label><textarea id="alert-description" rows="2" maxlength="240" placeholder="Why this alert exists or what to do">${esc(value.description || "")}</textarea></div>
    </div>
    <div class="field"><label class="checkbox"><input id="alert-enabled" type="checkbox" ${value.enabled !== false ? "checked" : ""}> <span>Enabled</span></label></div>
    <div class="field"><label class="checkbox"><input id="alert-telegram" type="checkbox" ${value.notify_telegram !== false ? "checked" : ""}> <span>Send Telegram notification</span></label></div>
    <div class="modal-actions"><button class="btn" type="button" data-close>${t("common.cancel")}</button><button class="btn btn-primary" id="save-alert" type="button">${icon("save")} <span>${t("common.save")}</span></button></div>`, { wide: true });
  $("#save-alert", body).addEventListener("click", async () => {
    const payload = {
      name: $("#alert-name", body).value.trim(),
      kind: $("#alert-kind", body).value,
      target: $("#alert-target", body).value.trim(),
      threshold: $("#alert-threshold", body).value ? Number($("#alert-threshold", body).value) : null,
      description: $("#alert-description", body)?.value.trim() || "",
      severity: $("#alert-severity", body)?.value || "warning",
      operator: $("#alert-operator", body)?.value || ">=",
      enabled: Boolean($("#alert-enabled", body).checked),
      notify_telegram: Boolean($("#alert-telegram", body).checked),
      cooldown_seconds: Number($("#alert-cooldown", body).value || 300),
    };
    try {
      if (editing) await api(`/api/alerts/${encodeURIComponent(alert.id)}`, { method: "PUT", body: JSON.stringify(payload) });
      else await api("/api/alerts", { method: "POST", body: JSON.stringify(payload) });
      closeModal();
      await loadAutomation();
      renderAutomation();
      toast(editing ? "Alert updated" : "Alert created", "ok");
    } catch (error) {
      toast(error.message, "err");
    }
  });
}
