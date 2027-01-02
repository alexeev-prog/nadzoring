"use strict";

async function loadMcp() {
  const [status, catalog, tokens, logs] = await Promise.all([
    api("/api/mcp/status"),
    api("/api/mcp/catalog"),
    api("/api/tokens"),
    api("/api/mcp/logs?limit=200"),
  ]);
  state.mcpStatus = status;
  state.mcpCatalog = catalog;
  state.mcpRoles = tokens.roles || ["admin", "operator", "viewer"];
  state.mcpTokens = (tokens.tokens || []).filter((token) => ["mcp", "both"].includes(token.purpose || "web"));
  state.mcpLogs = logs.lines || [];
}

function mcpLogsText(lines) {
  if (!lines.length) return t("mcp.noLogs");
  return lines
    .map((line) => `${fmtDateLong(line.time)} [${String(line.level || "info").toUpperCase()}] ${line.message || ""}`)
    .join("\n");
}

function mcpUptime(seconds) {
  const total = Math.max(0, Math.floor(Number(seconds) || 0));
  if (!total) return "—";
  const hours = Math.floor(total / 3600);
  const minutes = Math.floor((total % 3600) / 60);
  const rest = total % 60;
  const parts = [];
  if (hours) parts.push(`${hours}h`);
  if (minutes) parts.push(`${minutes}m`);
  parts.push(`${rest}s`);
  return parts.join(" ");
}

function mcpAnnotationBadges(annotations) {
  const parts = [];
  if (annotations?.readOnlyHint) parts.push(badge("ok", t("mcp.readOnly")));
  if (annotations?.destructiveHint) parts.push(badge("err", t("mcp.destructive")));
  if (annotations?.openWorldHint) parts.push(badge("warn", t("mcp.openWorld")));
  if (!parts.length) parts.push(badge("muted", "—"));
  return parts.join(" ");
}

function mcpSnippetBlock(label, snippet, key) {
  const text = JSON.stringify(snippet || {}, null, 2);
  return `<div class="mcp-snippet">
    <div class="card-head"><h3>${esc(label)}</h3><button class="btn btn-sm" type="button" data-mcp-copy="${esc(key)}">${icon("copy")} <span>${esc(t("mcp.copy"))}</span></button></div>
    <pre id="mcp-snippet-${esc(key)}">${esc(text)}</pre>
  </div>`;
}

function mcpCommandBlock(label, command, key) {
  return `<div class="mcp-snippet">
    <div class="card-head"><h3>${esc(label)}</h3><button class="btn btn-sm" type="button" data-mcp-copy="${esc(key)}">${icon("copy")} <span>${esc(t("mcp.copy"))}</span></button></div>
    <pre id="mcp-snippet-${esc(key)}">${esc(command)}</pre>
  </div>`;
}

function mcpTokenRows(tokens) {
  if (!tokens.length) return `<div class="empty small-empty">${esc(t("mcp.noTokens"))}</div>`;
  return tokens.map((token) => `<div class="token-row" data-mcp-token="${esc(token.id)}">
    <div class="token-main">
      <strong>${esc(token.name)}</strong>
      <small><code>${esc(token.prefix)}…</code> · ${esc(token.role)} · ${esc(token.purpose || "web")}${token.expires_at ? ` · ${esc(t("mcp.expires"))} ${fmtDate(token.expires_at)}` : ""}${token.last_used_at ? ` · ${esc(t("mcp.used"))} ${fmtDate(token.last_used_at)}` : ""}</small>
    </div>
    <span class="badge ${token.enabled ? "ok" : "muted"}">${esc(token.enabled ? t("mcp.active") : t("mcp.disabled"))}</span>
    <div class="token-actions">
      <button class="btn btn-sm" type="button" data-mcp-toggle-token="${esc(token.id)}" data-enabled="${token.enabled ? "false" : "true"}">${esc(token.enabled ? t("mcp.disable") : t("mcp.enable"))}</button>
      <button class="btn btn-sm btn-danger" type="button" data-mcp-revoke-token="${esc(token.id)}">${icon("trash")} <span>${esc(t("mcp.revoke"))}</span></button>
    </div>
  </div>`).join("");
}

function mcpToolCard(tool) {
  const schema = JSON.stringify(tool.input_schema || {}, null, 2);
  const search = `${tool.name} ${tool.description || ""} ${(tool.mutating ? "mutating write" : "read only")}`.toLowerCase();
  return `<article class="mcp-tool-card" data-mcp-search="${esc(search)}">
    <div class="card-head">
      <h3 class="mono">${esc(tool.name)}</h3>
      <div class="mcp-badges">${tool.mutating ? badge("err", t("mcp.mutating")) : ""} ${mcpAnnotationBadges(tool.annotations)}</div>
    </div>
    <p>${esc(tool.description || "")}</p>
    <details><summary>${esc(t("mcp.inputSchema"))}</summary><pre>${esc(schema)}</pre></details>
  </article>`;
}

function renderMcp() {
  setTitle("MCP server");
  const status = state.mcpStatus || {};
  const catalog = state.mcpCatalog || { tools: [], prompts: [], resources: [], available: false };
  const tokens = state.mcpTokens || [];
  const roles = state.mcpRoles || ["admin", "operator", "viewer"];
  const snippets = status.snippets || {};
  const cliCommand = String(snippets.stdio?.claude_desktop?.mcpServers?.nadzoring?.command || "nadzoring");
  const shellCli = cliCommand.includes(" ") ? `"${cliCommand}"` : cliCommand;
  const inspectorStdio = `${shellCli} mcp inspector`;
  const inspectorHttp = `${shellCli} mcp inspector --transport http --port ${status.port ?? 8766} --token <MCP_TOKEN>`;
  const server = status.server || { state: "stopped", running: false };
  const serverState = server.state || "stopped";
  const serverBusy = ["starting", "stopping"].includes(serverState);
  const serverTone = server.running ? "ok" : serverState === "error" ? "err" : serverBusy ? "warn" : "muted";
  const preflight = state.mcpPreflight;
  const logs = state.mcpLogs || [];
  const preflightHtml = preflight
    ? `<div class="mcp-preflight">
        <h3>${esc(t("mcp.preflightResult"))} ${preflight.ok ? badge("ok", t("mcp.ready")) : badge("err", t("mcp.notReady"))}</h3>
        <div class="mcp-catalog-list">${(preflight.checks || []).map((check) => `<div class="mcp-catalog-row">
          <strong class="mono">${esc(check.id)}</strong><span>${esc(check.detail || "")}</span>
          ${badge(check.ok ? "ok" : "err", check.ok ? t("mcp.checkOk") : t("mcp.checkFailed"))}
        </div>`).join("")}</div>
      </div>`
    : "";
  const sdkBadge = status.sdk_installed
    ? badge("ok", t("mcp.sdkInstalled"))
    : badge("err", t("mcp.sdkMissing"));
  const catalogUnavailable = !catalog.available
    ? `<div class="empty">${esc(t("mcp.catalogUnavailable"))}</div>`
    : "";
  const toolCards = (catalog.tools || []).map(mcpToolCard).join("");
  const promptRows = (catalog.prompts || []).map((prompt) => `<div class="mcp-catalog-row" data-mcp-search="${esc(`${prompt.name} ${prompt.description || ""} prompt`.toLowerCase())}">
    <strong class="mono">${esc(prompt.name)}</strong><span>${esc(prompt.description || "")}</span>
    <small class="faint">${esc((prompt.arguments || []).map((arg) => arg.name).join(", "))}</small>
  </div>`).join("");
  const resourceRows = (catalog.resources || []).map((resource) => `<div class="mcp-catalog-row" data-mcp-search="${esc(`${resource.uri} ${resource.name} ${resource.description || ""} resource`.toLowerCase())}">
    <strong class="mono">${esc(resource.uri)}</strong><span>${esc(resource.description || "")}</span>
    <small class="faint">${esc(resource.mime_type || "text/plain")}</small>
  </div>`).join("");
  $("#view").innerHTML = `
    <div class="page-head">
      <div><h1>${esc(t("mcp.title"))}</h1><p>${esc(t("mcp.subtitle"))}</p></div>
      <div class="page-actions">
        <button class="btn" id="mcp-refresh" type="button">${icon("refresh")} <span>${esc(t("mcp.refresh"))}</span></button>
      </div>
    </div>
    <div class="stack">
      <section class="card">
        <div class="card-head"><h2>${icon("graph")} ${esc(t("mcp.connection"))}</h2><span class="mcp-badges">${sdkBadge} ${status.loopback_only ? badge("muted", t("mcp.loopbackOnly")) : ""}</span></div>
        <div class="card-body">
          <div class="info-grid">
            <div><span class="faint">${esc(t("mcp.transport"))}</span><strong class="mono">${esc(status.transport || "stdio")}</strong></div>
            <div><span class="faint">${esc(t("mcp.endpoint"))}</span><strong class="mono">${esc(status.endpoint || "/mcp")}</strong></div>
            <div><span class="faint">${esc(t("mcp.host"))}</span><strong class="mono">${esc(status.host || "127.0.0.1")}:${esc(status.port ?? 8766)}</strong></div>
            <div><span class="faint">${esc(t("mcp.allowMutating"))}</span><strong>${esc(status.allow_mutating ? t("mcp.enabled") : t("mcp.disabled"))}</strong></div>
          </div>
          ${status.sdk_installed ? "" : `<p class="muted">${esc(t("mcp.installHint"))}</p>`}
          <h3>${esc(t("mcp.snippets"))}</h3>
          <div class="mcp-snippet-grid">
            ${mcpSnippetBlock("Claude Desktop · stdio", snippets.stdio?.claude_desktop, "stdio-claude")}
            ${mcpSnippetBlock("Cursor · stdio", snippets.stdio?.cursor, "stdio-cursor")}
            ${mcpSnippetBlock("OpenCode · stdio", snippets.stdio?.opencode, "stdio-opencode")}
            ${mcpSnippetBlock("Claude Desktop · HTTP", snippets.http?.claude_desktop, "http-claude")}
            ${mcpSnippetBlock("Cursor · HTTP", snippets.http?.cursor, "http-cursor")}
            ${mcpSnippetBlock("OpenCode · HTTP", snippets.http?.opencode, "http-opencode")}
          </div>
          <h3>${esc(t("mcp.inspector"))}</h3>
          <p class="muted">${esc(t("mcp.inspectorHint"))}</p>
          <div class="mcp-snippet-grid">
            ${mcpCommandBlock("stdio", inspectorStdio, "inspector-stdio")}
            ${mcpCommandBlock("HTTP", inspectorHttp, "inspector-http")}
          </div>
        </div>
      </section>
      <section class="card">
        <div class="card-head"><h2>${icon("server")} ${esc(t("mcp.server"))}</h2><span class="mcp-badges">${badge(serverTone, t(`mcp.state.${serverState}`))} ${badge("muted", "Streamable HTTP")}</span></div>
        <div class="card-body">
          <div class="info-grid">
            <div><span class="faint">${esc(t("mcp.serverState"))}</span><strong>${esc(t(`mcp.state.${serverState}`))}</strong></div>
            <div><span class="faint">${esc(t("mcp.serverEndpoint"))}</span><strong class="mono">${esc(server.url || `http://${status.host || "127.0.0.1"}:${status.port ?? 8766}/mcp`)}</strong></div>
            <div><span class="faint">${esc(t("mcp.uptime"))}</span><strong>${esc(mcpUptime(server.uptime_seconds))}</strong></div>
            <div><span class="faint">${esc(t("mcp.serverMutating"))}</span><strong>${esc(server.allow_mutating ?? status.allow_mutating ? t("mcp.enabled") : t("mcp.disabled"))}</strong></div>
          </div>
          ${server.last_error ? `<p class="mcp-server-error">${esc(server.last_error)}</p>` : ""}
          <div class="mcp-server-actions">
            <button class="btn" id="mcp-preflight" type="button">${icon("shield")} <span>${esc(t("mcp.preflight"))}</span></button>
            <button class="btn btn-primary" id="mcp-server-start" type="button" ${server.running || serverBusy ? "disabled" : ""}>${icon("play")} <span>${esc(t("mcp.start"))}</span></button>
            <button class="btn btn-danger" id="mcp-server-stop" type="button" ${server.running || serverState === "starting" ? "" : "disabled"}>${icon("stop")} <span>${esc(t("mcp.stop"))}</span></button>
          </div>
          ${preflightHtml}
          <div class="mcp-log-toolbar">
            <h3>${esc(t("mcp.logs"))}</h3>
            <button class="btn btn-sm" id="mcp-logs-refresh" type="button">${icon("refresh")} <span>${esc(t("mcp.refreshLogs"))}</span></button>
          </div>
          <pre class="mcp-logs" id="mcp-logs">${esc(mcpLogsText(logs))}</pre>
        </div>
      </section>
      <section class="card">
        <div class="card-head"><h2>${icon("key")} ${esc(t("mcp.tokens"))}</h2><span class="faint">${tokens.length}</span></div>
        <div class="card-body">
          <p class="muted">${esc(t("mcp.tokensHint"))}</p>
          <div class="token-create">
            <div class="field"><label for="mcp-token-name">${esc(t("mcp.tokenName"))}</label><input id="mcp-token-name" type="text" placeholder="Claude Desktop"></div>
            <div class="field"><label for="mcp-token-role">${esc(t("mcp.role"))}</label><select id="mcp-token-role">${roles.map((role) => `<option value="${esc(role)}">${esc(role)}</option>`).join("")}</select></div>
            <div class="field"><label for="mcp-token-expiry">${esc(t("mcp.expiry"))}</label><input id="mcp-token-expiry" type="number" min="1" max="3650" placeholder="${esc(t("mcp.never"))}"></div>
            <button class="btn btn-primary" id="mcp-create-token" type="button">${icon("plus")} <span>${esc(t("mcp.createToken"))}</span></button>
          </div>
          <div class="token-list" id="mcp-token-list">${mcpTokenRows(tokens)}</div>
        </div>
      </section>
      <section class="card">
        <div class="card-head"><h2>${icon("layers")} ${esc(t("mcp.catalog"))}</h2><span class="faint">${(catalog.tools || []).length} ${esc(t("mcp.tools"))} · ${(catalog.prompts || []).length} ${esc(t("mcp.prompts"))} · ${(catalog.resources || []).length} ${esc(t("mcp.resources"))}</span></div>
        <div class="card-body" id="mcp-catalog">
          <input id="mcp-catalog-search" class="tools-filter" type="search" value="${esc(state.mcpQuery || "")}" placeholder="${esc(t("mcp.search"))}" aria-label="${esc(t("mcp.search"))}">
          ${catalogUnavailable}
          <h3>${esc(t("mcp.tools"))}</h3>
          <div class="mcp-tool-list" id="mcp-tool-list">${toolCards || `<div class="empty">${esc(t("mcp.noMatches"))}</div>`}</div>
          <h3>${esc(t("mcp.prompts"))}</h3>
          <div class="mcp-catalog-list">${promptRows}</div>
          <h3>${esc(t("mcp.resources"))}</h3>
          <div class="mcp-catalog-list">${resourceRows}</div>
        </div>
      </section>
    </div>`;
  $("#mcp-refresh")?.addEventListener("click", async () => {
    try {
      await loadMcp();
      renderMcp();
    } catch (error) {
      toast(error.message, "err");
    }
  });
  $("#mcp-preflight")?.addEventListener("click", async () => {
    try {
      state.mcpPreflight = await api("/api/mcp/preflight", { method: "POST", body: "{}" });
      await loadMcp();
      renderMcp();
      toast(
        state.mcpPreflight.ok ? t("mcp.preflightOk") : t("mcp.preflightFailed"),
        state.mcpPreflight.ok ? "ok" : "err",
      );
    } catch (error) {
      toast(error.message, "err");
    }
  });
  $("#mcp-server-start")?.addEventListener("click", async () => {
    try {
      await api("/api/mcp/server/start", { method: "POST", body: "{}" });
      state.mcpPreflight = null;
      await loadMcp();
      renderMcp();
      toast(t("mcp.serverStarted"), "ok");
    } catch (error) {
      toast(error.message, "err");
      try {
        state.mcpPreflight = await api("/api/mcp/preflight", { method: "POST", body: "{}" });
        await loadMcp();
        renderMcp();
      } catch (refreshError) {
        toast(refreshError.message, "err");
      }
    }
  });
  $("#mcp-server-stop")?.addEventListener("click", async () => {
    try {
      await api("/api/mcp/server/stop", { method: "POST", body: "{}" });
      await loadMcp();
      renderMcp();
      toast(t("mcp.serverStopped"), "ok");
    } catch (error) {
      toast(error.message, "err");
      try {
        await loadMcp();
        renderMcp();
      } catch (refreshError) {
        toast(refreshError.message, "err");
      }
    }
  });
  $("#mcp-logs-refresh")?.addEventListener("click", async () => {
    try {
      await loadMcp();
      renderMcp();
    } catch (error) {
      toast(error.message, "err");
    }
  });
  $$("[data-mcp-copy]").forEach((button) => {
    button.addEventListener("click", () => {
      const pre = $(`#mcp-snippet-${button.dataset.mcpCopy}`);
      if (!pre) return;
      copyText(pre.textContent || "");
      toast(t("mcp.copied"), "ok");
    });
  });
  $("#mcp-create-token")?.addEventListener("click", async () => {
    const payload = {
      name: ($("#mcp-token-name")?.value || "").trim(),
      role: $("#mcp-token-role")?.value || "viewer",
      purpose: "mcp",
    };
    const expiry = $("#mcp-token-expiry")?.value;
    if (expiry) payload.expires_days = Number(expiry);
    try {
      const created = await api("/api/tokens", { method: "POST", body: JSON.stringify(payload) });
      openModal(t("mcp.createdTitle"), `
        <p>${esc(t("mcp.createdHint"))}</p>
        <div class="output-block"><pre id="mcp-created-token-value">${esc(created.token)}</pre></div>
        <div class="modal-actions"><button class="btn btn-primary" id="mcp-copy-created" type="button">${icon("copy")} <span>${esc(t("mcp.copyToken"))}</span></button></div>`);
      $("#mcp-copy-created")?.addEventListener("click", () => {
        copyText(created.token);
        toast(t("mcp.tokenCopied"), "ok");
      });
      await loadMcp();
      renderMcp();
      toast(t("mcp.tokenCreated"), "ok");
    } catch (error) {
      toast(error.message, "err");
    }
  });
  $("#mcp-token-list")?.addEventListener("click", async (event) => {
    const toggle = event.target.closest("[data-mcp-toggle-token]");
    const revoke = event.target.closest("[data-mcp-revoke-token]");
    if (toggle) {
      try {
        await api(`/api/tokens/${encodeURIComponent(toggle.dataset.mcpToggleToken)}`, {
          method: "PUT",
          body: JSON.stringify({ enabled: toggle.dataset.enabled === "true" }),
        });
        await loadMcp();
        renderMcp();
        toast(t("mcp.tokenUpdated"), "ok");
      } catch (error) {
        toast(error.message, "err");
      }
      return;
    }
    if (revoke) {
      if (!confirmDestructive(t("mcp.revokeConfirm"))) return;
      try {
        await api(`/api/tokens/${encodeURIComponent(revoke.dataset.mcpRevokeToken)}`, { method: "DELETE", body: "{}" });
        await loadMcp();
        renderMcp();
        toast(t("mcp.tokenRevoked"), "ok");
      } catch (error) {
        toast(error.message, "err");
      }
    }
  });
  $("#mcp-catalog-search")?.addEventListener("input", (event) => {
    const query = event.target.value.trim().toLowerCase();
    state.mcpQuery = event.target.value;
    $$("[data-mcp-search]", $("#view")).forEach((row) => {
      row.classList.toggle("hidden", Boolean(query) && !row.dataset.mcpSearch.includes(query));
    });
  });
}
