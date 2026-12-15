"use strict";

async function loadPipelines() {
  const data = await api("/api/pipelines");
  state.pipelines = data.pipelines || [];
  if (state.selectedPipelineId && !state.pipelines.some((item) => item.id === state.selectedPipelineId)) {
    state.selectedPipelineId = state.pipelines[0]?.id || null;
  }
  if (!state.selectedPipelineId && state.pipelines.length) state.selectedPipelineId = state.pipelines[0].id;
}

function selectedPipeline() {
  return state.pipelines.find((item) => item.id === state.selectedPipelineId) || null;
}

function pipelineListItem(pipeline) {
  const active = pipeline.id === state.selectedPipelineId ? "active" : "";
  return `<button class="pipeline-item ${active}" data-pipeline="${esc(pipeline.id)}"><strong>${esc(pipeline.name)}</strong><small>${pipeline.steps.length} step${pipeline.steps.length === 1 ? "" : "s"} · ${fmtDate(pipeline.updated)}</small></button>`;
}

function pipelineEmpty() {
  return `<div class="empty" style="padding:56px 18px">${icon("pipeline")}<p>Select a pipeline or create a new one.</p></div>`;
}

function stepRow(step, index, total) {
  const summary = Object.keys(step.values || {}).length ? JSON.stringify(step.values) : "no arguments";
  const extras = [step.retries ? `${step.retries} retries` : "", step.timeout ? `${step.timeout}s timeout` : ""].filter(Boolean).join(" · ");
  return `<div class="step-row" data-step="${index}">
    <span class="step-index">${index + 1}</span>
    <div class="step-main"><strong>${esc(step.label || step.command)}</strong><small class="mono">${esc(step.command)} · ${esc(summary.slice(0, 120))}${extras ? ` · ${esc(extras)}` : ""}</small></div>
    <div class="step-actions">
      <button class="icon-btn" type="button" data-edit-step title="Edit step">${icon("edit")}</button>
      <button class="icon-btn" type="button" data-move="up" ${index === 0 ? "disabled" : ""} title="Move up">${icon("up")}</button>
      <button class="icon-btn" type="button" data-move="down" ${index === total - 1 ? "disabled" : ""} title="Move down">${icon("down")}</button>
      <button class="icon-btn" type="button" data-remove-step title="Remove">${icon("trash")}</button>
    </div>
  </div>`;
}

function pipelineEditor(pipeline) {
  const isDraft = pipeline.id === "draft";
  return `
    <div class="card-head">
      <h2>${icon("pipeline")} <span>${esc(pipeline.name)}</span></h2>
      <div class="page-actions">
        <button class="btn btn-primary btn-sm" id="save-pipeline">${icon("save")} Save</button>
        <button class="btn btn-sm" id="run-pipeline" ${isDraft ? "disabled title=\"Save first\"" : ""}>${icon("play")} Run</button>
        <button class="btn btn-sm" id="clone-pipeline" ${isDraft ? "disabled title=\"Save first\"" : ""}>${icon("copy")} Clone</button>
        <button class="btn btn-sm btn-danger" id="delete-pipeline">${icon("trash")} Delete</button>
      </div>
    </div>
    <div class="card-body">
      <div class="form-grid">
        <div class="field"><label class="field-label" for="pipeline-name"><span class="label-main">Name</span></label><input id="pipeline-name" type="text" value="${esc(pipeline.name)}"></div>
        <div class="field"><label class="field-label" for="pipeline-description"><span class="label-main">Description</span></label><input id="pipeline-description" type="text" value="${esc(pipeline.description || "")}"></div>
        <div class="field"><label class="field-label" for="pipeline-timeout"><span class="label-main">Default timeout (s)</span><span class="type-tag">optional</span></label><input id="pipeline-timeout" type="number" min="1" max="600" step="any" value="${esc(pipeline.timeout ?? "")}" placeholder="inherit request timeout"></div>
        <div class="field"><div class="field-label"><span class="label-main">Failure behavior</span></div><label class="checkbox"><input id="pipeline-stop" type="checkbox" ${pipeline.stop_on_error !== false ? "checked" : ""}> Stop on error</label></div>
      </div>
      <div style="display:flex;align-items:center;justify-content:space-between;margin:15px 0 9px">
        <h3 style="margin:0;font-size:12.5px">Steps</h3>
        <button class="btn btn-sm" id="add-step">${icon("plus")} Add step</button>
      </div>
      <div id="pipeline-steps">${pipeline.steps.length ? pipeline.steps.map((step, index) => stepRow(step, index, pipeline.steps.length)).join("") : '<div class="empty" style="padding:22px">No steps yet. Add a command to build the chain.</div>'}</div>
      <div class="template-hint" style="margin-top:11px">Chain outputs: use <code>{{steps.0.data.0.hostname}}</code> or <code>{{steps.0.stdout}}</code> in later step values. Each step supports retries and its own timeout; step indices follow execution order.</div>
      <div id="pipeline-result" class="result-root" style="margin-top:14px"></div>
    </div>`;
}

function renderPipelines() {
  setTitle("Pipelines");
  const selected = selectedPipeline();
  $("#view").innerHTML = `
    <div class="page-head">
      <div><h1>Pipelines</h1><p>Sequential command chains with typed step editing, retries, per-step timeouts and template chaining.</p></div>
      <button class="btn btn-primary" id="new-pipeline">${icon("plus")} New pipeline</button>
    </div>
    <div class="pipelines">
      <aside class="card"><div class="card-head"><h2>${icon("pipeline")} Saved</h2><span class="faint">${state.pipelines.length}</span></div><div class="pipeline-list" id="pipeline-list">${state.pipelines.length ? state.pipelines.map(pipelineListItem).join("") : '<div class="empty">No pipelines yet.</div>'}</div></aside>
      <section class="card" id="pipeline-editor">${selected ? pipelineEditor(selected) : pipelineEmpty()}</section>
    </div>`;
  $("#new-pipeline")?.addEventListener("click", newPipeline);
  $("#pipeline-list")?.addEventListener("click", (event) => {
    const item = event.target.closest("[data-pipeline]");
    if (!item) return;
    state.selectedPipelineId = item.dataset.pipeline;
    renderPipelines();
  });
  if (!selected) return;
  $("#save-pipeline")?.addEventListener("click", savePipeline);
  $("#run-pipeline")?.addEventListener("click", runPipeline);
  $("#clone-pipeline")?.addEventListener("click", clonePipeline);
  $("#delete-pipeline")?.addEventListener("click", deleteSelectedPipeline);
  $("#add-step")?.addEventListener("click", () => openStepModal(selected, null));
  $("#pipeline-editor")?.addEventListener("click", onPipelineEditorClick);
}

function onPipelineEditorClick(event) {
  const pipeline = selectedPipeline();
  if (!pipeline) return;
  const edit = event.target.closest("[data-edit-step]");
  if (edit) {
    const index = Number(edit.closest("[data-step]").dataset.step);
    openStepModal(pipeline, index);
    return;
  }
  const move = event.target.closest("[data-move]");
  const remove = event.target.closest("[data-remove-step]");
  const row = event.target.closest("[data-step]");
  if (!row) return;
  const index = Number(row.dataset.step);
  if (move) {
    const target = move.dataset.move === "up" ? index - 1 : index + 1;
    if (target < 0 || target >= pipeline.steps.length) return;
    [pipeline.steps[index], pipeline.steps[target]] = [pipeline.steps[target], pipeline.steps[index]];
    renderPipelines();
  } else if (remove) {
    pipeline.steps.splice(index, 1);
    renderPipelines();
  }
}

function newPipeline() {
  state.pipelines = state.pipelines.filter((item) => item.id !== "draft");
  const draft = { id: "draft", name: "New pipeline", description: "", stop_on_error: true, timeout: null, steps: [], updated: new Date().toISOString() };
  state.pipelines.unshift(draft);
  state.selectedPipelineId = "draft";
  renderPipelines();
}

function parseOptionalTimeout(rawValue) {
  const text = String(rawValue || "").trim();
  if (!text) return { value: null };
  const number = Number(text);
  if (!Number.isFinite(number) || number <= 0 || number > 600) return { error: "Timeout must be a number from 0 to 600 seconds" };
  return { value: number };
}

async function savePipeline() {
  const pipeline = selectedPipeline();
  if (!pipeline) return;
  const name = $("#pipeline-name").value.trim();
  if (!name) return toast("Pipeline name is required", "err");
  if (!pipeline.steps.length) return toast("Add at least one step", "err");
  const timeout = parseOptionalTimeout($("#pipeline-timeout").value);
  if (timeout.error) return toast(timeout.error, "err");
  const payload = {
    name,
    description: $("#pipeline-description").value.trim(),
    stop_on_error: $("#pipeline-stop").checked,
    timeout: timeout.value,
    steps: pipeline.steps,
  };
  try {
    let saved;
    if (pipeline.id && pipeline.id !== "draft") saved = await api(`/api/pipelines/${encodeURIComponent(pipeline.id)}`, { method: "PUT", body: JSON.stringify(payload) });
    else saved = await api("/api/pipelines", { method: "POST", body: JSON.stringify(payload) });
    await loadPipelines();
    state.selectedPipelineId = saved.id;
    toast("Pipeline saved", "ok");
    renderPipelines();
  } catch (error) {
    toast(error.message, "err");
  }
}

function pipelineResultHtml(result) {
  const steps = result.steps || [];
  return `
    <div class="result-meta">
      ${statusBadge(result.ok)} ${badge("muted", fmtMs(result.duration_ms))}
      ${result.stopped_early ? badge("warn", "stopped early") : ""}
      <strong style="font-size:12.5px">${esc(result.pipeline?.name || "pipeline")}</strong>
    </div>
    <div class="result-actions">
      <div class="result-action-group">
        <button class="btn btn-sm" type="button" data-copy-pipeline>${icon("copy")} <span>Copy JSON</span></button>
        <button class="btn btn-sm" type="button" data-download-pipeline>${icon("download")} <span>Download JSON</span></button>
      </div>
      <div class="result-action-group export-control">
        <select class="export-select" data-export-format aria-label="Export format">${exportFormatOptions()}</select>
        <button class="btn btn-sm" type="button" data-export-pipeline>${icon("download")} <span>Export</span></button>
      </div>
    </div>
    ${steps.map((step) => `<details class="step-result" ${step.result.ok ? "" : "open"}><summary>${statusBadge(step.result.ok, step.result.exit_code)} <span class="mono">${esc(step.command)}</span> ${step.attempts > 1 ? badge("warn", `${step.attempts} attempts`) : ""} ${step.timeout ? badge("muted", `${step.timeout}s`) : ""} <span class="faint">${fmtMs(step.result.duration_ms)}</span></summary><div class="step-result-body">${resultHtml(step.result, { interactive: false })}</div></details>`).join("")}`;
}

function bindPipelineResult(root, result) {
  root.pipelineResult = result;
  if (root.dataset.pipelineBound) return;
  root.dataset.pipelineBound = "1";
  root.addEventListener("click", (event) => {
    if (event.target.closest("[data-copy-pipeline]")) copyText(JSON.stringify(root.pipelineResult, null, 2));
    if (event.target.closest("[data-download-pipeline]")) downloadText("nadzoring-pipeline.json", JSON.stringify(root.pipelineResult, null, 2));
    if (event.target.closest("[data-export-pipeline]")) {
      const raw = root.pipelineResult;
      const synthetic = {
        command: `pipeline ${raw.pipeline?.name || raw.pipeline?.id || "run"}`.trim(),
        ok: Boolean(raw.ok),
        duration_ms: raw.duration_ms || 0,
        data: (raw.steps || []).map((step) => ({
          command: step.command,
          label: step.label,
          attempts: step.attempts,
          ok: step.result.ok,
          exit_code: step.result.exit_code,
          duration_ms: step.result.duration_ms,
          data: step.result.data,
        })),
        timed_out: false,
        error: null,
      };
      const select = root.querySelector("[data-export-format]");
      exportResult(synthetic, select ? select.value : "json");
    }
  });
}

async function runPipeline() {
  const pipeline = selectedPipeline();
  if (!pipeline) return;
  if (!pipeline.id || pipeline.id === "draft") return toast("Save the pipeline before running it", "err");
  const button = $("#run-pipeline");
  const resultRoot = $("#pipeline-result");
  const original = button.innerHTML;
  button.disabled = true;
  button.innerHTML = '<span class="spinner"></span> Running…';
  resultRoot.innerHTML = '<div class="empty"><span class="spinner"></span> Executing pipeline…</div>';
  try {
    const result = await api(`/api/pipelines/${encodeURIComponent(pipeline.id)}/run`, { method: "POST", body: "{}" });
    resultRoot.innerHTML = pipelineResultHtml(result);
    bindPipelineResult(resultRoot, result);
    loadOverview().catch(() => {});
  } catch (error) {
    resultRoot.innerHTML = `<div class="empty">${icon("alert")} ${esc(error.message)}</div>`;
    toast(error.message, "err");
  } finally {
    button.disabled = false;
    button.innerHTML = original;
  }
}

async function clonePipeline() {
  const pipeline = selectedPipeline();
  if (!pipeline || pipeline.id === "draft") return;
  const payload = {
    name: `${pipeline.name} (copy)`,
    description: pipeline.description || "",
    stop_on_error: pipeline.stop_on_error !== false,
    timeout: pipeline.timeout ?? null,
    steps: JSON.parse(JSON.stringify(pipeline.steps || [])),
  };
  try {
    const saved = await api("/api/pipelines", { method: "POST", body: JSON.stringify(payload) });
    await loadPipelines();
    state.selectedPipelineId = saved.id;
    toast("Pipeline cloned", "ok");
    renderPipelines();
  } catch (error) {
    toast(error.message, "err");
  }
}

async function deleteSelectedPipeline() {
  const pipeline = selectedPipeline();
  if (!pipeline) return;
  if (pipeline.id === "draft") {
    state.pipelines = state.pipelines.filter((item) => item.id !== "draft");
    state.selectedPipelineId = state.pipelines[0]?.id || null;
    renderPipelines();
    return;
  }
  if (!confirmDestructive(`Delete pipeline “${pipeline.name}”?`)) return;
  try {
    await api(`/api/pipelines/${encodeURIComponent(pipeline.id)}`, { method: "DELETE" });
    state.selectedPipelineId = null;
    await loadPipelines();
    toast("Pipeline deleted", "ok");
    renderPipelines();
  } catch (error) {
    toast(error.message, "err");
  }
}

function openStepModal(pipeline, editIndex) {
  const existing = editIndex !== null && editIndex !== undefined ? pipeline.steps[editIndex] : null;
  const defaultCommand = existing && state.byId.has(existing.command)
    ? existing.command
    : state.byId.has("monitor http") ? "monitor http" : state.commands[0]?.id;
  if (!defaultCommand) return toast("No commands are available", "err");
  const body = openModal(existing ? "Edit step" : "Add step", `
    <div class="form-grid">
      <div class="field"><label class="field-label" for="step-search"><span class="label-main">Find command</span></label><input id="step-search" type="search" placeholder="Filter commands…"></div>
      <div class="field"><label class="field-label" for="step-command"><span class="label-main">Command</span></label><select id="step-command"></select></div>
      <div class="field"><label class="field-label" for="step-label"><span class="label-main">Label</span><span class="type-tag">optional</span></label><input id="step-label" type="text" value="${esc(existing?.label || "")}" placeholder="Human-readable step name"></div>
      <div class="field"><label class="field-label" for="step-retries"><span class="label-main">Retries</span><span class="type-tag">0–5</span></label><input id="step-retries" type="number" min="0" max="5" step="1" value="${esc(existing?.retries ?? 0)}"></div>
      <div class="field"><label class="field-label" for="step-timeout"><span class="label-main">Timeout (s)</span><span class="type-tag">optional</span></label><input id="step-timeout" type="number" min="1" max="600" step="any" value="${esc(existing?.timeout ?? "")}" placeholder="inherit"></div>
    </div>
    <div id="step-form" style="margin-top:12px"></div>
    <div class="modal-actions"><button class="btn" type="button" data-close>Cancel</button><button class="btn btn-primary" type="button" id="confirm-step">${icon("check")} ${existing ? "Update step" : "Add step"}</button></div>`, { wide: true });
  const select = $("#step-command", body);
  const search = $("#step-search", body);
  const formRoot = $("#step-form", body);
  let currentCommand = state.byId.get(defaultCommand);
  const buildOptions = (query) => {
    const filter = String(query || "").trim().toLowerCase();
    const matches = state.commands.filter((command) => !filter || `${command.id} ${command.help}`.toLowerCase().includes(filter));
    const selectedId = select.value || defaultCommand;
    const chosen = state.byId.get(selectedId);
    select.innerHTML = `${chosen && !matches.some((item) => item.id === chosen.id) ? `<option value="${esc(chosen.id)}">${esc(chosen.id)}</option>` : ""}${matches.map((command) => `<option value="${esc(command.id)}">${esc(command.id)}</option>`).join("")}`;
    if (chosen) select.value = chosen.id;
  };
  const renderFields = (initialValues) => {
    const command = state.byId.get(select.value);
    if (!command) return;
    currentCommand = command;
    const defaults = initialValues && initialValues.command === command.id ? initialValues.values : defaultValues(command);
    formRoot.innerHTML = `<div class="command-form" data-command="${esc(command.id)}">${commandFormFields(command, defaults, "step-")}</div>`;
  };
  buildOptions("");
  select.value = defaultCommand;
  renderFields(existing ? { command: existing.command, values: existing.values || {} } : null);
  search.addEventListener("input", () => {
    const previous = select.value;
    buildOptions(search.value);
    if (previous && state.byId.has(previous) && Array.from(select.options).some((option) => option.value === previous)) select.value = previous;
  });
  select.addEventListener("change", () => renderFields(null));
  formRoot.addEventListener("click", onFormClick);
  formRoot.addEventListener("input", onFormInput);
  $("#confirm-step", body).addEventListener("click", () => {
    const command = currentCommand;
    const commandFormRoot = formRoot.querySelector(".command-form");
    const collected = collectValues(command, commandFormRoot || formRoot);
    if (collected.error) return toast(collected.error, "err");
    const retriesText = $("#step-retries", body).value.trim();
    const retries = retriesText === "" ? 0 : Number(retriesText);
    if (!Number.isInteger(retries) || retries < 0 || retries > 5) return toast("Retries must be an integer from 0 to 5", "err");
    const timeout = parseOptionalTimeout($("#step-timeout", body).value);
    if (timeout.error) return toast(timeout.error, "err");
    const step = {
      command: command.id,
      values: collected.values,
      label: $("#step-label", body).value.trim() || command.id,
      retries,
      timeout: timeout.value,
    };
    if (existing && editIndex !== null && editIndex !== undefined) pipeline.steps[editIndex] = step;
    else pipeline.steps.push(step);
    closeModal();
    renderPipelines();
  });
}

async function openAddToPipeline(commandId, values) {
  try {
    const data = await api("/api/pipelines");
    state.pipelines = data.pipelines || [];
  } catch (error) {
    return toast(error.message, "err");
  }
  const targets = state.pipelines.filter((item) => item.id !== "draft");
  if (!targets.length) return openAddToNewPipeline(commandId, values);
  const body = openModal("Add command to pipeline", `
    <div class="field"><label class="field-label" for="target-pipeline"><span class="label-main">Pipeline</span></label><select id="target-pipeline">${targets.map((item) => `<option value="${esc(item.id)}">${esc(item.name)}</option>`).join("")}</select></div>
    <p class="faint" style="margin-bottom:0">The command is appended with the values currently in the form.</p>
    <div class="modal-actions"><button class="btn" type="button" data-close>Cancel</button><button class="btn btn-primary" type="button" id="append-step">${icon("plus")} Add step</button></div>`);
  $("#append-step", body).addEventListener("click", async () => {
    const pipelineId = $("#target-pipeline", body).value;
    const pipeline = targets.find((item) => item.id === pipelineId);
    if (!pipeline) return;
    pipeline.steps.push({ command: commandId, values, label: commandId, retries: 0, timeout: null });
    try {
      await api(`/api/pipelines/${encodeURIComponent(pipeline.id)}`, {
        method: "PUT",
        body: JSON.stringify({
          name: pipeline.name,
          description: pipeline.description || "",
          stop_on_error: pipeline.stop_on_error !== false,
          timeout: pipeline.timeout ?? null,
          steps: pipeline.steps,
        }),
      });
      closeModal();
      toast("Step added", "ok");
      await loadPipelines();
    } catch (error) {
      pipeline.steps.pop();
      toast(error.message, "err");
    }
  });
}

function openAddToNewPipeline(commandId, values) {
  const body = openModal("Create pipeline with this command", `
    <div class="field"><label class="field-label" for="new-pipeline-name"><span class="label-main">Name</span></label><input id="new-pipeline-name" type="text" value="New pipeline"></div>
    <div class="modal-actions"><button class="btn" type="button" data-close>Cancel</button><button class="btn btn-primary" type="button" id="create-with-step">${icon("plus")} Create</button></div>`);
  $("#create-with-step", body).addEventListener("click", async () => {
    const name = $("#new-pipeline-name", body).value.trim();
    if (!name) return toast("Name is required", "err");
    try {
      const created = await api("/api/pipelines", {
        method: "POST",
        body: JSON.stringify({
          name,
          description: "",
          stop_on_error: true,
          timeout: null,
          steps: [{ command: commandId, values, label: commandId, retries: 0, timeout: null }],
        }),
      });
      closeModal();
      toast("Pipeline created", "ok");
      await loadPipelines();
      state.selectedPipelineId = created.id;
      navigate("#pipelines");
    } catch (error) {
      toast(error.message, "err");
    }
  });
}

async function loadReports() {
  const data = await api("/api/reports");
  state.reports = data.reports || [];
}

function renderReports() {
  setTitle("Reports");
  const reports = state.reports || [];
  $("#view").innerHTML = `
    <div class="page-head">
      <div><h1>Reports</h1><p>Reports generated from any command that supports formatted output: HTML, CSV, JSON or Markdown, stored atomically and available for preview and download.</p></div>
      <div class="page-actions"><button class="btn btn-primary" id="reports-generate">${icon("report")} Generate report</button><button class="btn" id="reports-refresh">${icon("refresh")} Refresh</button></div>
    </div>
    ${reports.length
      ? `<div class="report-list" id="report-list">${reports.map((report) => `<article class="report-card" data-report="${esc(report.id)}">
          <div class="report-card-head"><div><h3>${esc(report.title)}</h3><small class="mono">${esc(report.command)} · ${fmtDate(report.created)}</small></div>${badge("accent", report.format)}</div>
          <div class="faint" style="font-size:11px">${fmtBytes(report.size)} · ${fmtMs(report.duration_ms)}</div>
          <div class="report-actions"><button class="btn btn-sm" type="button" data-preview-report="${esc(report.id)}">${icon("eye")} Preview</button><a class="btn btn-sm" href="/api/reports/${encodeURIComponent(report.id)}/download" download>${icon("download")} Download</a><button class="btn btn-sm btn-danger" type="button" data-delete-report="${esc(report.id)}">${icon("trash")} Delete</button></div>
        </article>`).join("")}</div>`
      : `<div class="card"><div class="empty">${icon("report")}<p>No reports generated yet.</p><button class="btn btn-primary" id="reports-empty-generate">${icon("plus")} Generate the first report</button></div></div>`}`;
  $("#reports-generate")?.addEventListener("click", () => openReportModal());
  $("#reports-empty-generate")?.addEventListener("click", () => openReportModal());
  $("#reports-refresh")?.addEventListener("click", async () => {
    try {
      await loadReports();
      renderReports();
    } catch (error) {
      toast(error.message, "err");
    }
  });
  $("#report-list")?.addEventListener("click", async (event) => {
    const preview = event.target.closest("[data-preview-report]");
    if (preview) {
      previewReport(preview.dataset.previewReport);
      return;
    }
    const remove = event.target.closest("[data-delete-report]");
    if (remove) await deleteReport(remove.dataset.deleteReport);
  });
}

async function previewReport(reportId) {
  const report = (state.reports || []).find((item) => item.id === reportId);
  if (!report) return toast("Report not found", "err");
  const url = `/api/reports/${encodeURIComponent(reportId)}/download?inline=1`;
  if (report.format === "html" || report.format === "html_table") {
    openModal(report.title, `<div class="report-frame-wrap"><iframe class="report-frame" sandbox title="${esc(report.title)}" src="${url}"></iframe></div><div class="modal-actions"><span class="faint" style="margin-right:auto">${esc(report.command)} · ${esc(report.format)}</span><a class="btn" href="/api/reports/${encodeURIComponent(reportId)}/download" download>${icon("download")} Download</a></div>`, { wide: true });
    return;
  }
  try {
    const response = await fetch(url, { credentials: "same-origin" });
    const text = await response.text();
    if (!response.ok) throw new Error(text || `HTTP ${response.status}`);
    openModal(report.title, `<div class="output-block"><pre>${esc(text)}</pre></div><div class="modal-actions"><span class="faint" style="margin-right:auto">${esc(report.command)} · ${esc(report.format)}</span><a class="btn" href="/api/reports/${encodeURIComponent(reportId)}/download" download>${icon("download")} Download</a></div>`, { wide: true });
  } catch (error) {
    toast(error.message, "err");
  }
}

async function deleteReport(reportId) {
  const report = (state.reports || []).find((item) => item.id === reportId);
  if (!report) return;
  if (!confirmDestructive(`Delete report “${report.title}”?`)) return;
  try {
    await api(`/api/reports/${encodeURIComponent(reportId)}`, { method: "DELETE" });
    await loadReports();
    toast("Report deleted", "ok");
    renderReports();
    loadOverview().catch(() => {});
  } catch (error) {
    toast(error.message, "err");
  }
}

function openReportModal(preset = {}) {
  const candidates = state.commands.filter((command) => command.supports_reports && Array.isArray(command.report_formats) && command.report_formats.length);
  if (!candidates.length) return toast("No report-capable commands are available", "err");
  let presetCommand = candidates.find((command) => command.id === preset.commandId);
  const defaultCommand = presetCommand || candidates[0];
  const body = openModal("Generate report", `
    <div class="form-grid">
      <div class="field"><label class="field-label" for="report-command"><span class="label-main">Command</span></label><select id="report-command">${candidates.map((command) => `<option value="${esc(command.id)}">${esc(command.id)}</option>`).join("")}</select></div>
      <div class="field"><label class="field-label" for="report-format"><span class="label-main">Format</span></label><select id="report-format"></select></div>
      <div class="field"><label class="field-label" for="report-title"><span class="label-main">Title</span><span class="type-tag">optional</span></label><input id="report-title" type="text" placeholder="e.g. DNS health report"></div>
    </div>
    <div id="report-form" style="margin-top:12px"></div>
    <div class="modal-actions"><button class="btn" type="button" data-close>Cancel</button><button class="btn btn-primary" type="button" id="generate-report-submit">${icon("report")} Generate report</button></div>`, { wide: true });
  const commandSelect = $("#report-command", body);
  const formatSelect = $("#report-format", body);
  const formRoot = $("#report-form", body);
  let currentCommand = defaultCommand;
  let presetValues = presetCommand ? preset.values || {} : null;
  const updateFormats = (preferred) => {
    const formats = currentCommand.report_formats || [];
    formatSelect.innerHTML = formats.map((fmt) => `<option value="${esc(fmt)}">${esc(fmt)}</option>`).join("");
    const desired = preferred || state.preferences?.default_report_format || "html";
    if (formats.includes(desired)) formatSelect.value = desired;
  };
  const renderFields = () => {
    const defaults = presetValues && presetCommand && presetCommand.id === currentCommand.id ? { ...defaultValues(currentCommand), ...presetValues } : defaultValues(currentCommand);
    formRoot.innerHTML = `<div class="command-form" data-command="${esc(currentCommand.id)}">${commandFormFields(currentCommand, defaults, "report-")}</div>`;
  };
  commandSelect.value = defaultCommand.id;
  updateFormats(preset.format || state.preferences?.default_report_format || "html");
  renderFields();
  formRoot.addEventListener("click", onFormClick);
  formRoot.addEventListener("input", onFormInput);
  commandSelect.addEventListener("change", () => {
    currentCommand = state.byId.get(commandSelect.value);
    presetValues = null;
    presetCommand = null;
    updateFormats(state.preferences?.default_report_format || "html");
    renderFields();
  });
  $("#generate-report-submit", body).addEventListener("click", async (event) => {
    const commandFormRoot = formRoot.querySelector(".command-form");
    const collected = collectValues(currentCommand, commandFormRoot || formRoot);
    if (collected.error) return toast(collected.error, "err");
    const fmt = formatSelect.value;
    if (!fmt) return toast("Choose a report format", "err");
    const button = event.currentTarget;
    const original = button.innerHTML;
    button.disabled = true;
    button.innerHTML = '<span class="spinner"></span> Generating…';
    try {
      await api("/api/reports", {
        method: "POST",
        body: JSON.stringify({
          command: currentCommand.id,
          values: collected.values,
          format: fmt,
          title: $("#report-title", body).value.trim(),
        }),
      });
      closeModal();
      toast("Report generated", "ok");
      await loadReports();
      if (state.view === "reports") renderReports();
      else navigate("#reports");
      loadOverview().catch(() => {});
    } catch (error) {
      toast(error.message, "err");
    } finally {
      button.disabled = false;
      button.innerHTML = original;
    }
  });
}
