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

function pipelineStages(pipeline) {
  const stages = Array.isArray(pipeline.stages)
    ? pipeline.stages.filter((stage) => stage && typeof stage.name === "string" && stage.name)
    : [];
  const result = stages.map((stage) => ({ name: stage.name, description: stage.description || "" }));
  const seen = new Set(result.map((stage) => stage.name));
  for (const step of pipeline.steps || []) {
    const name = step.stage || "main";
    if (!seen.has(name)) {
      result.push({ name, description: "" });
      seen.add(name);
    }
  }
  if (!result.length) result.push({ name: "main", description: "" });
  return result;
}

function ensurePipelineStages(pipeline) {
  const stages = pipelineStages(pipeline);
  pipeline.stages = stages;
  return stages;
}

function pipelineStepGroups(pipeline) {
  const stages = pipelineStages(pipeline);
  const groups = new Map(stages.map((stage) => [stage.name, []]));
  (pipeline.steps || []).forEach((step, index) => {
    const name = step.stage || "main";
    if (!groups.has(name)) groups.set(name, []);
    groups.get(name).push({ step, index });
  });
  return stages.map((stage) => ({ stage, items: groups.get(stage.name) || [] }));
}

function regroupPipelineSteps(pipeline) {
  const groups = pipelineStepGroups(pipeline);
  pipeline.steps = groups.flatMap((group) => group.items.map((item) => ({ ...item.step, stage: group.stage.name })));
}

function editablePipelinePayload(pipeline, overrides = {}) {
  return {
    version: 1,
    name: pipeline.name,
    description: pipeline.description || "",
    stop_on_error: pipeline.stop_on_error !== false,
    timeout: pipeline.timeout ?? null,
    inputs: pipeline.inputs || {},
    variables: pipeline.variables || {},
    stages: pipelineStages(pipeline).map((stage) => ({ name: stage.name, description: stage.description || "" })),
    steps: JSON.parse(JSON.stringify(pipeline.steps || [])),
    ...overrides,
  };
}

function pipelineListItem(pipeline) {
  const active = pipeline.id === state.selectedPipelineId ? "active" : "";
  const stages = pipelineStages(pipeline);
  const steps = (pipeline.steps || []).length;
  return `<button class="pipeline-item ${active}" data-pipeline="${esc(pipeline.id)}"><span class="pipeline-item-top">${icon("pipeline")}<strong>${esc(pipeline.name)}</strong></span><small>${stages.length} stage${stages.length === 1 ? "" : "s"} · ${steps} step${steps === 1 ? "" : "s"} · ${fmtDate(pipeline.updated)}</small></button>`;
}

function pipelineEmpty() {
  return `<div class="empty pipeline-empty">${icon("pipeline")}<p>Select a pipeline or create / import a new one.</p></div>`;
}

function statusTone(status) {
  if (["passed", "ok", "success"].includes(status)) return "ok";
  if (["failed", "error"].includes(status)) return "err";
  if (status === "skipped") return "muted";
  if (status === "pending") return "info";
  return "muted";
}

function statusIconName(status) {
  if (["passed", "ok", "success"].includes(status)) return "check-circle";
  if (["failed", "error"].includes(status)) return "x-circle";
  if (status === "skipped") return "skip";
  return "clock";
}

function statusIcon(status) {
  return icon(statusIconName(status));
}

function pipelineStatusBadge(status) {
  return `<span class="badge ${statusTone(status)} pipeline-status-badge">${statusIcon(status)} ${esc(status)}</span>`;
}

function pipelineTimeoutHint(timeout) {
  return timeout ? `${timeout}s timeout` : "";
}

function stepRow(step, index, indexInStage, totalInStage) {
  const summary = Object.keys(step.values || {}).length ? JSON.stringify(step.values) : "no arguments";
  const extras = [];
  if (step.retries) extras.push(`${step.retries} retries`);
  if (step.timeout) extras.push(`${step.timeout}s timeout`);
  const chips = [];
  if (step.condition) chips.push(`<span class="run-chip" title="${esc(step.condition)}">${icon("filter")} condition</span>`);
  if (step.matrix && Object.keys(step.matrix).length) chips.push(`<span class="run-chip" title="${esc(JSON.stringify(step.matrix))}">${icon("layers")} matrix ×${matrixCombinationCount(step.matrix)}</span>`);
  if (step.continue_on_error) chips.push(`<span class="run-chip">${icon("arrow-right")} continue</span>`);
  if ((step.artifacts || []).length) chips.push(`<span class="run-chip">${icon("package")} ${(step.artifacts || []).length}</span>`);
  const label = step.label || step.command;
  return `<div class="step-row" data-step="${index}">
    <span class="step-index">${indexInStage + 1}</span>
    <div class="step-main">
      <div class="step-title-line"><strong>${esc(label)}</strong>${step.id ? `<span class="step-id mono">${esc(step.id)}</span>` : ""}${chips.join("")}</div>
      <small class="mono">${esc(step.command)} · ${esc(summary.slice(0, 120))}${extras.length ? ` · ${esc(extras.join(" · "))}` : ""}</small>
    </div>
    <div class="step-actions">
      <button class="icon-btn" type="button" data-edit-step title="Edit step">${icon("edit")}</button>
      <button class="icon-btn" type="button" data-move-step="up" ${indexInStage === 0 ? "disabled" : ""} title="Move up">${icon("up")}</button>
      <button class="icon-btn" type="button" data-move-step="down" ${indexInStage === totalInStage - 1 ? "disabled" : ""} title="Move down">${icon("down")}</button>
      <button class="icon-btn" type="button" data-remove-step title="Remove step">${icon("trash")}</button>
    </div>
  </div>`;
}

function stageEditor(group, stageIndex, totalStages) {
  const stage = group.stage;
  const steps = group.items;
  return `<section class="stage-card" data-stage-index="${stageIndex}">
    <div class="stage-card-head">
      <div class="stage-title">${icon("layers")}<div><strong>${esc(stage.name)}</strong><small>${esc(stage.description || `${steps.length} step${steps.length === 1 ? "" : "s"}`)}</small></div></div>
      <div class="stage-actions">
        <button class="btn btn-sm" type="button" data-add-stage-step="${stageIndex}">${icon("plus")} <span>Step</span></button>
        <button class="icon-btn" type="button" data-edit-stage title="Edit stage">${icon("edit")}</button>
        <button class="icon-btn" type="button" data-move-stage="up" ${stageIndex === 0 ? "disabled" : ""} title="Move stage up">${icon("up")}</button>
        <button class="icon-btn" type="button" data-move-stage="down" ${stageIndex === totalStages - 1 ? "disabled" : ""} title="Move stage down">${icon("down")}</button>
        <button class="icon-btn" type="button" data-remove-stage title="Remove stage">${icon("trash")}</button>
      </div>
    </div>
    <div class="stage-steps">${steps.length ? steps.map((item, position) => stepRow(item.step, item.index, position, steps.length)).join("") : `<div class="empty stage-empty">No steps in this stage yet. ${icon("plus")}</div>`}</div>
  </section>`;
}

function pipelineRunsHtml(pipelineId) {
  if (!pipelineId || pipelineId === "draft") return `<div class="empty small-empty">Save the pipeline to record run history.</div>`;
  const runs = state.pipelineRuns || [];
  if (!runs.length) return `<div class="empty small-empty">No runs recorded yet. Run the pipeline to see CI/CD stages, logs and artifacts.</div>`;
  return `<div class="run-history">${runs.map((run) => {
    const id = run.run_id || run.id || "";
    const status = run.status || (run.ok ? "passed" : "failed");
    return `<button class="run-history-item" type="button" data-view-run="${esc(id)}">
      <span class="run-status-icon ${esc(status)}">${statusIcon(status)}</span>
      <span class="run-history-main"><strong>${esc(status)}</strong><small>${esc(fmtDateLong(run.started_at || run.finished_at))} · ${fmtMs(run.duration_ms)}</small></span>
      <span class="run-history-meta">${run.steps || 0} steps${run.artifacts ? ` · ${run.artifacts} artifacts` : ""}</span>
    </button>`;
  }).join("")}</div>`;
}

function pipelineEditor(pipeline) {
  const isDraft = pipeline.id === "draft";
  const stages = pipelineStages(pipeline);
  const groups = pipelineStepGroups(pipeline);
  const exportAction = isDraft
    ? `<button class="btn btn-sm" type="button" disabled title="Save first">${icon("download")} <span>Export</span></button>`
    : `<a class="btn btn-sm" href="/api/pipelines/${encodeURIComponent(pipeline.id)}/export?format=yaml" download title="Download portable YAML configuration">${icon("download")} <span>Export</span></a>`;
  const resultHtml = state.pipelineResult && state.pipelineResultPipelineId === pipeline.id ? pipelineResultHtml(state.pipelineResult) : "";
  const runsHtml = pipelineRunsHtml(isDraft ? "draft" : pipeline.id);
  return `
    <div class="card-head pipeline-editor-head">
      <h2>${icon("pipeline")} <span>${esc(pipeline.name)}</span></h2>
      <div class="page-actions pipeline-editor-actions">
        <button class="btn btn-primary btn-sm" id="save-pipeline">${icon("save")} <span>Save</span></button>
        <button class="btn btn-sm" id="run-pipeline" ${isDraft ? 'disabled title="Save first"' : ""}>${icon("play")} <span>Run</span></button>
        <button class="btn btn-sm" id="pipeline-versions" ${isDraft ? 'disabled title="Save first"' : ""}>${icon("history")} <span>${esc(t("pipelines.versions"))}</span></button>
        ${exportAction}
        <button class="btn btn-sm" id="clone-pipeline" ${isDraft ? 'disabled title="Save first"' : ""}>${icon("copy")} <span>Clone</span></button>
        <button class="btn btn-sm btn-danger" id="delete-pipeline">${icon("trash")} <span>Delete</span></button>
      </div>
    </div>
    <div class="card-body">
      <div class="form-grid">
        <div class="field"><label class="field-label" for="pipeline-name"><span class="label-main">Name</span></label><input id="pipeline-name" type="text" value="${esc(pipeline.name)}"></div>
        <div class="field"><label class="field-label" for="pipeline-description"><span class="label-main">Description</span></label><input id="pipeline-description" type="text" value="${esc(pipeline.description || "")}"></div>
        <div class="field"><label class="field-label" for="pipeline-timeout"><span class="label-main">Default timeout (s)</span><span class="type-tag">optional</span></label><input id="pipeline-timeout" type="number" min="1" max="600" step="any" value="${esc(pipeline.timeout ?? "")}" placeholder="inherit request timeout"></div>
        <div class="field"><div class="field-label"><span class="label-main">Failure behavior</span></div><label class="checkbox"><input id="pipeline-stop" type="checkbox" ${pipeline.stop_on_error !== false ? "checked" : ""}> Stop on error</label></div>
      </div>
      <details class="pipeline-advanced">
        <summary>${icon("settings")} Inputs &amp; variables</summary>
        <div class="pipeline-advanced-body">
          <div class="field"><label class="field-label" for="pipeline-inputs"><span class="label-main">Inputs (JSON)</span><span class="type-tag">available as {{inputs.name}}</span></label><textarea id="pipeline-inputs" rows="4" spellcheck="false">${esc(JSON.stringify(pipeline.inputs || {}, null, 2))}</textarea></div>
          <div class="field"><label class="field-label" for="pipeline-variables"><span class="label-main">Variables (JSON)</span><span class="type-tag">available as {{variables.name}}</span></label><textarea id="pipeline-variables" rows="4" spellcheck="false">${esc(JSON.stringify(pipeline.variables || {}, null, 2))}</textarea></div>
        </div>
      </details>
      <div class="pipeline-stages-head">
        <h3>${icon("layers")} Stages <span class="faint">${stages.length}</span></h3>
        <button class="btn btn-sm" id="add-stage">${icon("plus")} <span>Add stage</span></button>
      </div>
      <div id="pipeline-stages" class="pipeline-stages">${groups.map((group, index) => stageEditor(group, index, groups.length)).join("")}</div>
      <div class="template-hint" style="margin-top:11px">Data passing: use <code>{{inputs.name}}</code>, <code>{{variables.name}}</code>, <code>{{steps.0.data.0.hostname}}</code> or named results like <code>{{steps.idn.stdout}}</code>. Conditions are safe expressions: <code>{{steps.idn.ok}} == true</code>, <code>{{steps.idn.data.0.name}} contains 'example'</code>, <code>and</code>, <code>or</code>, <code>not</code>. Artifacts capture content after the step runs.</div>
      <section class="pipeline-runs-panel">
        <div class="pipeline-runs-head"><h3>${icon("history")} Recent runs</h3><span class="faint">newest first</span></div>
        <div id="pipeline-runs">${runsHtml}</div>
      </section>
      <div id="pipeline-result" class="result-root" style="margin-top:14px">${resultHtml}</div>
    </div>`;
}

function renderPipelines() {
  setTitle("Pipelines");
  const selected = selectedPipeline();
  $("#view").innerHTML = `
    <div class="page-head">
      <div><h1>Pipelines</h1><p>CI/CD-style command pipelines with stages, status icons, conditions, data passing, logs, artifacts and portable YAML/JSON configurations.</p></div>
      <div class="page-actions">
        <button class="btn" id="template-pipeline">${icon("wand")} <span>${esc(t("pipelines.templates"))}</span></button>
        <button class="btn" id="import-pipeline">${icon("upload")} <span>Import</span></button>
        <button class="btn btn-primary" id="new-pipeline">${icon("plus")} <span>New pipeline</span></button>
      </div>
    </div>
    <div class="pipelines">
      <aside class="card"><div class="card-head"><h2>${icon("pipeline")} Saved</h2><span class="faint">${state.pipelines.length}</span></div><div class="pipeline-list" id="pipeline-list">${state.pipelines.length ? state.pipelines.map(pipelineListItem).join("") : '<div class="empty">No pipelines yet. Create or import one.</div>'}</div></aside>
      <section class="card" id="pipeline-editor">${selected ? pipelineEditor(selected) : pipelineEmpty()}</section>
    </div>`;
  $("#new-pipeline")?.addEventListener("click", newPipeline);
  $("#template-pipeline")?.addEventListener("click", openPipelineTemplatesModal);
  $("#import-pipeline")?.addEventListener("click", openImportPipelineModal);
  $("#pipeline-list")?.addEventListener("click", (event) => {
    const item = event.target.closest("[data-pipeline]");
    if (!item) return;
    state.selectedPipelineId = item.dataset.pipeline;
    state.pipelineResult = null;
    state.pipelineResultPipelineId = null;
    state.pipelineRuns = [];
    renderPipelines();
  });
  if (!selected) return;
  $("#save-pipeline")?.addEventListener("click", savePipeline);
  $("#run-pipeline")?.addEventListener("click", runPipeline);
  $("#pipeline-versions")?.addEventListener("click", () => openPipelineVersionsModal(selected));
  $("#clone-pipeline")?.addEventListener("click", clonePipeline);
  $("#delete-pipeline")?.addEventListener("click", deleteSelectedPipeline);
  $("#add-stage")?.addEventListener("click", () => openStageModal(selected, null));
  $("#pipeline-editor")?.addEventListener("click", onPipelineEditorClick);
  const resultRoot = $("#pipeline-result");
  if (resultRoot && state.pipelineResult && state.pipelineResultPipelineId === selected.id) {
    bindPipelineResult(resultRoot, state.pipelineResult);
  }
  $("#pipeline-runs")?.addEventListener("click", onPipelineRunsClick);
  if (selected.id !== "draft") refreshPipelineRuns(selected.id).catch(() => {});
}

function moveStepWithinStage(pipeline, stepIndex, direction) {
  const stageName = pipeline.steps[stepIndex]?.stage || "main";
  const groups = pipelineStepGroups(pipeline);
  const group = groups.find((item) => item.stage.name === stageName);
  if (!group) return;
  const position = group.items.findIndex((item) => item.index === stepIndex);
  const target = position + direction;
  if (position < 0 || target < 0 || target >= group.items.length) return;
  [group.items[position], group.items[target]] = [group.items[target], group.items[position]];
  pipeline.steps = groups.flatMap((item) => item.items.map((entry) => ({ ...entry.step, stage: item.stage.name })));
}

function onPipelineEditorClick(event) {
  const pipeline = selectedPipeline();
  if (!pipeline) return;
  const addStep = event.target.closest("[data-add-stage-step]");
  if (addStep) {
    const stageIndex = Number(addStep.dataset.addStageStep);
    const stage = pipelineStages(pipeline)[stageIndex];
    if (stage) openStepModal(pipeline, null, stage.name);
    return;
  }
  const editStage = event.target.closest("[data-edit-stage]");
  const removeStage = event.target.closest("[data-remove-stage]");
  const moveStage = event.target.closest("[data-move-stage]");
  const stageCard = event.target.closest("[data-stage-index]");
  if (editStage || removeStage || moveStage) {
    if (!stageCard) return;
    const stageIndex = Number(stageCard.dataset.stageIndex);
    if (editStage) {
      openStageModal(pipeline, stageIndex);
      return;
    }
    if (moveStage) {
      const direction = moveStage.dataset.moveStage === "up" ? -1 : 1;
      const stages = pipelineStages(pipeline);
      const target = stageIndex + direction;
      if (target < 0 || target >= stages.length) return;
      [stages[stageIndex], stages[target]] = [stages[target], stages[stageIndex]];
      pipeline.stages = stages;
      regroupPipelineSteps(pipeline);
      renderPipelines();
      return;
    }
    if (removeStage) {
      const groups = pipelineStepGroups(pipeline);
      const group = groups[stageIndex];
      if (!group) return;
      if (groups.length <= 1) return toast("A pipeline needs at least one stage", "err");
      if (group.items.length && !confirmDestructive(`Delete stage “${group.stage.name}” and its ${group.items.length} step(s)?`)) return;
      pipeline.stages = groups.map((item) => item.stage).filter((_stage, index) => index !== stageIndex);
      pipeline.steps = pipeline.steps.filter((step) => (step.stage || "main") !== group.stage.name);
      regroupPipelineSteps(pipeline);
      renderPipelines();
      return;
    }
  }
  const editStep = event.target.closest("[data-edit-step]");
  const removeStep = event.target.closest("[data-remove-step]");
  const moveStep = event.target.closest("[data-move-step]");
  const row = event.target.closest("[data-step]");
  if (!row) return;
  const index = Number(row.dataset.step);
  if (editStep) {
    openStepModal(pipeline, index);
  } else if (removeStep) {
    pipeline.steps.splice(index, 1);
    regroupPipelineSteps(pipeline);
    renderPipelines();
  } else if (moveStep) {
    moveStepWithinStage(pipeline, index, moveStep.dataset.moveStep === "up" ? -1 : 1);
    renderPipelines();
  }
}

function newPipeline() {
  state.pipelines = state.pipelines.filter((item) => item.id !== "draft");
  const draft = {
    id: "draft",
    name: "New pipeline",
    description: "",
    stop_on_error: true,
    timeout: null,
    inputs: {},
    variables: {},
    stages: [{ name: "main", description: "" }],
    steps: [],
    updated: new Date().toISOString(),
  };
  state.pipelines.unshift(draft);
  state.selectedPipelineId = "draft";
  state.pipelineResult = null;
  state.pipelineResultPipelineId = null;
  state.pipelineRuns = [];
  renderPipelines();
}

function parseOptionalTimeout(rawValue) {
  const text = String(rawValue || "").trim();
  if (!text) return { value: null };
  const number = Number(text);
  if (!Number.isFinite(number) || number <= 0 || number > 600) return { error: "Timeout must be a number from 0 to 600 seconds" };
  return { value: number };
}

function parseJsonObjectField(rawValue, label) {
  const text = String(rawValue || "").trim();
  if (!text) return { value: {} };
  try {
    const parsed = JSON.parse(text);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return { error: `${label} must be a JSON object` };
    return { value: parsed };
  } catch (error) {
    return { error: `${label} must be valid JSON: ${error.message}` };
  }
}

async function savePipeline() {
  const pipeline = selectedPipeline();
  if (!pipeline) return;
  const name = $("#pipeline-name").value.trim();
  if (!name) return toast("Pipeline name is required", "err");
  if (!pipeline.steps.length) return toast("Add at least one step", "err");
  const timeout = parseOptionalTimeout($("#pipeline-timeout").value);
  if (timeout.error) return toast(timeout.error, "err");
  const inputs = parseJsonObjectField($("#pipeline-inputs")?.value, "Inputs");
  if (inputs.error) return toast(inputs.error, "err");
  const variables = parseJsonObjectField($("#pipeline-variables")?.value, "Variables");
  if (variables.error) return toast(variables.error, "err");
  regroupPipelineSteps(pipeline);
  pipeline.stages = pipelineStages(pipeline);
  pipeline.inputs = inputs.value;
  pipeline.variables = variables.value;
  const payload = editablePipelinePayload(pipeline, {
    name,
    description: $("#pipeline-description").value.trim(),
    stop_on_error: $("#pipeline-stop").checked,
    timeout: timeout.value,
  });
  try {
    let saved;
    if (pipeline.id && pipeline.id !== "draft") saved = await api(`/api/pipelines/${encodeURIComponent(pipeline.id)}`, { method: "PUT", body: JSON.stringify(payload) });
    else saved = await api("/api/pipelines", { method: "POST", body: JSON.stringify(payload) });
    await loadPipelines();
    state.selectedPipelineId = saved.id;
    state.pipelineResult = null;
    state.pipelineResultPipelineId = null;
    toast("Pipeline saved", "ok");
    renderPipelines();
  } catch (error) {
    toast(error.message, "err");
  }
}

function normalizeRunLogs(result) {
  if (Array.isArray(result.logs) && result.logs.length) return result.logs;
  const logs = [];
  (result.steps || []).forEach((step, index) => {
    const stepResult = step.result || {};
    const stage = step.stage || "main";
    const stepId = step.id || `step_${index + 1}`;
    if (stepResult.stdout) logs.push({ stage, step_id: stepId, level: "info", stream: "stdout", text: stepResult.stdout });
    if (stepResult.stderr) logs.push({ stage, step_id: stepId, level: stepResult.ok ? "warning" : "error", stream: "stderr", text: stepResult.stderr });
    const status = step.status || (stepResult.ok ? "passed" : "failed");
    logs.push({ stage, step_id: stepId, level: status === "failed" ? "error" : "info", stream: "system", message: `${step.label || step.command || stepId} ${status}${stepResult.error ? `: ${stepResult.error}` : ""}` });
  });
  return logs;
}

function logEntryHtml(entry) {
  const prefix = [entry.stage, entry.step_id].filter(Boolean).join(" / ");
  const body = entry.message !== undefined && entry.message !== null ? entry.message : entry.text || "";
  const meta = `${prefix || "pipeline"}${entry.stream ? ` · ${entry.stream}` : ""}`;
  return `<div class="pipeline-log-line ${esc(entry.level || "info")}"><span class="log-meta">${esc(meta)}</span><pre>${esc(body)}</pre></div>`;
}

function pipelineStageSummariesFromSteps(steps) {
  const order = [];
  const summaries = new Map();
  for (const step of steps || []) {
    const name = step.stage || "main";
    if (!summaries.has(name)) {
      order.push(name);
      summaries.set(name, { name, status: "passed", steps: 0, duration_ms: 0 });
    }
    const summary = summaries.get(name);
    summary.steps += 1;
    summary.duration_ms += Number(step.result?.duration_ms || 0);
    const status = step.status || (step.skipped ? "skipped" : step.result?.ok ? "passed" : "failed");
    if (status === "failed") summary.status = "failed";
    else if (status === "skipped" && summary.status === "passed") summary.status = "skipped";
  }
  return order.map((name) => summaries.get(name));
}

function matrixCombinationCount(matrix) {
  const sizes = Object.values(matrix || {}).map((values) => (Array.isArray(values) ? values.length : 0));
  if (!sizes.length || sizes.some((size) => size === 0)) return 0;
  return sizes.reduce((total, size) => total * size, 1);
}

function pipelineTrackHtml(stages) {
  if (!stages.length) return "";
  return `<div class="pipeline-track">${stages.map((stage, index) => `<span class="track-link ${index ? "" : "first"}"></span><div class="track-stage ${esc(stage.status || "pending")}"><span class="track-icon">${statusIcon(stage.status || "pending")}</span><div><strong>${esc(stage.name)}</strong><small>${stage.steps || 0} step${stage.steps === 1 ? "" : "s"}${stage.duration_ms !== undefined && stage.status !== "pending" ? ` · ${fmtMs(stage.duration_ms)}` : ""}</small></div></div>`).join("")}</div>`;
}

function pipelineStepResultHtml(step) {
  const result = step.result || {};
  const status = step.status || (step.skipped ? "skipped" : result.ok ? "passed" : "failed");
  const badges = [];
  if (step.attempts > 1) badges.push(badge("warn", `${step.attempts} attempts`));
  if (step.timeout) badges.push(badge("muted", `${step.timeout}s`));
  if (step.skipped) badges.push(badge("muted", "skipped"));
  if (step.condition) badges.push(`<span class="run-chip" title="${esc(step.condition)}">${icon("filter")} ${esc(step.condition)}</span>`);
  const artifacts = Array.isArray(step.artifacts) ? step.artifacts : [];
  const data = result.data !== null && result.data !== undefined ? `<details class="json-view"><summary>Structured output</summary><div class="output-block"><pre>${esc(JSON.stringify(result.data, null, 2))}</pre></div></details>` : "";
  const error = result.error ? `<div class="run-error">${icon("alert")} ${esc(result.error)}</div>` : "";
  const stdout = result.stdout ? `<div class="run-stream"><span class="run-stream-label">stdout</span><pre>${esc(result.stdout)}</pre></div>` : "";
  const stderr = result.stderr ? `<div class="run-stream stderr"><span class="run-stream-label">stderr</span><pre>${esc(result.stderr)}</pre></div>` : "";
  const artifactChips = artifacts.length ? `<div class="run-artifact-chips">${artifacts.map((artifact) => `<span class="run-chip">${icon("package")} ${esc(artifact.name)}</span>`).join("")}</div>` : "";
  return `<details class="run-step ${esc(status)}" ${status === "failed" ? "open" : ""}>
    <summary>
      <span class="run-status-icon ${esc(status)}">${statusIcon(status)}</span>
      <span class="run-step-title"><strong>${esc(step.label || step.id || step.command || "step")}</strong><small class="mono">${esc(step.id || "")} · ${esc(step.command || "")}</small></span>
      <span class="run-step-badges">${badges.join("")}<span class="faint">${fmtMs(result.duration_ms)}</span></span>
    </summary>
    <div class="run-step-body">${error}${stdout}${stderr}${data}${artifactChips}</div>
  </details>`;
}

function pipelineRunStagesHtml(result, steps, stages) {
  const order = (stages || []).map((stage) => stage.name);
  for (const step of steps) {
    const name = step.stage || "main";
    if (!order.includes(name)) order.push(name);
  }
  return order.map((name) => {
    const items = steps.filter((step) => (step.stage || "main") === name);
    if (!items.length) return "";
    const summary = (stages || []).find((stage) => stage.name === name);
    return `<section class="run-stage"><div class="run-stage-head"><span class="run-status-icon ${esc(summary?.status || "passed")}">${statusIcon(summary?.status || "passed")}</span><strong>${esc(name)}</strong><span class="faint">${items.length} step${items.length === 1 ? "" : "s"}</span></div>${items.map(pipelineStepResultHtml).join("")}</section>`;
  }).join("");
}

function pipelineArtifactsHtml(runId, artifacts) {
  if (!artifacts.length) return "";
  return `<section class="pipeline-artifacts-panel"><div class="pipeline-artifacts-head"><h3>${icon("package")} Artifacts <span class="faint">${artifacts.length}</span></h3></div><div class="artifact-grid">${artifacts.map((artifact) => {
    const name = artifact.name || "";
    const actions = runId
      ? `<button class="btn btn-sm" type="button" data-preview-artifact="${esc(name)}">${icon("eye")} Preview</button><a class="btn btn-sm" href="/api/pipelines/runs/${encodeURIComponent(runId)}/artifacts/${encodeURIComponent(name)}" download>${icon("download")} Download</a>`
      : "";
    return `<div class="artifact-card"><div class="artifact-main">${icon("file")}<div><strong>${esc(name)}</strong><small>${esc([artifact.stage, artifact.step_id].filter(Boolean).join(" / "))} · ${fmtBytes(artifact.size)}${artifact.truncated ? " · truncated" : ""}</small></div></div><div class="artifact-actions">${actions}</div></div>`;
  }).join("")}</div></section>`;
}

function pipelineResultHtml(result) {
  const steps = result.steps || [];
  const stages = Array.isArray(result.stages) && result.stages.length ? result.stages : pipelineStageSummariesFromSteps(steps);
  const status = result.status || (result.ok ? "passed" : "failed");
  const runId = result.run_id || result.id || "";
  const logs = normalizeRunLogs(result);
  const artifacts = Array.isArray(result.artifacts) ? result.artifacts : [];
  return `
    <div class="result-meta">
      ${pipelineStatusBadge(status)} ${badge("muted", fmtMs(result.duration_ms))}
      ${result.stopped_early ? badge("warn", "stopped early") : ""}
      ${runId ? `<span class="faint mono">run ${esc(runId)}</span>` : ""}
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
    ${pipelineTrackHtml(stages)}
    ${logs.length ? `<details class="pipeline-log-panel"><summary>${icon("terminal")} <span>Run logs</span><span class="faint">${logs.length} entries</span></summary><div class="pipeline-log">${logs.map(logEntryHtml).join("")}</div></details>` : ""}
    ${pipelineArtifactsHtml(runId, artifacts)}
    <div class="pipeline-run-stages">${pipelineRunStagesHtml(result, steps, stages)}</div>
    <details class="json-view"><summary>JSON response</summary><div class="output-block"><pre>${esc(JSON.stringify(result, null, 2))}</pre></div></details>`;
}

function bindPipelineResult(root, result) {
  root.pipelineResult = result;
  if (root.dataset.pipelineBound) return;
  root.dataset.pipelineBound = "1";
  root.addEventListener("click", async (event) => {
    if (event.target.closest("[data-copy-pipeline]")) copyText(JSON.stringify(root.pipelineResult, null, 2));
    if (event.target.closest("[data-download-pipeline]")) downloadText("nadzoring-pipeline-run.json", JSON.stringify(root.pipelineResult, null, 2));
    if (event.target.closest("[data-export-pipeline]")) {
      const raw = root.pipelineResult;
      const synthetic = {
        command: `pipeline ${raw.pipeline?.name || raw.pipeline?.id || "run"}`.trim(),
        ok: Boolean(raw.ok),
        duration_ms: raw.duration_ms || 0,
        data: (raw.steps || []).map((step) => ({
          stage: step.stage,
          id: step.id,
          command: step.command,
          label: step.label,
          attempts: step.attempts,
          status: step.status,
          ok: step.result?.ok,
          exit_code: step.result?.exit_code,
          duration_ms: step.result?.duration_ms,
          data: step.result?.data,
        })),
        timed_out: false,
        error: null,
      };
      const select = root.querySelector("[data-export-format]");
      exportResult(synthetic, select ? select.value : "json");
    }
    const preview = event.target.closest("[data-preview-artifact]");
    if (preview) {
      const runId = root.pipelineResult.run_id || root.pipelineResult.id || "";
      const name = preview.dataset.previewArtifact;
      if (!runId || !name) return;
      try {
        const response = await fetch(`/api/pipelines/runs/${encodeURIComponent(runId)}/artifacts/${encodeURIComponent(name)}?inline=1`, { credentials: "same-origin" });
        const text = await response.text();
        if (!response.ok) throw new Error(text || `HTTP ${response.status}`);
        openModal(`Artifact: ${name}`, `<div class="output-block"><pre>${esc(text)}</pre></div><div class="modal-actions"><span class="faint" style="margin-right:auto">${esc(name)}</span><a class="btn" href="/api/pipelines/runs/${encodeURIComponent(runId)}/artifacts/${encodeURIComponent(name)}" download>${icon("download")} Download</a></div>`, { wide: true });
      } catch (error) {
        toast(error.message, "err");
      }
    }
  });
}

async function refreshPipelineRuns(pipelineId) {
  if (!pipelineId || pipelineId === "draft") return;
  try {
    const data = await api(`/api/pipelines/${encodeURIComponent(pipelineId)}/runs`);
    if (selectedPipeline()?.id !== pipelineId) return;
    state.pipelineRuns = data.runs || [];
    const root = $("#pipeline-runs");
    if (root) root.innerHTML = pipelineRunsHtml(pipelineId);
  } catch (error) {
    if (selectedPipeline()?.id !== pipelineId) return;
    const root = $("#pipeline-runs");
    if (root) root.innerHTML = `<div class="empty small-empty">${esc(error.message)}</div>`;
  }
}

async function onPipelineRunsClick(event) {
  const item = event.target.closest("[data-view-run]");
  if (!item) return;
  const root = $("#pipeline-result");
  if (!root) return;
  try {
    const run = await api(`/api/pipelines/runs/${encodeURIComponent(item.dataset.viewRun)}`);
    state.pipelineResult = run;
    state.pipelineResultPipelineId = selectedPipeline()?.id || null;
    root.innerHTML = pipelineResultHtml(run);
    bindPipelineResult(root, run);
  } catch (error) {
    toast(error.message, "err");
  }
}

function liveStageSummaries(pipeline, steps) {
  return pipelineStages(pipeline).map((stage) => {
    const items = steps.filter((step) => (step.stage || "main") === stage.name);
    let status = "pending";
    let duration = 0;
    let failed = false;
    for (const item of items) {
      duration += Number(item.result?.duration_ms || 0);
      if (item.status === "failed") failed = true;
    }
    if (failed) status = "failed";
    else if (items.length && items.every((item) => ["passed", "skipped"].includes(item.status))) {
      status = items.every((item) => item.status === "skipped") ? "skipped" : "passed";
    }
    return { name: stage.name, status, steps: items.length, duration_ms: duration };
  });
}

function liveStepHtml(entry) {
  if (entry.status !== "pending") return pipelineStepResultHtml(entry);
  const matrix = entry.matrix && Object.keys(entry.matrix).length ? ` · ${JSON.stringify(entry.matrix)}` : "";
  return `<div class="run-live-step"><span class="run-status-icon pending"><span class="spinner"></span></span><span class="run-step-title"><strong>${esc(entry.label || entry.id || "step")}</strong><small class="mono">${esc([entry.stage, entry.command].filter(Boolean).join(" · "))}${esc(matrix)}</small></span></div>`;
}

function liveEntryLogs(entry) {
  const result = entry.result || {};
  const stepId = entry.id || entry.step_id || "";
  const logs = [];
  if (result.stdout) logs.push({ stage: entry.stage, step_id: stepId, level: "info", stream: "stdout", text: result.stdout });
  if (result.stderr) logs.push({ stage: entry.stage, step_id: stepId, level: entry.status === "passed" ? "warning" : "error", stream: "stderr", text: result.stderr });
  const status = entry.status || (result.ok ? "passed" : "failed");
  logs.push({
    stage: entry.stage,
    step_id: stepId,
    level: status === "failed" ? "error" : status === "skipped" ? "warning" : "info",
    stream: "system",
    message: `${entry.label || stepId} ${status}${result.error ? `: ${result.error}` : ""}`,
  });
  return logs;
}

async function streamPipelineRun(pipelineId, inputs, onEvent) {
  const headers = { "Content-Type": "application/json" };
  if (state.csrf) headers["X-CSRF-Token"] = state.csrf;
  const response = await fetch(`/api/pipelines/${encodeURIComponent(pipelineId)}/run/stream`, {
    method: "POST",
    headers,
    credentials: "same-origin",
    body: JSON.stringify({ inputs }),
  });
  if (!response.ok) {
    let message = `HTTP ${response.status}`;
    try {
      const data = await response.json();
      if (data && data.error) message = data.error;
    } catch {
      /* non-JSON error response */
    }
    if (response.status === 401) showLogin({ totp_enabled: state.auth.totp_enabled });
    throw new Error(message);
  }
  if (!response.body) throw new Error("Streaming is not supported by this browser");
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  const dispatch = (frame) => {
    let event = "message";
    const dataLines = [];
    for (const line of frame.split("\n")) {
      if (line.startsWith("event:")) event = line.slice(6).trim();
      else if (line.startsWith("data:")) dataLines.push(line.slice(5).trimStart());
    }
    if (!dataLines.length) return;
    const raw = dataLines.join("\n");
    let data = null;
    try {
      data = JSON.parse(raw);
    } catch {
      data = { raw };
    }
    onEvent(event, data);
  };
  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    buffer = buffer.replaceAll("\r\n", "\n");
    let index;
    while ((index = buffer.indexOf("\n\n")) !== -1) {
      const frame = buffer.slice(0, index);
      buffer = buffer.slice(index + 2);
      if (frame.trim()) dispatch(frame);
    }
  }
  buffer += decoder.decode();
  if (buffer.trim()) dispatch(buffer);
}

async function runPipeline() {
  const pipeline = selectedPipeline();
  if (!pipeline) return;
  if (!pipeline.id || pipeline.id === "draft") return toast("Save the pipeline before running it", "err");
  const button = $("#run-pipeline");
  const resultRoot = $("#pipeline-result");
  const original = button.innerHTML;
  let inputs = {};
  const inputsField = $("#pipeline-inputs");
  if (inputsField) {
    const parsed = parseJsonObjectField(inputsField.value, "Inputs");
    if (parsed.error) return toast(parsed.error, "err");
    inputs = parsed.value;
  }
  const live = { steps: [], completed: 0, total: (pipeline.steps || []).length };
  button.disabled = true;
  button.innerHTML = '<span class="spinner"></span> <span>Running…</span>';
  resultRoot.innerHTML = `
    <div class="result-meta">
      <span class="badge info pipeline-status-badge"><span class="spinner"></span> running</span>
      <strong style="font-size:12.5px">${esc(pipeline.name)}</strong>
      <span class="faint" id="live-step-count">0 / ${live.total} steps</span>
    </div>
    <div id="live-track">${pipelineTrackHtml(liveStageSummaries(pipeline, []))}</div>
    <details class="pipeline-log-panel" open><summary>${icon("terminal")} <span>Live logs</span><span class="faint" id="live-log-count">0 entries</span></summary><div class="pipeline-log" id="live-log"></div></details>
    <div class="pipeline-run-stages" id="live-steps"></div>`;
  const stepsEl = live.total > 0 ? $("#live-steps", resultRoot) : null;
  if (stepsEl) stepsEl.innerHTML = `<div class="empty small-empty">${icon("clock")} Waiting for the first step…</div>`;
  const appendLogs = (entries) => {
    const logEl = $("#live-log", resultRoot);
    if (!logEl || !entries.length) return;
    logEl.insertAdjacentHTML("beforeend", entries.map(logEntryHtml).join(""));
    logEl.scrollTop = logEl.scrollHeight;
    const count = $("#live-log-count", resultRoot);
    if (count) count.textContent = `${logEl.children.length} entries`;
  };
  const refreshLive = () => {
    const track = $("#live-track", resultRoot);
    if (track) track.innerHTML = pipelineTrackHtml(liveStageSummaries(pipeline, live.steps));
    const count = $("#live-step-count", resultRoot);
    if (count) count.textContent = `${live.completed} / ${live.total} steps`;
  };
  const renderFinal = (result) => {
    state.pipelineResult = result;
    state.pipelineResultPipelineId = pipeline.id;
    resultRoot.innerHTML = pipelineResultHtml(result);
    resultRoot.dataset.pipelineBound = "";
    bindPipelineResult(resultRoot, result);
    toast(result.ok ? "Pipeline passed" : "Pipeline failed", result.ok ? "ok" : "err");
    refreshPipelineRuns(pipeline.id).catch(() => {});
    loadOverview().catch(() => {});
  };
  let finalRun = null;
  let completedResult = null;
  try {
    await streamPipelineRun(pipeline.id, inputs, (event, data) => {
      if (event === "start") {
        appendLogs([{ stage: "pipeline", level: "info", stream: "system", message: `Started ${data.pipeline?.name || pipeline.name} (${data.steps ?? live.total} steps)` }]);
        return;
      }
      if (event === "step_start") {
        const entry = { id: data.id, stage: data.stage, command: data.command, label: data.label, matrix: data.matrix, status: "pending" };
        live.steps.push(entry);
        appendLogs([{ stage: data.stage, step_id: data.id, level: "info", stream: "system", message: `${data.label || data.id} started` }]);
        if (stepsEl) {
          if (!live.steps.some((item) => item.status !== "pending")) stepsEl.innerHTML = "";
          stepsEl.insertAdjacentHTML("beforeend", `<div class="run-live-entry" data-live-step="${esc(data.id)}">${liveStepHtml(entry)}</div>`);
        }
        refreshLive();
        return;
      }
      if (event === "step_complete") {
        const entry = data.entry || {};
        const index = live.steps.findIndex((item) => item.id === entry.id);
        if (index >= 0) live.steps[index] = entry;
        else live.steps.push(entry);
        live.completed = live.steps.filter((item) => item.status !== "pending").length;
        appendLogs(liveEntryLogs(entry));
        if (stepsEl) {
          const node = Array.from(stepsEl.querySelectorAll("[data-live-step]")).find((item) => item.dataset.liveStep === String(entry.id));
          if (node) node.innerHTML = liveStepHtml(entry);
          else stepsEl.insertAdjacentHTML("beforeend", `<div class="run-live-entry" data-live-step="${esc(entry.id)}">${liveStepHtml(entry)}</div>`);
        }
        refreshLive();
        return;
      }
      if (event === "complete") {
        completedResult = data.result || null;
        return;
      }
      if (event === "saved") {
        finalRun = data.run || null;
        return;
      }
      if (event === "error") {
        throw new Error(data.error || "Pipeline execution failed");
      }
    });
    if (finalRun) {
      renderFinal(finalRun);
    } else if (completedResult) {
      renderFinal(completedResult);
    } else {
      throw new Error("Pipeline execution finished without a result");
    }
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
  const payload = editablePipelinePayload(pipeline, { name: `${pipeline.name} (copy)` });
  try {
    const saved = await api("/api/pipelines", { method: "POST", body: JSON.stringify(payload) });
    await loadPipelines();
    state.selectedPipelineId = saved.id;
    state.pipelineResult = null;
    state.pipelineResultPipelineId = null;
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
    state.pipelineResult = null;
    renderPipelines();
    return;
  }
  if (!confirmDestructive(`Delete pipeline “${pipeline.name}”?`)) return;
  try {
    await api(`/api/pipelines/${encodeURIComponent(pipeline.id)}`, { method: "DELETE" });
    state.selectedPipelineId = null;
    state.pipelineResult = null;
    state.pipelineResultPipelineId = null;
    await loadPipelines();
    toast("Pipeline deleted", "ok");
    renderPipelines();
  } catch (error) {
    toast(error.message, "err");
  }
}

function artifactRowHtml(artifact = {}) {
  const rawContent = typeof artifact.content === "string" ? artifact.content : JSON.stringify(artifact.content ?? "", null, 2);
  return `<div class="artifact-row" data-artifact-row>
    <input type="text" data-artifact-name placeholder="name.txt" value="${esc(artifact.name || "")}">
    <textarea data-artifact-content rows="2" placeholder="Content or template, e.g. {{steps.idn.stdout}}">${esc(rawContent)}</textarea>
    <button class="icon-btn" type="button" data-remove-artifact title="Remove artifact">${icon("trash")}</button>
  </div>`;
}

function parseArtifactContent(rawValue) {
  const text = String(rawValue ?? "");
  const trimmed = text.trim();
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      return JSON.parse(trimmed);
    } catch {
      return text;
    }
  }
  return text;
}

function openStageModal(pipeline, editIndex) {
  const stages = ensurePipelineStages(pipeline);
  const existing = editIndex !== null && editIndex !== undefined ? stages[editIndex] : null;
  const body = openModal(existing ? "Edit stage" : "Add stage", `
    <div class="form-grid">
      <div class="field"><label class="field-label" for="stage-name"><span class="label-main">Stage name</span></label><input id="stage-name" type="text" value="${esc(existing?.name || "")}" placeholder="e.g. Recon"></div>
      <div class="field"><label class="field-label" for="stage-description"><span class="label-main">Description</span><span class="type-tag">optional</span></label><input id="stage-description" type="text" value="${esc(existing?.description || "")}" placeholder="What happens in this stage"></div>
    </div>
    <div class="modal-actions"><button class="btn" type="button" data-close>Cancel</button><button class="btn btn-primary" type="button" id="confirm-stage">${icon("check")} ${existing ? "Update stage" : "Add stage"}</button></div>`);
  $("#confirm-stage", body).addEventListener("click", () => {
    const name = $("#stage-name", body).value.trim();
    const description = $("#stage-description", body).value.trim();
    if (!name) return toast("Stage name is required", "err");
    if (name.length > 64) return toast("Stage name must be at most 64 characters", "err");
    if (stages.some((stage, index) => index !== editIndex && stage.name === name)) return toast(`Stage already exists: ${name}`, "err");
    if (existing) {
      const oldName = existing.name;
      pipeline.stages = stages.map((stage, index) => (index === editIndex ? { name, description } : stage));
      if (oldName !== name) pipeline.steps = (pipeline.steps || []).map((step) => ((step.stage || "main") === oldName ? { ...step, stage: name } : step));
    } else {
      pipeline.stages = [...stages, { name, description }];
    }
    regroupPipelineSteps(pipeline);
    closeModal();
    renderPipelines();
  });
}

function matrixValueText(value) {
  return typeof value === "string" ? value : JSON.stringify(value);
}

function matrixRowHtml(key = "", values = []) {
  const text = Array.isArray(values) ? values.map(matrixValueText).join(", ") : "";
  return `<div class="matrix-row" data-matrix-row><input type="text" data-matrix-key placeholder="${esc(t("pipelines.matrix_key"))}" value="${esc(key)}"><input type="text" data-matrix-values placeholder="${esc(t("pipelines.matrix_values"))}" value="${esc(text)}"><button class="icon-btn" type="button" data-remove-matrix title="${esc(t("common.delete"))}">${icon("trash")}</button></div>`;
}

function matrixRowsHtml(matrix) {
  return Object.entries(matrix || {}).map(([key, values]) => matrixRowHtml(key, values)).join("");
}

function parseMatrixValue(token) {
  try {
    return JSON.parse(token);
  } catch {
    return token;
  }
}

function collectStepMatrix(root) {
  const matrix = {};
  for (const row of Array.from(root.querySelectorAll("[data-matrix-row]"))) {
    const key = row.querySelector("[data-matrix-key]").value.trim();
    const tokens = row.querySelector("[data-matrix-values]").value.split(",").map((item) => item.trim()).filter(Boolean);
    if (!key && !tokens.length) continue;
    if (!key) return { error: "Matrix dimension key is required" };
    if (matrix[key]) return { error: `Duplicate matrix dimension: ${key}` };
    if (!tokens.length) return { error: `Matrix dimension ${key} requires at least one value` };
    matrix[key] = tokens.map(parseMatrixValue);
  }
  return { matrix };
}

function openStepModal(pipeline, editIndex, presetStage = null) {
  const existing = editIndex !== null && editIndex !== undefined ? pipeline.steps[editIndex] : null;
  const stages = ensurePipelineStages(pipeline);
  const defaultStage = existing?.stage || presetStage || stages[0]?.name || "main";
  const defaultCommand = existing && state.byId.has(existing.command)
    ? existing.command
    : state.byId.has("monitor http") ? "monitor http" : state.commands[0]?.id;
  if (!defaultCommand) return toast("No commands are available", "err");
  const body = openModal(existing ? "Edit step" : "Add step", `
    <div class="form-grid">
      <div class="field"><label class="field-label" for="step-stage"><span class="label-main">Stage</span></label><select id="step-stage">${stages.map((stage) => `<option value="${esc(stage.name)}" ${stage.name === defaultStage ? "selected" : ""}>${esc(stage.name)}</option>`).join("")}</select></div>
      <div class="field"><label class="field-label" for="step-id"><span class="label-main">Step ID</span><span class="type-tag">optional</span></label><input id="step-id" type="text" value="${esc(existing?.id || "")}" placeholder="auto (step_N)"></div>
      <div class="field"><label class="field-label" for="step-label"><span class="label-main">Label</span><span class="type-tag">optional</span></label><input id="step-label" type="text" value="${esc(existing?.label || "")}" placeholder="Human-readable step name"></div>
      <div class="field"><label class="field-label" for="step-search"><span class="label-main">Find command</span></label><input id="step-search" type="search" placeholder="Filter commands…"></div>
      <div class="field"><label class="field-label" for="step-command"><span class="label-main">Command</span></label><select id="step-command"></select></div>
      <div class="field"><label class="field-label" for="step-condition"><span class="label-main">Condition</span><span class="type-tag">safe expression</span></label><input id="step-condition" type="text" value="${esc(existing?.condition || "")}" placeholder="{{steps.idn.ok}} == true"></div>
      <div class="field"><label class="field-label" for="step-retries"><span class="label-main">Retries</span><span class="type-tag">0–5</span></label><input id="step-retries" type="number" min="0" max="5" step="1" value="${esc(existing?.retries ?? 0)}"></div>
      <div class="field"><label class="field-label" for="step-timeout"><span class="label-main">Timeout (s)</span><span class="type-tag">optional</span></label><input id="step-timeout" type="number" min="1" max="600" step="any" value="${esc(existing?.timeout ?? "")}" placeholder="inherit"></div>
      <div class="field"><div class="field-label"><span class="label-main">Failure behavior</span></div><label class="checkbox"><input id="step-continue" type="checkbox" ${existing?.continue_on_error ? "checked" : ""}> Continue on error</label></div>
    </div>
    <div class="step-matrix-head"><h3>${icon("layers")} ${esc(t("pipelines.matrix"))} <span class="faint">${esc(t("pipelines.matrix_hint"))}</span></h3><button class="btn btn-sm" type="button" id="add-matrix-row">${icon("plus")} <span>${esc(t("pipelines.matrix_add"))}</span></button></div>
    <div id="step-matrix" class="matrix-rows">${matrixRowsHtml(existing?.matrix)}</div>
    <div class="step-artifacts-head"><h3>${icon("package")} Artifacts</h3><button class="btn btn-sm" type="button" id="add-artifact-row">${icon("plus")} <span>Artifact</span></button></div>
    <div id="step-artifacts" class="artifact-rows">${(existing?.artifacts || []).map(artifactRowHtml).join("")}</div>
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
  $("#add-matrix-row", body).addEventListener("click", () => {
    $("#step-matrix", body).insertAdjacentHTML("beforeend", matrixRowHtml());
  });
  $("#step-matrix", body).addEventListener("click", (event) => {
    if (event.target.closest("[data-remove-matrix]")) event.target.closest("[data-matrix-row]")?.remove();
  });
  $("#add-artifact-row", body).addEventListener("click", () => {
    $("#step-artifacts", body).insertAdjacentHTML("beforeend", artifactRowHtml({}));
  });
  $("#step-artifacts", body).addEventListener("click", (event) => {
    if (event.target.closest("[data-remove-artifact]")) event.target.closest("[data-artifact-row]")?.remove();
  });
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
    const matrixResult = collectStepMatrix(body);
    if (matrixResult.error) return toast(matrixResult.error, "err");
    const artifacts = [];
    const seenArtifacts = new Set();
    for (const row of Array.from(body.querySelectorAll("[data-artifact-row]"))) {
      const name = row.querySelector("[data-artifact-name]").value.trim();
      const rawContent = row.querySelector("[data-artifact-content]").value;
      if (!name && !rawContent.trim()) continue;
      if (!name) return toast("Artifact name is required", "err");
      if (seenArtifacts.has(name)) return toast(`Duplicate artifact name: ${name}`, "err");
      seenArtifacts.add(name);
      artifacts.push({ name, content: parseArtifactContent(rawContent) });
    }
    const step = {
      stage: $("#step-stage", body).value,
      command: command.id,
      values: collected.values,
      label: $("#step-label", body).value.trim() || command.id,
      retries,
      timeout: timeout.value,
      condition: $("#step-condition", body).value.trim() || null,
      continue_on_error: $("#step-continue", body).checked,
      artifacts,
    };
    if (Object.keys(matrixResult.matrix).length) step.matrix = matrixResult.matrix;
    const stepId = $("#step-id", body).value.trim();
    if (stepId) step.id = stepId;
    if (existing && editIndex !== null && editIndex !== undefined) pipeline.steps[editIndex] = step;
    else pipeline.steps.push(step);
    regroupPipelineSteps(pipeline);
    closeModal();
    renderPipelines();
  });
}

function templateCardHtml(template) {
  const document = template.document || {};
  const stages = Array.isArray(document.stages) ? document.stages.length : 0;
  const steps = Array.isArray(document.steps) ? document.steps.length : 0;
  const tags = (template.tags || []).map((tag) => badge("muted", tag)).join("");
  return `<div class="template-card">
    <div class="template-card-head"><strong>${esc(template.name)}</strong><span class="template-tags">${tags}</span></div>
    <p class="template-desc">${esc(template.description || "")}</p>
    <div class="template-card-foot"><span class="faint">${stages} stage${stages === 1 ? "" : "s"} · ${steps} step${steps === 1 ? "" : "s"}</span><button class="btn btn-sm btn-primary" type="button" data-use-template="${esc(template.id)}">${icon("plus")} <span>${esc(t("pipelines.use_template"))}</span></button></div>
  </div>`;
}

async function openPipelineTemplatesModal() {
  let templates = [];
  try {
    const data = await api("/api/pipelines/templates");
    templates = data.templates || [];
  } catch (error) {
    return toast(error.message, "err");
  }
  const body = openModal(t("pipelines.templates_title"), `
    <p class="faint" style="margin-top:0">${esc(t("pipelines.templates_hint"))}</p>
    <div class="template-grid">${templates.length ? templates.map(templateCardHtml).join("") : `<div class="empty">${icon("pipeline")} No templates available.</div>`}</div>
    <div class="modal-actions"><button class="btn" type="button" data-close>${esc(t("common.close"))}</button></div>`, { wide: true });
  body.addEventListener("click", async (event) => {
    const button = event.target.closest("[data-use-template]");
    if (!button) return;
    const template = templates.find((item) => item.id === button.dataset.useTemplate);
    if (!template) return;
    const original = button.innerHTML;
    button.disabled = true;
    button.innerHTML = '<span class="spinner"></span>';
    try {
      const created = await api("/api/pipelines", { method: "POST", body: JSON.stringify(template.document) });
      closeModal();
      await loadPipelines();
      state.selectedPipelineId = created.id;
      state.pipelineResult = null;
      state.pipelineResultPipelineId = null;
      state.pipelineRuns = [];
      toast("Pipeline created from template", "ok");
      renderPipelines();
    } catch (error) {
      button.disabled = false;
      button.innerHTML = original;
      toast(error.message, "err");
    }
  });
}

function diffLineHtml(line) {
  let cls = "diff-ctx";
  if (line.startsWith("+++") || line.startsWith("---")) cls = "diff-meta";
  else if (line.startsWith("@@")) cls = "diff-hunk";
  else if (line.startsWith("+")) cls = "diff-add";
  else if (line.startsWith("-")) cls = "diff-del";
  return `<span class="diff-line ${cls}">${esc(line)}</span>`;
}

function pipelineDiffHtml(diff) {
  if (!diff || diff.identical) {
    return `<div class="empty small-empty">${icon("check-circle")} <span>No differences between these versions.</span></div>`;
  }
  const changes = Array.isArray(diff.changes) ? diff.changes : [];
  const rows = changes.map((change) => {
    const type = change.type === "added" ? "ok" : change.type === "removed" ? "err" : "warn";
    return `<tr><td><code>${esc(change.path || "(root)")}</code></td><td>${badge(type, change.type || "changed")}</td><td><span class="mono faint">${esc(JSON.stringify(change.old ?? null))}</span></td><td><span class="mono">${esc(JSON.stringify(change.new ?? null))}</span></td></tr>`;
  }).join("");
  const summary = `<div class="diff-summary faint">${changes.length} change${changes.length === 1 ? "" : "s"} · v${esc(diff.from_version ?? "?")} → v${esc(diff.to_version ?? "?")}${diff.truncated ? " · truncated" : ""}</div>`;
  const table = rows ? `<div class="table-wrap diff-table"><table><thead><tr><th>Path</th><th>Change</th><th>Before</th><th>After</th></tr></thead><tbody>${rows}</tbody></table></div>` : "";
  const unified = diff.unified ? `<pre class="diff-view">${String(diff.unified).split("\n").map(diffLineHtml).join("\n")}</pre>` : "";
  return `${summary}${table}${unified}`;
}

function versionPreviewHtml(record) {
  const snapshot = record.snapshot || {};
  return `<div class="version-preview"><h3>${icon("file")} <span>v${esc(record.version)} · ${esc(snapshot.name || "")}</span></h3><div class="output-block"><pre>${esc(JSON.stringify(snapshot, null, 2))}</pre></div></div>`;
}

async function openPipelineVersionsModal(pipeline) {
  if (!pipeline || pipeline.id === "draft") return;
  let versions = [];
  try {
    versions = (await api(`/api/pipelines/${encodeURIComponent(pipeline.id)}/versions`)).versions || [];
  } catch (error) {
    return toast(error.message, "err");
  }
  const options = versions.map((version) => `<option value="${version.version}">v${version.version} · ${esc(version.label || "snapshot")} · ${esc(fmtDate(version.created))}</option>`).join("");
  const items = versions.map((version) => `<div class="version-item" data-version-item="${version.version}">
      <div class="version-item-main"><strong>v${version.version}</strong><span class="faint">${esc(version.label || "")}</span><small class="faint">${esc(fmtDateLong(version.created))} · ${version.stages} stage${version.stages === 1 ? "" : "s"} · ${version.steps} step${version.steps === 1 ? "" : "s"}</small></div>
      <div class="version-actions"><button class="icon-btn" type="button" data-version-view="${version.version}" title="View">${icon("eye")}</button><button class="icon-btn" type="button" data-version-restore="${version.version}" title="${esc(t("pipelines.restore"))}">${icon("history")}</button></div>
    </div>`).join("");
  const body = openModal(t("pipelines.versions_title"), `
    <div class="versions-layout">
      <div class="versions-side">
        <div class="versions-side-head"><strong>${esc(pipeline.name)}</strong><span class="faint">${versions.length}</span></div>
        <div class="versions-list">${versions.length ? items : `<div class="empty small-empty">${esc(t("pipelines.no_versions"))}</div>`}</div>
      </div>
      <div class="versions-main">
        <div class="compare-controls">
          <label class="faint" for="diff-from">From</label><select id="diff-from" ${versions.length ? "" : "disabled"}>${options}</select>
          <label class="faint" for="diff-to">To</label><select id="diff-to" ${versions.length ? "" : "disabled"}>${options}</select>
          <button class="btn btn-sm" type="button" id="compare-versions" ${versions.length ? "" : "disabled"}>${icon("filter")} <span>${esc(t("common.compare"))}</span></button>
        </div>
        <p class="faint" style="margin:6px 0 0">${esc(t("pipelines.compare_hint"))}</p>
        <div id="diff-output" class="diff-output"></div>
      </div>
    </div>
    <div class="modal-actions"><button class="btn" type="button" data-close>${esc(t("common.close"))}</button></div>`, { wide: true });
  const fromSelect = $("#diff-from", body);
  const toSelect = $("#diff-to", body);
  const output = $("#diff-output", body);
  if (versions.length >= 2) {
    fromSelect.value = String(versions[1].version);
    toSelect.value = String(versions[0].version);
  }
  const loadDiff = async () => {
    if (!fromSelect.value || !toSelect.value) return;
    output.innerHTML = `<div class="empty small-empty"><span class="spinner"></span></div>`;
    try {
      const diff = await api(`/api/pipelines/${encodeURIComponent(pipeline.id)}/diff?from=${encodeURIComponent(fromSelect.value)}&to=${encodeURIComponent(toSelect.value)}`);
      output.innerHTML = pipelineDiffHtml(diff);
    } catch (error) {
      output.innerHTML = `<div class="empty small-empty">${icon("alert")} ${esc(error.message)}</div>`;
    }
  };
  if (versions.length >= 2) loadDiff();
  else output.innerHTML = `<div class="empty small-empty">${esc(t("pipelines.compare_hint"))}</div>`;
  $("#compare-versions", body).addEventListener("click", loadDiff);
  body.addEventListener("click", async (event) => {
    const view = event.target.closest("[data-version-view]");
    if (view) {
      const number = Number(view.dataset.versionView);
      try {
        const record = await api(`/api/pipelines/${encodeURIComponent(pipeline.id)}/versions/${number}`);
        body.querySelectorAll("[data-version-item]").forEach((item) => item.classList.toggle("active", Number(item.dataset.versionItem) === number));
        output.innerHTML = versionPreviewHtml(record);
      } catch (error) {
        toast(error.message, "err");
      }
      return;
    }
    const restore = event.target.closest("[data-version-restore]");
    if (!restore) return;
    const number = Number(restore.dataset.versionRestore);
    if (!confirmDestructive(`Restore version ${number}? The current configuration will be replaced and a new version will be recorded.`)) return;
    try {
      await api(`/api/pipelines/${encodeURIComponent(pipeline.id)}/versions/${number}/restore`, { method: "POST", body: "{}" });
      closeModal();
      await loadPipelines();
      state.selectedPipelineId = pipeline.id;
      state.pipelineResult = null;
      state.pipelineResultPipelineId = null;
      toast(t("pipelines.version_restored"), "ok");
      renderPipelines();
    } catch (error) {
      toast(error.message, "err");
    }
  });
}

function openImportPipelineModal() {
  const body = openModal("Import pipeline configuration", `
    <div class="field"><label class="field-label" for="pipeline-import-file"><span class="label-main">YAML or JSON file</span></label><input id="pipeline-import-file" type="file" accept=".yaml,.yml,.json,application/json,text/yaml"></div>
    <div class="field" style="margin-top:12px"><label class="field-label" for="pipeline-import-text"><span class="label-main">Configuration content</span><span class="type-tag">editable</span></label><textarea id="pipeline-import-text" rows="14" spellcheck="false" placeholder="version: 1&#10;name: my-pipeline&#10;stages:&#10;  - name: Inspect&#10;    steps:&#10;      - id: idn&#10;        command: dns idn&#10;        values:&#10;          names: ['{{inputs.domain}}']"></textarea></div>
    <p class="faint" style="margin-bottom:0">Imported pipelines are validated against the CLI catalog and saved to the dashboard store. They can also be imported from the CLI with <code>nadzoring pipeline import FILE</code>.</p>
    <div class="modal-actions"><button class="btn" type="button" data-close>Cancel</button><button class="btn btn-primary" type="button" id="confirm-import-pipeline">${icon("upload")} Import pipeline</button></div>`, { wide: true });
  $("#pipeline-import-file", body).addEventListener("change", async (event) => {
    const file = event.target.files?.[0];
    if (!file) return;
    try {
      $("#pipeline-import-text", body).value = await file.text();
    } catch (error) {
      toast(error.message, "err");
    }
  });
  $("#confirm-import-pipeline", body).addEventListener("click", async (event) => {
    const content = $("#pipeline-import-text", body).value.trim();
    if (!content) return toast("Choose a file or paste a configuration", "err");
    const button = event.currentTarget;
    const original = button.innerHTML;
    button.disabled = true;
    button.innerHTML = '<span class="spinner"></span> Importing…';
    try {
      const created = await api("/api/pipelines/import", { method: "POST", body: JSON.stringify({ content }) });
      closeModal();
      await loadPipelines();
      state.selectedPipelineId = created.id;
      state.pipelineResult = null;
      state.pipelineResultPipelineId = null;
      toast("Pipeline imported", "ok");
      renderPipelines();
    } catch (error) {
      toast(error.message, "err");
    } finally {
      button.disabled = false;
      button.innerHTML = original;
    }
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
    <div class="field"><label class="field-label" for="target-pipeline"><span class="label-main">Pipeline and stage</span></label><select id="target-pipeline">${targets.map((item) => `<option value="${esc(item.id)}">${esc(item.name)}</option>`).join("")}</select></div>
    <div class="field" style="margin-top:10px"><label class="field-label" for="target-stage"><span class="label-main">Stage</span></label><select id="target-stage"></select></div>
    <p class="faint" style="margin-bottom:0">The command is appended with the values currently in the form.</p>
    <div class="modal-actions"><button class="btn" type="button" data-close>Cancel</button><button class="btn btn-primary" type="button" id="append-step">${icon("plus")} Add step</button></div>`);
  const pipelineSelect = $("#target-pipeline", body);
  const stageSelect = $("#target-stage", body);
  const fillStages = () => {
    const pipeline = targets.find((item) => item.id === pipelineSelect.value);
    stageSelect.innerHTML = pipelineStages(pipeline || {}).map((stage) => `<option value="${esc(stage.name)}">${esc(stage.name)}</option>`).join("");
  };
  fillStages();
  pipelineSelect.addEventListener("change", fillStages);
  $("#append-step", body).addEventListener("click", async () => {
    const pipeline = targets.find((item) => item.id === pipelineSelect.value);
    if (!pipeline) return;
    const step = {
      stage: stageSelect.value || pipelineStages(pipeline)[0].name,
      command: commandId,
      values,
      label: commandId,
      retries: 0,
      timeout: null,
      condition: null,
      continue_on_error: false,
      artifacts: [],
    };
    pipeline.steps.push(step);
    try {
      await api(`/api/pipelines/${encodeURIComponent(pipeline.id)}`, { method: "PUT", body: JSON.stringify(editablePipelinePayload(pipeline)) });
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
          version: 1,
          name,
          description: "",
          stop_on_error: true,
          timeout: null,
          inputs: {},
          variables: {},
          stages: [{ name: "main", description: "" }],
          steps: [{ stage: "main", command: commandId, values, label: commandId, retries: 0, timeout: null, condition: null, continue_on_error: false, artifacts: [] }],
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
