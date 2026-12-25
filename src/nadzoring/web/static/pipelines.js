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
    runtime: pipeline.runtime || "auto",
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
  if (step.runtime) chips.push(`<span class="run-chip" title="Rust/Python runtime">${icon("server")} ${esc(step.runtime)}</span>`);
  if (step.condition) chips.push(`<span class="run-chip" title="${esc(step.condition)}">${icon("filter")} condition</span>`);
  if (step.matrix && Object.keys(step.matrix).length) chips.push(`<span class="run-chip" title="${esc(JSON.stringify(step.matrix))}">${icon("layers")} matrix</span>`);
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

function pipelineConvertPreviewHtml(pipelineId, target, data) {
  if (!data) {
    return `<div class="empty small-empty">Generate a ${target === "gitlab" ? "GitLab CI/CD" : "GitHub Actions"} configuration to preview it here.</div>`;
  }
  const warnings = Array.isArray(data.warnings) ? data.warnings : [];
  return `
    <div class="result-meta">
      ${badge("accent", data.target || target)}
      <span class="mono">${esc(data.filename || "")}</span>
      ${warnings.length ? badge("warn", `${warnings.length} warning${warnings.length === 1 ? "" : "s"}`) : badge("ok", "no warnings")}
    </div>
    <div class="result-actions">
      <div class="result-action-group">
        <button class="btn btn-sm" type="button" data-copy-convert>${icon("copy")} <span>Copy YAML</span></button>
        <button class="btn btn-sm" type="button" data-download-convert>${icon("download")} <span>Download</span></button>
      </div>
    </div>
    ${warnings.length ? `<ul class="convert-warnings">${warnings.map((item) => `<li>${icon("alert")} ${esc(item)}</li>`).join("")}</ul>` : ""}
    <div class="output-block convert-preview"><pre data-convert-content>${esc(data.content || "")}</pre></div>`;
}

function pipelineConvertPanel(pipeline) {
  const isDraft = pipeline.id === "draft";
  const ui = state.uiState || defaultUiState();
  const target = ui.pipelineConvertTarget === "gitlab" ? "gitlab" : "github";
  const cached = state.pipelineConvert && state.pipelineConvert.pipelineId === pipeline.id && state.pipelineConvert.target === target
    ? state.pipelineConvert.data
    : null;
  return `
    <div class="convert-panel">
      <p class="muted">Convert this pipeline to a portable CI/CD workflow configuration. GitHub Actions produces <code>.github/workflows/&lt;slug&gt;.yml</code>; GitLab produces a <code>.gitlab-ci.yml</code> pipeline with stages, jobs, inputs/variables, matrices, retries and timeouts.</p>
      ${isDraft ? '<div class="empty small-empty">Save the pipeline before generating CI configurations.</div>' : `
        <div class="convert-target-row">
          ${tabsHtml([["github", "GitHub Actions", "rocket"], ["gitlab", "GitLab CI/CD", "package"]], target, "data-convert-target", "CI/CD targets")}
          <button class="btn btn-primary btn-sm" id="pipeline-convert-generate" type="button">${icon("wand")} <span>Generate ${target === "gitlab" ? "GitLab CI/CD" : "GitHub Actions"}</span></button>
        </div>`}
      <div id="pipeline-convert-preview">${isDraft ? "" : pipelineConvertPreviewHtml(pipeline.id, target, cached)}</div>
    </div>`;
}

function pipelineEditor(pipeline) {
  const isDraft = pipeline.id === "draft";
  const stages = pipelineStages(pipeline);
  const groups = pipelineStepGroups(pipeline);
  const ui = state.uiState || defaultUiState();
  const activePanel = ui.pipelinePanel === "convert" ? "convert" : "builder";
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
        <select class="run-runtime-select" id="pipeline-run-runtime" title="Runtime override for the next run" aria-label="Pipeline run runtime">
          <option value="">Step/pipeline runtime</option>
          <option value="auto">Auto</option>
          <option value="native" ${state.nativeAvailable ? "" : "disabled"}>Rust native</option>
          <option value="python">Python</option>
        </select>
        <button class="btn btn-sm" id="run-pipeline" ${isDraft ? 'disabled title="Save first"' : ""}>${icon("play")} <span>${t("common.run")}</span></button>
        <button class="btn btn-sm" id="stream-pipeline" ${isDraft ? 'disabled title="Save first"' : ""}>${icon("activity")} <span>${t("pipelines.stream")}</span></button>
        <button class="btn btn-sm" id="pipeline-versions" ${isDraft ? 'disabled title="Save first"' : ""}>${icon("history")} <span>${t("pipelines.versions")}</span></button>
        <button class="btn btn-sm" id="convert-pipeline" ${isDraft ? 'disabled title="Save first"' : ""}>${icon("rocket")} <span>${t("pipelines.convert")}</span></button>
        ${exportAction}
        <button class="btn btn-sm" id="clone-pipeline" ${isDraft ? 'disabled title="Save first"' : ""}>${icon("copy")} <span>Clone</span></button>
        <button class="btn btn-sm btn-danger" id="delete-pipeline">${icon("trash")} <span>Delete</span></button>
      </div>
    </div>
    <div class="card-body">
      ${tabsHtml([["builder", "Builder", "layers"], ["convert", "CI/CD conversion", "rocket"]], activePanel, "data-pipeline-panel", "Pipeline editor sections")}
      <div class="tab-panel ${activePanel === "builder" ? "" : "hidden"}" data-tab-panel="builder">
      <div class="form-grid">
        <div class="field"><label class="field-label" for="pipeline-name"><span class="label-main">Name</span></label><input id="pipeline-name" type="text" value="${esc(pipeline.name)}"></div>
        <div class="field"><label class="field-label" for="pipeline-description"><span class="label-main">Description</span></label><input id="pipeline-description" type="text" value="${esc(pipeline.description || "")}"></div>
        <div class="field"><label class="field-label" for="pipeline-timeout"><span class="label-main">Default timeout (s)</span><span class="type-tag">optional</span></label><input id="pipeline-timeout" type="number" min="1" max="600" step="any" value="${esc(pipeline.timeout ?? "")}" placeholder="inherit request timeout"></div>
        <div class="field"><label class="field-label" for="pipeline-runtime"><span class="label-main">Default runtime</span><span class="type-tag">Rust / Python</span></label><select id="pipeline-runtime">
          <option value="auto" ${(pipeline.runtime || "auto") === "auto" ? "selected" : ""}>Auto (Rust if installed)</option>
          <option value="native" ${pipeline.runtime === "native" ? "selected" : ""} ${state.nativeAvailable ? "" : "disabled"}>Rust native</option>
          <option value="python" ${pipeline.runtime === "python" ? "selected" : ""}>Python fallback</option>
        </select></div>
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
      </div>
      <div class="tab-panel ${activePanel === "convert" ? "" : "hidden"}" data-tab-panel="convert">
        ${pipelineConvertPanel(pipeline)}
      </div>
    </div>`;
}

async function generatePipelineConversion(pipeline, target) {
  if (!pipeline || pipeline.id === "draft") return;
  const container = $("#pipeline-convert-preview");
  if (container) container.innerHTML = '<div class="empty small-empty"><span class="spinner"></span> Generating CI configuration…</div>';
  try {
    const data = await api(`/api/pipelines/${encodeURIComponent(pipeline.id)}/convert/${encodeURIComponent(target)}`);
    state.pipelineConvert = { pipelineId: pipeline.id, target, data };
    if (container) {
      container.innerHTML = pipelineConvertPreviewHtml(pipeline.id, target, data);
      bindPipelineConvertPreview(container, data);
    }
  } catch (error) {
    if (container) container.innerHTML = `<div class="empty small-empty">${icon("alert")} ${esc(error.message)}</div>`;
    toast(error.message, "err");
  }
}

function bindPipelineConvertPreview(root, data) {
  root.querySelector("[data-copy-convert]")?.addEventListener("click", () => copyText(data.content || ""));
  root.querySelector("[data-download-convert]")?.addEventListener("click", () => {
    const filename = String(data.filename || "pipeline.yml").split("/").pop() || "pipeline.yml";
    downloadText(filename, data.content || "", "application/x-yaml");
  });
}

function openPipelineConvertModal(pipeline) {
  if (!pipeline || pipeline.id === "draft") return;
  const ui = state.uiState || defaultUiState();
  let target = ui.pipelineConvertTarget === "gitlab" ? "gitlab" : "github";
  const body = openModal(t("pipelines.convertTitle"), `
    <p class="muted">${esc(t("pipelines.convertHint"))}</p>
    <div class="convert-choice-grid">
      <button class="convert-choice ${target === "github" ? "active" : ""}" type="button" data-convert-choice="github">
        ${icon("rocket")}
        <span><strong>${esc(t("pipelines.convertGithub"))}</strong><small>${esc(t("pipelines.convertGithubHint"))}</small></span>
      </button>
      <button class="convert-choice ${target === "gitlab" ? "active" : ""}" type="button" data-convert-choice="gitlab">
        ${icon("package")}
        <span><strong>${esc(t("pipelines.convertGitlab"))}</strong><small>${esc(t("pipelines.convertGitlabHint"))}</small></span>
      </button>
    </div>
    <div class="convert-modal-actions">
      <button class="btn btn-primary" id="convert-modal-generate" type="button">${icon("wand")} <span>${esc(t("pipelines.convertGenerate"))}</span></button>
    </div>
    <div id="convert-modal-preview"><div class="empty small-empty">${esc(t("pipelines.convertHint"))}</div></div>`, { wide: true });
  const preview = $("#convert-modal-preview", body);
  const generate = async () => {
    if (preview) preview.innerHTML = `<div class="empty small-empty"><span class="spinner"></span> ${esc(t("pipelines.convertGenerate"))}…</div>`;
    try {
      const data = await api(`/api/pipelines/${encodeURIComponent(pipeline.id)}/convert/${encodeURIComponent(target)}`);
      state.pipelineConvert = { pipelineId: pipeline.id, target, data };
      if (preview) {
        preview.innerHTML = pipelineConvertPreviewHtml(pipeline.id, target, data);
        bindPipelineConvertPreview(preview, data);
      }
      toast(t("pipelines.convertReady"), "ok");
    } catch (error) {
      if (preview) preview.innerHTML = `<div class="empty small-empty">${icon("alert")} ${esc(error.message)}</div>`;
      toast(error.message, "err");
    }
  };
  body.querySelectorAll("[data-convert-choice]").forEach((button) => {
    button.addEventListener("click", () => {
      target = button.dataset.convertChoice === "gitlab" ? "gitlab" : "github";
      persistUiState({ pipelineConvertTarget: target });
      body.querySelectorAll("[data-convert-choice]").forEach((item) => {
        item.classList.toggle("active", item.dataset.convertChoice === target);
      });
      generate();
    });
  });
  $("#convert-modal-generate", body)?.addEventListener("click", generate);
  generate();
}

function renderPipelines() {
  setTitle("Pipelines");
  const selected = selectedPipeline();
  $("#view").innerHTML = `
    <div class="page-head">
      <div><h1>${t("pipelines.title")}</h1><p>${t("pipelines.subtitle")}</p></div>
      <div class="page-actions">
        <button class="btn" id="pipeline-templates">${icon("package")} <span>${t("pipelines.templates")}</span></button>
        <button class="btn" id="import-pipeline">${icon("upload")} <span>${t("common.import")}</span></button>
        <button class="btn btn-primary" id="new-pipeline">${icon("plus")} <span>${t("pipelines.new")}</span></button>
      </div>
    </div>
    <div class="pipelines">
      <aside class="card"><div class="card-head"><h2>${icon("pipeline")} ${t("pipelines.saved")}</h2><span class="faint">${state.pipelines.length}</span></div><div class="pipeline-list" id="pipeline-list">${state.pipelines.length ? state.pipelines.map(pipelineListItem).join("") : '<div class="empty">No pipelines yet. Create or import one.</div>'}</div></aside>
      <div class="resize-handle pipelines-resize" role="separator" aria-orientation="vertical" tabindex="0" aria-label="Resize pipeline list" title="Resize pipeline list"></div>
      <section class="card" id="pipeline-editor">${selected ? pipelineEditor(selected) : pipelineEmpty()}</section>
    </div>`;
  $("#new-pipeline")?.addEventListener("click", newPipeline);
  $("#pipeline-templates")?.addEventListener("click", openTemplatesModal);
  $("#import-pipeline")?.addEventListener("click", openImportPipelineModal);
  $("#pipeline-list")?.addEventListener("click", (event) => {
    const item = event.target.closest("[data-pipeline]");
    if (!item) return;
    state.selectedPipelineId = item.dataset.pipeline;
    state.pipelineResult = null;
    state.pipelineResultPipelineId = null;
    state.pipelineRuns = [];
    state.pipelineConvert = null;
    renderPipelines();
  });
  if (!selected) return;
  $("#save-pipeline")?.addEventListener("click", savePipeline);
  $("#run-pipeline")?.addEventListener("click", runPipeline);
  $("#stream-pipeline")?.addEventListener("click", streamPipeline);
  $("#pipeline-versions")?.addEventListener("click", () => openVersionsModal(selected));
  $("#convert-pipeline")?.addEventListener("click", () => openPipelineConvertModal(selected));
  $("#clone-pipeline")?.addEventListener("click", clonePipeline);
  $("#delete-pipeline")?.addEventListener("click", deleteSelectedPipeline);
  $("#add-stage")?.addEventListener("click", () => openStageModal(selected, null));
  $("#pipeline-editor")?.addEventListener("click", onPipelineEditorClick);
  const editor = $("#pipeline-editor");
  editor?.querySelector(".tabs[aria-label='Pipeline editor sections']")?.addEventListener("click", (event) => {
    const tab = event.target.closest("[data-pipeline-panel]");
    if (!tab) return;
    const key = tab.dataset.pipelinePanel;
    persistUiState({ pipelinePanel: key });
    showTabPanel(editor, "data-pipeline-panel", key);
    if (key === "convert") {
      const target = (state.uiState || defaultUiState()).pipelineConvertTarget === "gitlab" ? "gitlab" : "github";
      const cached = state.pipelineConvert;
      if (!cached || cached.pipelineId !== selected.id || cached.target !== target) {
        generatePipelineConversion(selected, target);
      } else {
        const container = $("#pipeline-convert-preview");
        if (container && !container.querySelector("[data-convert-content]")) {
          container.innerHTML = pipelineConvertPreviewHtml(selected.id, target, cached.data);
          bindPipelineConvertPreview(container, cached.data);
        }
      }
    }
  });
  editor?.querySelector(".convert-target-row .tabs")?.addEventListener("click", (event) => {
    const tab = event.target.closest("[data-convert-target]");
    if (!tab) return;
    const target = tab.dataset.convertTarget === "gitlab" ? "gitlab" : "github";
    persistUiState({ pipelineConvertTarget: target });
    const row = editor.querySelector(".convert-target-row");
    if (row) {
      row.querySelectorAll("[data-convert-target]").forEach((button) => {
        const active = button.dataset.convertTarget === target;
        button.classList.toggle("active", active);
        button.setAttribute("aria-selected", active ? "true" : "false");
      });
      const generate = row.querySelector("#pipeline-convert-generate");
      if (generate) generate.innerHTML = `${icon("wand")} <span>Generate ${target === "gitlab" ? "GitLab CI/CD" : "GitHub Actions"}</span>`;
    }
    state.pipelineConvert = null;
    generatePipelineConversion(selected, target);
  });
  editor?.querySelector("#pipeline-convert-generate")?.addEventListener("click", () => {
    const target = (state.uiState || defaultUiState()).pipelineConvertTarget === "gitlab" ? "gitlab" : "github";
    generatePipelineConversion(selected, target);
  });
  if ((state.uiState || defaultUiState()).pipelinePanel === "convert" && selected.id !== "draft") {
    const target = (state.uiState || defaultUiState()).pipelineConvertTarget === "gitlab" ? "gitlab" : "github";
    const cached = state.pipelineConvert;
    if (!cached || cached.pipelineId !== selected.id || cached.target !== target) {
      generatePipelineConversion(selected, target);
    } else {
      const container = $("#pipeline-convert-preview");
      if (container && cached.data) bindPipelineConvertPreview(container, cached.data);
    }
  }
  const resultRoot = $("#pipeline-result");
  if (resultRoot && state.pipelineResult && state.pipelineResultPipelineId === selected.id) {
    bindPipelineResult(resultRoot, state.pipelineResult);
  }
  $("#pipeline-runs")?.addEventListener("click", onPipelineRunsClick);
  bindSplitResize({
    handle: $(".pipelines-resize"),
    container: $(".pipelines"),
    cssVar: "--pipelines-list-width",
    stateKey: "pipelinesWidth",
    min: 220,
    max: 460,
    fallback: 270,
  });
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
    runtime: "auto",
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
    runtime: $("#pipeline-runtime")?.value || "auto",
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

function pipelineTrackHtml(stages) {
  if (!stages.length) return "";
  return `<div class="pipeline-track">${stages.map((stage, index) => `<span class="track-link ${index ? "" : "first"}"></span><div class="track-stage ${esc(stage.status || "pending")}"><span class="track-icon">${statusIcon(stage.status || "pending")}</span><div><strong>${esc(stage.name)}</strong><small>${stage.steps || 0} step${stage.steps === 1 ? "" : "s"}${stage.duration_ms !== undefined ? ` · ${fmtMs(stage.duration_ms)}` : ""}</small></div></div>`).join("")}</div>`;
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
  button.disabled = true;
  button.innerHTML = '<span class="spinner"></span> <span>Running…</span>';
  resultRoot.innerHTML = '<div class="empty"><span class="spinner"></span> Executing pipeline stages…</div>';
  const runRuntime = $("#pipeline-run-runtime")?.value || "";
  const runPayload = { inputs };
  if (runRuntime) runPayload.runtime = runRuntime;
  try {
    const result = await api(`/api/pipelines/${encodeURIComponent(pipeline.id)}/run`, { method: "POST", body: JSON.stringify(runPayload) });
    state.pipelineResult = result;
    state.pipelineResultPipelineId = pipeline.id;
    resultRoot.innerHTML = pipelineResultHtml(result);
    bindPipelineResult(resultRoot, result);
    toast(result.ok ? "Pipeline passed" : "Pipeline failed", result.ok ? "ok" : "err");
    refreshPipelineRuns(pipeline.id).catch(() => {});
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

function matrixRowHtml(axis = "", values = []) {
  const list = Array.isArray(values) ? values.join(", ") : String(values || "");
  return `<div class="matrix-row" data-matrix-row>
    <input type="text" data-matrix-axis placeholder="${esc(t("pipelines.matrixAxis"))}" value="${esc(axis)}" aria-label="${esc(t("pipelines.matrixAxis"))}">
    <input type="text" data-matrix-values placeholder="${esc(t("pipelines.matrixValues"))}" value="${esc(list)}" aria-label="${esc(t("pipelines.matrixValues"))}">
    <button class="icon-btn" type="button" data-remove-matrix title="${esc(t("common.delete"))}" aria-label="${esc(t("pipelines.removeAxis"))}">${icon("trash")}</button>
  </div>`;
}

function parseMatrixRows(root) {
  const matrix = {};
  for (const row of $$("[data-matrix-row]", root)) {
    const axis = row.querySelector("[data-matrix-axis]")?.value.trim() || "";
    const rawValues = row.querySelector("[data-matrix-values]")?.value.trim() || "";
    if (!axis && !rawValues) continue;
    if (!axis) return { error: t("pipelines.matrixAxisRequired") };
    if (Object.prototype.hasOwnProperty.call(matrix, axis)) return { error: t("pipelines.matrixDuplicateAxis", { axis }) };
    if (!rawValues) return { error: t("pipelines.matrixValuesRequired", { axis }) };
    const values = rawValues.split(/[,\n]+/).map((item) => item.trim()).filter(Boolean);
    if (!values.length) return { error: t("pipelines.matrixValuesRequired", { axis }) };
    matrix[axis] = values;
  }
  return { value: matrix };
}

function updateMatrixPreview(root) {
  const node = root?.querySelector("#matrix-preview");
  if (!node) return;
  const parsed = parseMatrixRows(root);
  if (parsed.error) {
    node.textContent = parsed.error;
    node.classList.add("field-error");
    return;
  }
  const axes = Object.keys(parsed.value || {}).length;
  const combinations = axes ? Object.values(parsed.value).reduce((total, values) => total * values.length, 1) : 0;
  node.classList.remove("field-error");
  node.textContent = axes ? t("pipelines.matrixPreview", { axes, combinations }) : t("pipelines.matrixEmpty");
}

function conditionOperandOptions(pipeline, existing) {
  const options = [];
  for (const [index, step] of (pipeline.steps || []).entries()) {
    const id = step.id || `step_${index + 1}`;
    options.push({ value: `{{steps.${id}.ok}}`, label: `steps.${id}.ok` });
    options.push({ value: `{{steps.${id}.stdout}}`, label: `steps.${id}.stdout` });
  }
  for (const key of Object.keys(pipeline.inputs || {})) options.push({ value: `{{inputs.${key}}}`, label: `inputs.${key}` });
  for (const key of Object.keys(pipeline.variables || {})) options.push({ value: `{{variables.${key}}}`, label: `variables.${key}` });
  for (const key of Object.keys(existing?.matrix || {})) options.push({ value: `{{matrix.${key}}}`, label: `matrix.${key}` });
  return options;
}

function conditionLiteral(value) {
  const text = String(value ?? "").trim();
  if (!text) return "''";
  if (/^(true|false|null)$/i.test(text) || /^-?\d+(?:\.\d+)?$/.test(text)) return text.toLowerCase();
  if ((text.startsWith("'") && text.endsWith("'")) || (text.startsWith('"') && text.endsWith('"'))) return text;
  return `'${text.replaceAll("'", "")}'`;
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
      <div class="field wide step-condition-field">
        <label class="field-label" for="step-condition"><span class="label-main">${t("pipelines.condition")}</span><span class="type-tag">${t("pipelines.safeExpression")}</span></label>
        <input id="step-condition" type="text" value="${esc(existing?.condition || "")}" placeholder="{{steps.idn.ok}} == true">
        <details class="condition-builder">
          <summary>${t("pipelines.conditionBuilder")}</summary>
          <div class="condition-builder-grid">
            <select id="condition-left" aria-label="${t("pipelines.conditionOperand")}">
              ${conditionOperandOptions(pipeline, existing).map((option) => `<option value="${esc(option.value)}">${esc(option.label)}</option>`).join("") || `<option value="{{steps.step_1.ok}}">steps.step_1.ok</option>`}
            </select>
            <select id="condition-operator" aria-label="${t("pipelines.conditionOperator")}">
              ${["==", "!=", ">", ">=", "<", "<=", "contains", "startswith", "endswith", "in", "not in"].map((operator) => `<option value="${esc(operator)}">${esc(operator)}</option>`).join("")}
            </select>
            <input id="condition-value" type="text" placeholder="${t("pipelines.conditionValue")}" aria-label="${t("pipelines.conditionValue")}">
            <select id="condition-join" aria-label="${t("pipelines.conditionJoin")}"><option value="and">AND</option><option value="or">OR</option></select>
            <button class="btn btn-sm" type="button" id="insert-condition">${icon("plus")} <span>${t("pipelines.insertCondition")}</span></button>
          </div>
          <div class="condition-examples">
            <button class="chip-btn" type="button" data-condition-example="{{steps.idn.ok}} == true">${esc(t("pipelines.conditionExampleTrue"))}</button>
            <button class="chip-btn" type="button" data-condition-example="{{inputs.count}} > 1">${esc(t("pipelines.conditionExampleCount"))}</button>
            <button class="chip-btn" type="button" data-condition-example="{{matrix.environment}} != 'dev'">${esc(t("pipelines.conditionExampleMatrix"))}</button>
          </div>
        </details>
      </div>
      <div class="field"><label class="field-label" for="step-retries"><span class="label-main">Retries</span><span class="type-tag">0–5</span></label><input id="step-retries" type="number" min="0" max="5" step="1" value="${esc(existing?.retries ?? 0)}"></div>
      <div class="field"><label class="field-label" for="step-timeout"><span class="label-main">Timeout (s)</span><span class="type-tag">optional</span></label><input id="step-timeout" type="number" min="1" max="600" step="any" value="${esc(existing?.timeout ?? "")}" placeholder="inherit"></div>
      <div class="field"><label class="field-label" for="step-runtime"><span class="label-main">Runtime</span><span class="type-tag">Rust / Python</span></label><select id="step-runtime">
        <option value="" ${!existing?.runtime ? "selected" : ""}>Inherit pipeline default</option>
        <option value="auto" ${existing?.runtime === "auto" ? "selected" : ""}>Auto (Rust if installed)</option>
        <option value="native" ${existing?.runtime === "native" ? "selected" : ""} ${state.nativeAvailable ? "" : "disabled"}>Rust native</option>
        <option value="python" ${existing?.runtime === "python" ? "selected" : ""}>Python fallback</option>
      </select></div>
      <div class="field"><div class="field-label"><span class="label-main">Failure behavior</span></div><label class="checkbox"><input id="step-continue" type="checkbox" ${existing?.continue_on_error ? "checked" : ""}> Continue on error</label></div>
      <div class="field wide step-matrix-field">
        <div class="field-label"><span class="label-main">${t("pipelines.matrix")}</span><span class="type-tag">${t("pipelines.matrixHint")}</span></div>
        <div id="step-matrix-rows" class="matrix-rows">${Object.entries(existing?.matrix || {}).map(([axis, values]) => matrixRowHtml(axis, values)).join("")}</div>
        <div class="matrix-builder-actions">
          <button class="btn btn-sm" type="button" id="add-matrix-row">${icon("plus")} <span>${t("pipelines.addMatrixAxis")}</span></button>
          <span class="faint small" id="matrix-preview"></span>
        </div>
      </div>
    </div>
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
  $("#add-artifact-row", body).addEventListener("click", () => {
    $("#step-artifacts", body).insertAdjacentHTML("beforeend", artifactRowHtml({}));
  });
  $("#step-artifacts", body).addEventListener("click", (event) => {
    if (event.target.closest("[data-remove-artifact]")) event.target.closest("[data-artifact-row]")?.remove();
  });
  const matrixRows = $("#step-matrix-rows", body);
  $("#add-matrix-row", body).addEventListener("click", () => {
    matrixRows.insertAdjacentHTML("beforeend", matrixRowHtml("", []));
    updateMatrixPreview(body);
    matrixRows.querySelector("[data-matrix-row]:last-child [data-matrix-axis]")?.focus();
  });
  matrixRows.addEventListener("click", (event) => {
    if (!event.target.closest("[data-remove-matrix]")) return;
    event.target.closest("[data-matrix-row]")?.remove();
    updateMatrixPreview(body);
  });
  matrixRows.addEventListener("input", () => updateMatrixPreview(body));
  const conditionInput = $("#step-condition", body);
  const appendCondition = (expression) => {
    const current = conditionInput.value.trim();
    const joiner = $("#condition-join", body)?.value || "and";
    conditionInput.value = current ? `${current} ${joiner} ${expression}` : expression;
    conditionInput.focus();
  };
  $("#insert-condition", body).addEventListener("click", () => {
    const left = $("#condition-left", body)?.value || "{{steps.step_1.ok}}";
    const operator = $("#condition-operator", body)?.value || "==";
    const value = conditionLiteral($("#condition-value", body)?.value || "");
    appendCondition(`${left} ${operator} ${value}`);
  });
  body.querySelectorAll("[data-condition-example]").forEach((button) => {
    button.addEventListener("click", () => appendCondition(button.dataset.conditionExample || ""));
  });
  updateMatrixPreview(body);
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
    const matrix = parseMatrixRows(body);
    if (matrix.error) return toast(matrix.error, "err");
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
    const stepRuntime = $("#step-runtime", body).value;
    if (stepRuntime) step.runtime = stepRuntime;
    if (Object.keys(matrix.value).length) step.matrix = matrix.value;
    const stepId = $("#step-id", body).value.trim();
    if (stepId) step.id = stepId;
    if (existing && editIndex !== null && editIndex !== undefined) pipeline.steps[editIndex] = step;
    else pipeline.steps.push(step);
    regroupPipelineSteps(pipeline);
    closeModal();
    renderPipelines();
  });
}

async function openTemplatesModal() {
  let templates = [];
  try {
    const data = await api("/api/pipelines/templates");
    templates = data.templates || [];
  } catch (error) {
    toast(error.message, "err");
    return;
  }
  const body = openModal("Pipeline templates", `
    <p class="muted">Create a validated pipeline from a built-in template. You can edit it afterwards.</p>
    <div class="template-grid">${templates.map((template) => `
      <button class="template-card" type="button" data-template="${esc(template.id)}">
        <span class="template-card-head">${icon("package")} <strong>${esc(template.name)}</strong></span>
        <span class="muted">${esc(template.description)}</span>
        <span class="faint">${template.stages} stage${template.stages === 1 ? "" : "s"} · ${template.steps} step${template.steps === 1 ? "" : "s"}</span>
      </button>`).join("")}</div>`, { wide: true });
  $(".template-grid", body).addEventListener("click", async (event) => {
    const button = event.target.closest("[data-template]");
    if (!button) return;
    try {
      const template = await api(`/api/pipelines/templates/${encodeURIComponent(button.dataset.template)}`);
      const created = await api("/api/pipelines", { method: "POST", body: JSON.stringify(template.pipeline) });
      closeModal();
      await loadPipelines();
      state.selectedPipelineId = created.id;
      state.pipelineResult = null;
      state.pipelineRuns = [];
      toast(`Pipeline created from template: ${created.name}`, "ok");
      renderPipelines();
    } catch (error) {
      toast(error.message, "err");
    }
  });
}

async function openVersionsModal(pipeline) {
  if (!pipeline || pipeline.id === "draft") return toast("Save the pipeline first", "err");
  let versions = [];
  try {
    const data = await api(`/api/pipelines/${encodeURIComponent(pipeline.id)}/versions`);
    versions = data.versions || [];
  } catch (error) {
    toast(error.message, "err");
    return;
  }
  const options = versions.map((version) => `<option value="${version.version}">v${version.version} · ${esc(version.name)} · ${esc(fmtDateLong(version.created_at))}</option>`).join("");
  const latest = versions[versions.length - 1]?.version;
  const previous = versions[versions.length - 2]?.version || latest;
  const body = openModal("Pipeline versions", `
    <p class="muted">Snapshots are created automatically when a pipeline is saved. Restore a version or compare two versions.</p>
    ${versions.length ? `
      <div class="version-list">${[...versions].reverse().map((version) => `
        <div class="version-row">
          <span class="run-history-main"><strong>v${version.version}</strong><small>${esc(fmtDateLong(version.created_at))} · ${version.steps} steps</small></span>
          <button class="btn btn-sm" type="button" data-restore-version="${version.version}">${icon("history")} <span>${t("pipelines.restore")}</span></button>
        </div>`).join("")}</div>
      <div class="version-diff-controls">
        <div class="field"><label for="version-from">From</label><select id="version-from">${options}</select></div>
        <div class="field"><label for="version-to">To</label><select id="version-to">${options}</select></div>
        <button class="btn btn-sm btn-primary" id="compare-versions" type="button">${icon("filter")} <span>${t("pipelines.diff")}</span></button>
      </div>
      <div id="version-diff" class="version-diff"></div>`
      : '<div class="empty small-empty">No versions recorded yet. Save the pipeline to create the first snapshot.</div>'}
    <div class="modal-actions"><button class="btn" type="button" data-close>${t("common.close")}</button></div>`, { wide: true });
  if (versions.length) {
    const fromSelect = $("#version-from", body);
    const toSelect = $("#version-to", body);
    if (latest) toSelect.value = String(latest);
    if (previous) fromSelect.value = String(previous);
    $("#compare-versions", body).addEventListener("click", async () => {
      try {
        const diff = await api(`/api/pipelines/${encodeURIComponent(pipeline.id)}/diff?from=${encodeURIComponent(fromSelect.value)}&to=${encodeURIComponent(toSelect.value)}`);
        const changes = (diff.changes || []).map((change) => `<li><code>${esc(change.path)}</code>${change.kind ? ` <span class="badge warn">${esc(change.kind)}</span>` : ""} <span class="faint">${esc(JSON.stringify(change.before))} → ${esc(JSON.stringify(change.after))}</span></li>`).join("");
        $("#version-diff", body).innerHTML = `${changes ? `<ul class="diff-list">${changes}</ul>` : '<div class="empty small-empty">No changes.</div>'}<details class="json-view" open><summary>Unified diff</summary><div class="output-block"><pre>${esc(diff.unified || "")}</pre></div></details>`;
      } catch (error) {
        toast(error.message, "err");
      }
    });
    $(".version-list", body).addEventListener("click", async (event) => {
      const restore = event.target.closest("[data-restore-version]");
      if (!restore) return;
      if (!confirmDestructive(`Restore pipeline version ${restore.dataset.restoreVersion}?`)) return;
      try {
        await api(`/api/pipelines/${encodeURIComponent(pipeline.id)}/versions/${encodeURIComponent(restore.dataset.restoreVersion)}/restore`, { method: "POST", body: "{}" });
        closeModal();
        await loadPipelines();
        state.selectedPipelineId = pipeline.id;
        state.pipelineResult = null;
        toast(`Version ${restore.dataset.restoreVersion} restored`, "ok");
        renderPipelines();
      } catch (error) {
        toast(error.message, "err");
      }
    });
  }
}

let pipelineStreamState = null;

async function streamPipeline() {
  const pipeline = selectedPipeline();
  if (!pipeline) return;
  if (!pipeline.id || pipeline.id === "draft") return toast("Save the pipeline before streaming it", "err");
  const button = $("#stream-pipeline");
  if (pipelineStreamState) {
    try {
      if (pipelineStreamState.runId) await api(`/api/pipelines/runs/${encodeURIComponent(pipelineStreamState.runId)}/cancel`, { method: "POST", body: "{}" });
      toast("Cancellation requested", "ok");
    } catch (error) {
      toast(error.message, "err");
    }
    return;
  }
  let inputs = {};
  const inputsField = $("#pipeline-inputs");
  if (inputsField) {
    const parsed = parseJsonObjectField(inputsField.value, "Inputs");
    if (parsed.error) return toast(parsed.error, "err");
    inputs = parsed.value;
  }
  const resultRoot = $("#pipeline-result");
  const original = button ? button.innerHTML : "";
  if (button) {
    button.innerHTML = `${icon("x")} <span>${t("pipelines.cancel")}</span>`;
    button.classList.add("btn-danger");
  }
  pipelineStreamState = { runId: null, events: [] };
  const progress = { pipeline: { name: pipeline.name }, steps: [], logs: [], artifacts: [], status: "running", ok: true };
  resultRoot.innerHTML = '<div class="pipeline-stream-progress" id="pipeline-stream-progress"><div class="empty"><span class="spinner"></span> Streaming pipeline…</div></div>';
  const renderProgress = () => {
    const node = $("#pipeline-stream-progress");
    if (!node) return;
    const rows = progress.steps.map((step) => `<div class="stream-step ${esc(step.status || "pending")}"><span class="run-status-icon ${esc(step.status || "pending")}">${statusIcon(step.status || "pending")}</span><span class="mono">${esc(step.step_id)}</span><span class="faint">${esc(step.status || "running")}</span></div>`).join("");
    const logs = progress.logs.slice(-8).map((entry) => `<div class="stream-log-line ${esc(entry.level || "info")}">${esc(entry.message || entry.text || "")}</div>`).join("");
    node.innerHTML = `<div class="card-head"><h2>${icon("activity")} Live pipeline</h2><span class="badge info">streaming</span></div><div class="card-body"><div class="stream-steps">${rows || '<span class="faint">Waiting for steps…</span>'}</div><div class="stream-logs">${logs}</div></div>`;
  };
  const streamRuntime = $("#pipeline-run-runtime")?.value || "";
  const streamPayload = { inputs };
  if (streamRuntime) streamPayload.runtime = streamRuntime;
  try {
    const response = await fetch(`/api/pipelines/${encodeURIComponent(pipeline.id)}/stream`, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": state.csrf || "" },
      body: JSON.stringify(streamPayload),
    });
    if (!response.ok) {
      let message = `HTTP ${response.status}`;
      try { message = (await response.json()).error || message; } catch { /* ignore */ }
      throw new Error(message);
    }
    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    let savedRun = null;
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      let boundary = buffer.indexOf("\n\n");
      while (boundary >= 0) {
        const chunk = buffer.slice(0, boundary);
        buffer = buffer.slice(boundary + 2);
        boundary = buffer.indexOf("\n\n");
        const dataLine = chunk.split("\n").find((line) => line.startsWith("data:"));
        if (!dataLine) continue;
        let event;
        try { event = JSON.parse(dataLine.slice(5).trim()); } catch { continue; }
        if (event.type === "started") {
          pipelineStreamState.runId = event.run_id;
        } else if (event.type === "step_started") {
          progress.steps.push({ step_id: event.step_id, status: "pending" });
          renderProgress();
        } else if (event.type === "step_finished") {
          const existing = progress.steps.find((step) => step.step_id === event.step_id);
          if (existing) existing.status = event.status;
          else progress.steps.push({ step_id: event.step_id, status: event.status });
          renderProgress();
        } else if (event.type === "log") {
          progress.logs.push(event.log);
          renderProgress();
        } else if (event.type === "saved") {
          savedRun = event.run;
        } else if (event.type === "error") {
          progress.ok = false;
          toast(event.error || "Pipeline stream failed", "err");
        }
      }
    }
    if (savedRun) {
      state.pipelineResult = savedRun;
      state.pipelineResultPipelineId = pipeline.id;
      resultRoot.innerHTML = pipelineResultHtml(savedRun);
      bindPipelineResult(resultRoot, savedRun);
      toast(savedRun.ok ? "Pipeline passed" : "Pipeline failed", savedRun.ok ? "ok" : "err");
      refreshPipelineRuns(pipeline.id).catch(() => {});
      loadOverview().catch(() => {});
    } else if (pipelineStreamState?.events?.length) {
      resultRoot.innerHTML = `<div class="empty">${icon("alert")} Pipeline stream ended without a stored result.</div>`;
    }
  } catch (error) {
    resultRoot.innerHTML = `<div class="empty">${icon("alert")} ${esc(error.message)}</div>`;
    toast(error.message, "err");
  } finally {
    pipelineStreamState = null;
    if (button) {
      button.innerHTML = original;
      button.classList.remove("btn-danger");
    }
  }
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
