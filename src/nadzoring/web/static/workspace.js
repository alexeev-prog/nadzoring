"use strict";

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
  const presetCommand = candidates.find((command) => command.id === preset.commandId);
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
  let activePresetCommand = presetCommand;
  const updateFormats = (preferred) => {
    const formats = currentCommand.report_formats || [];
    formatSelect.innerHTML = formats.map((fmt) => `<option value="${esc(fmt)}">${esc(fmt)}</option>`).join("");
    const desired = preferred || state.preferences?.default_report_format || "html";
    if (formats.includes(desired)) formatSelect.value = desired;
  };
  const renderFields = () => {
    const defaults = presetValues && activePresetCommand && activePresetCommand.id === currentCommand.id ? { ...defaultValues(currentCommand), ...presetValues } : defaultValues(currentCommand);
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
    activePresetCommand = null;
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
