"use strict";

function paramLabelText(param) {
  if (param.kind === "argument") return param.metavar || param.name;
  return param.long_opt || (param.opts && param.opts[0]) || param.name;
}

function paramTypeLabel(param) {
  if (param.is_flag) return "flag";
  const kind = (param.type && param.type.kind) || "str";
  if (param.kind === "argument" && param.nargs === -1) return `${kind} list`;
  if (param.multiple) return `${kind} ×`;
  return kind;
}

function fieldLabelHtml(param, prefix = "") {
  const text = paramLabelText(param);
  const required = param.required ? '<span class="req" title="Required">*</span>' : "";
  return `<div class="field-label"><span class="label-main"><code>${esc(text)}</code>${required}</span><span class="type-tag">${esc(paramTypeLabel(param))}</span></div>`;
}

function fieldErrorHtml() {
  return '<div class="field-error" aria-live="polite"></div>';
}

function multiRow(param, value = "") {
  const kind = (param.type && param.type.kind) || "str";
  const isNumber = kind === "int" || kind === "float";
  const inputType = isNumber ? "number" : "text";
  const step = kind === "float" ? 'step="any"' : isNumber ? 'step="1"' : "";
  const min = isNumber && param.type.min !== null && param.type.min !== undefined ? `min="${esc(param.type.min)}"` : "";
  const max = isNumber && param.type.max !== null && param.type.max !== undefined ? `max="${esc(param.type.max)}"` : "";
  const cls = kind === "path" ? ' class="mono-path"' : "";
  return `<div class="repeat-row"><input type="${inputType}"${cls} value="${esc(value ?? "")}" ${step} ${min} ${max} placeholder="${esc(param.metavar || kind)}"><button class="icon-btn" type="button" data-remove-multi title="Remove">${icon("x")}</button></div>`;
}

function paramField(param, defaults, prefix = "") {
  const value = defaults[param.name];
  const id = `${prefix}param-${param.name}`;
  const required = param.required ? '<span class="req">*</span>' : "";
  const type = param.type || { kind: "str" };
  const help = param.help ? `<span class="hint">${esc(param.help)}</span>` : "";
  const errorNode = fieldErrorHtml();
  const wide = param.kind === "argument" && (param.nargs === -1 || param.multiple) ? " wide" : "";

  if (param.is_flag) {
    return `<div class="field${wide}" data-field="${esc(param.name)}">
      <div class="field-label"><span class="label-main"><code>${esc(paramLabelText(param))}</code> ${required}</span><span class="type-tag">flag</span></div>
      <label class="switch" for="${id}"><input type="checkbox" id="${id}" data-param="${esc(param.name)}" data-flag="1" ${value ? "checked" : ""}><span class="switch-track"></span><span class="hint">${esc(param.help || "Enabled")}</span></label>
      ${errorNode}
    </div>`;
  }

  if (param.multiple && param.kind === "option" && type.kind === "choice") {
    const selected = new Set(Array.isArray(value) ? value.map(String) : []);
    return `<div class="field${wide}" data-field="${esc(param.name)}">
      <div class="field-label"><span class="label-main"><code>${esc(paramLabelText(param))}</code> ${required}</span><span class="type-tag">${esc(paramTypeLabel(param))}</span></div>
      <div class="choice-list" id="${id}" data-param="${esc(param.name)}" data-multiple="1" data-type="choice">
        ${(type.choices || []).map((choice) => `<label class="choice-pill"><input type="checkbox" value="${esc(choice)}" ${selected.has(String(choice)) ? "checked" : ""}><span>${esc(choice)}</span></label>`).join("")}
      </div>${help}${errorNode}
    </div>`;
  }

  if (param.multiple && param.kind === "option") {
    const items = Array.isArray(value) ? value : [];
    return `<div class="field${wide}" data-field="${esc(param.name)}">
      <div class="field-label"><span class="label-main"><code>${esc(paramLabelText(param))}</code> ${required}</span><span class="type-tag">${esc(paramTypeLabel(param))}</span></div>
      <div id="${id}" data-param="${esc(param.name)}" data-multiple="1" data-type="${esc(type.kind)}">
        ${(items.length ? items : [""]).map((item) => multiRow(param, item)).join("")}
      </div>
      <button class="btn btn-sm" type="button" data-add-multi="${esc(param.name)}" data-target="${id}" style="align-self:flex-start">${icon("plus")} Add value</button>
      ${help}${errorNode}
    </div>`;
  }

  if (param.kind === "argument" && param.nargs === -1) {
    const textValue = Array.isArray(value) ? value.join("\n") : value || "";
    return `<div class="field wide" data-field="${esc(param.name)}">
      <div class="field-label"><span class="label-main"><code>${esc(paramLabelText(param))}</code> ${required}</span><span class="type-tag">${esc(paramTypeLabel(param))}</span></div>
      <textarea id="${id}" data-param="${esc(param.name)}" data-lines="1" data-type="${esc(type.kind)}" placeholder="One value per line">${esc(textValue)}</textarea>
      <span class="hint">${esc(param.help || "One value per line.")}</span>${errorNode}
    </div>`;
  }

  if (type.kind === "choice") {
    const choices = type.choices || [];
    const selectedValue = String(value ?? "");
    return `<div class="field${wide}" data-field="${esc(param.name)}">
      ${fieldLabelHtml(param)}
      <select id="${id}" data-param="${esc(param.name)}" data-type="choice">
        ${param.required ? "" : '<option value="">—</option>'}
        ${choices.map((choice) => `<option value="${esc(choice)}" ${selectedValue === String(choice) ? "selected" : ""}>${esc(choice)}</option>`).join("")}
      </select>${help}${errorNode}
    </div>`;
  }

  if (type.kind === "bool") {
    return `<div class="field${wide}" data-field="${esc(param.name)}">
      ${fieldLabelHtml(param)}
      <select id="${id}" data-param="${esc(param.name)}" data-type="bool">
        <option value="">—</option>
        <option value="true" ${value === true || value === "true" ? "selected" : ""}>true</option>
        <option value="false" ${value === false || value === "false" ? "selected" : ""}>false</option>
      </select>${help}${errorNode}
    </div>`;
  }

  if (type.kind === "int" || type.kind === "float") {
    const min = type.min !== null && type.min !== undefined ? `min="${esc(type.min)}"` : "";
    const max = type.max !== null && type.max !== undefined ? `max="${esc(type.max)}"` : "";
    const step = type.kind === "float" ? 'step="any"' : 'step="1"';
    const hasRange = typeof type.min === "number" && typeof type.max === "number" && type.max > type.min && type.max - type.min <= 10000;
    let range = "";
    if (hasRange) {
      const current = value !== null && value !== undefined && value !== "" && Number.isFinite(Number(value)) ? Number(value) : type.min;
      const rangeStep = type.kind === "float" ? (type.max - type.min) / 100 : 1;
      range = `<input type="range" class="range-input" data-range="${esc(param.name)}" min="${esc(type.min)}" max="${esc(type.max)}" step="${rangeStep}" value="${esc(current)}" aria-label="${esc(paramLabelText(param))} slider">`;
    }
    return `<div class="field${wide}" data-field="${esc(param.name)}">
      ${fieldLabelHtml(param)}
      <input id="${id}" type="number" data-param="${esc(param.name)}" data-type="${esc(type.kind)}" value="${esc(value ?? "")}" ${step} ${min} ${max} placeholder="${esc(param.metavar || type.kind)}">
      ${range}${help}${errorNode}
    </div>`;
  }

  const inputType = param.secret ? "password" : "text";
  const cls = type.kind === "path" ? ' class="mono-path"' : "";
  const inputHtml = `<input id="${id}" type="${inputType}"${cls} data-param="${esc(param.name)}" data-type="${esc(type.kind)}" value="${esc(value ?? "")}" ${param.secret ? 'autocomplete="off"' : ""} placeholder="${esc(param.metavar || (type.kind === "path" ? "/path/to/file" : ""))}">`;
  const wrapped = param.secret
    ? `<div class="secret-wrap">${inputHtml}<button class="icon-btn" type="button" data-toggle-secret data-target="${id}" aria-label="Show value">${icon("eye")}</button></div>`
    : inputHtml;
  return `<div class="field${wide}" data-field="${esc(param.name)}">
    ${fieldLabelHtml(param)}
    ${wrapped}${help}${errorNode}
  </div>`;
}

function defaultValues(command, overrides = {}) {
  const values = {};
  for (const param of command.params) {
    if (param.hidden) continue;
    if (param.is_flag) {
      values[param.name] = Boolean(param.default);
    } else if (param.multiple) {
      values[param.name] = Array.isArray(param.default) ? param.default.slice() : [];
    } else if (param.name === "cycles" && command.long_running && (param.default === null || param.default === undefined || param.default === 0)) {
      values[param.name] = 1;
    } else if (param.default !== null && param.default !== undefined) {
      values[param.name] = param.default;
    }
  }
  for (const [key, value] of Object.entries(overrides || {})) {
    if (value !== undefined) values[key] = Array.isArray(value) ? value.slice() : value;
  }
  return values;
}

function commandFormFields(command, defaults, prefix = "", excludeParams = null) {
  const visible = command.params.filter((param) => !param.hidden && !(excludeParams && excludeParams.has(param.name)));
  if (!visible.length) return '<p class="faint">This command takes no arguments.</p>';
  return `<div class="form-grid">${visible.map((param) => paramField(param, defaults, prefix)).join("")}</div>`;
}

function shellQuote(value) {
  const text = String(value ?? "");
  if (/^[A-Za-z0-9_./:@%+=,-]+$/.test(text)) return text;
  return `'${text.replaceAll("'", "'\\''")}'`;
}

function runtimeSelectHtml(prefix = "", selected = "auto") {
  const available = Boolean(state.nativeAvailable);
  const options = [
    ["auto", "Auto (Rust if installed)"],
    ["native", "Rust native"],
    ["python", "Python fallback"],
  ];
  return `<label class="runtime-select" title="Accelerated helper runtime"><span class="faint">Runtime</span><select id="${prefix}runtime" data-runtime aria-label="Runtime">
    ${options.map(([value, label]) => `<option value="${value}" ${String(selected) === value ? "selected" : ""} ${value === "native" && !available ? 'disabled title="Install the nadzoring-native package to enable Rust"' : ""}>${label}</option>`).join("")}
  </select></label>`;
}

function buildCliCommand(command, values = {}, runtime = "auto") {
  const parts = ["nadzoring"];
  if (runtime && runtime !== "auto") parts.push("--runtime", runtime);
  parts.push(...(Array.isArray(command.path) && command.path.length ? command.path : String(command.id || "").split(/\s+/)));
  const ignored = new Set(["watch", "output", "save", "no_color", "proxy", "quiet", "verbose"]);
  const truthy = (value) => value === true || value === 1 || ["1", "true", "yes", "on"].includes(String(value).toLowerCase());
  for (const param of command.params || []) {
    if (param.hidden || ignored.has(param.name)) continue;
    const value = values[param.name];
    if (param.is_flag) {
      if (truthy(value) && param.long_opt) parts.push(param.long_opt);
      continue;
    }
    if (param.kind === "argument") {
      const items = Array.isArray(value) ? value : [value];
      for (const item of items) {
        if (item !== null && item !== undefined && String(item) !== "") parts.push(item);
      }
      continue;
    }
    const items = Array.isArray(value) ? value : [value];
    for (const item of items) {
      if (item !== null && item !== undefined && String(item) !== "" && param.long_opt) {
        parts.push(param.long_opt, item);
      }
    }
  }
  return parts.map(shellQuote).join(" ");
}

function commandForm(command, options = {}) {
  const prefix = options.prefix || "";
  const resultId = options.resultId || "result";
  const result = options.result || null;
  const defaults = defaultValues(command, options.values || {});
  return `
    <form class="command-form" id="${prefix}command-form" data-command="${esc(command.id)}" autocomplete="off">
      ${commandFormFields(command, defaults, prefix, options.excludeParams || null)}
      <div class="form-actions">
        <button class="btn btn-primary" type="submit" id="${prefix}run-command">${icon("play")} <span>${t("console.run")}</span></button>
        <button class="btn" type="button" id="${prefix}copy-cli">${icon("copy")} <span>${t("console.copyCli")}</span></button>
        <button class="btn" type="button" id="${prefix}add-pipeline">${icon("pipeline")} <span>${t("console.addPipeline")}</span></button>
        <button class="btn" type="button" id="${prefix}generate-report" ${command.supports_reports ? "" : 'disabled title="This command cannot generate reports"'}>${icon("report")} <span>${t("console.report")}</span></button>
        ${options.extraActions || ""}
        <span class="spacer"></span>${runtimeSelectHtml(prefix)}<span class="form-note">Ctrl/⌘ + Enter to run</span>
      </div>
    </form>
    <div id="${esc(resultId)}" class="result-root">${result ? resultHtml(result) : ""}</div>`;
}

function onFormClick(event) {
  const add = event.target.closest("[data-add-multi]");
  if (add) {
    const form = add.closest(".command-form");
    const command = form ? state.byId.get(form.dataset.command) : null;
    const param = command ? command.params.find((item) => item.name === add.dataset.addMulti) : null;
    const target = document.getElementById(add.dataset.target || "");
    if (param && target) target.insertAdjacentHTML("beforeend", multiRow(param, ""));
    return;
  }
  const remove = event.target.closest("[data-remove-multi]");
  if (remove) {
    const row = remove.closest(".repeat-row");
    const container = row ? row.parentElement : null;
    if (!row || !container) return;
    if (container.children.length > 1) row.remove();
    else {
      const input = $("input", row);
      if (input) input.value = "";
    }
  }
}

function onFormInput(event) {
  const target = event.target;
  const form = target.closest ? target.closest(".command-form") : null;
  if (!form) return;
  if (target.matches("[data-range]")) {
    const number = form.querySelector(`[data-param="${CSS.escape(target.dataset.range)}"]`);
    if (number) number.value = target.value;
  } else if (target.matches('input[type="number"][data-param]')) {
    const range = form.querySelector(`[data-range="${CSS.escape(target.dataset.param)}"]`);
    if (range && target.value !== "") range.value = target.value;
  }
}

function validateScalar(param, rawValue) {
  const text = String(rawValue ?? "").trim();
  if (!text) return { empty: true };
  const type = param.type || { kind: "str" };
  if (type.kind === "choice") {
    const choices = (type.choices || []).map(String);
    if (choices.includes(text)) return { value: text };
    if (type.case_sensitive === false) {
      const match = choices.find((choice) => choice.toLowerCase() === text.toLowerCase());
      if (match !== undefined) return { value: match };
    }
    return { error: `Choose one of: ${choices.join(", ")}` };
  }
  if (type.kind === "int") {
    if (!/^[+-]?\d+$/.test(text)) return { error: "Enter a whole number" };
    const number = Number(text);
    if (!Number.isSafeInteger(number)) return { error: "Integer is out of range" };
    if (type.min !== null && type.min !== undefined && number < type.min) return { error: `Minimum is ${type.min}` };
    if (type.max !== null && type.max !== undefined && number > type.max) return { error: `Maximum is ${type.max}` };
    return { value: number };
  }
  if (type.kind === "float") {
    const number = Number(text);
    if (!Number.isFinite(number)) return { error: "Enter a valid number" };
    if (type.min !== null && type.min !== undefined && number < type.min) return { error: `Minimum is ${type.min}` };
    if (type.max !== null && type.max !== undefined && number > type.max) return { error: `Maximum is ${type.max}` };
    return { value: number };
  }
  if (type.kind === "bool") {
    if (text === "true") return { value: true };
    if (text === "false") return { value: false };
    return { error: "Choose true or false" };
  }
  return { value: text };
}

function splitArgumentTokens(text) {
  return String(text ?? "")
    .split(/\r?\n/)
    .flatMap((line) => line.trim().split(/\s+/))
    .filter(Boolean);
}

function collectValues(command, root) {
  for (const field of $$(".field.has-error", root)) field.classList.remove("has-error");
  for (const node of $$(".field-error", root)) node.textContent = "";
  let firstError = "";
  let firstInvalid = null;
  const setError = (param, message) => {
    const field = root.querySelector(`[data-field="${CSS.escape(param.name)}"]`);
    if (field) {
      field.classList.add("has-error");
      const error = field.querySelector(".field-error");
      if (error) error.textContent = message;
      if (!firstInvalid) firstInvalid = field.querySelector("input, select, textarea");
    }
    if (!firstError) firstError = `${paramLabelText(param)}: ${message}`;
  };
  const values = {};
  for (const param of command.params) {
    if (param.hidden) continue;
    const node = root.querySelector(`[data-param="${CSS.escape(param.name)}"]`);
    if (!node) continue;
    if (param.is_flag) {
      values[param.name] = Boolean(node.checked);
      continue;
    }
    if (node.dataset.lines) {
      const lines = splitArgumentTokens(node.value);
      if (param.required && !lines.length) {
        setError(param, "At least one value is required");
        continue;
      }
      const parsed = [];
      for (const line of lines) {
        const result = validateScalar(param, line);
        if (result.error) {
          setError(param, `“${line}”: ${result.error}`);
          break;
        }
        if (!result.empty) parsed.push(result.value);
      }
      if (parsed.length) values[param.name] = parsed;
      continue;
    }
    if (node.dataset.multiple) {
      let rawValues = [];
      if (node.matches("select")) {
        rawValues = Array.from(node.selectedOptions).map((option) => option.value);
      } else {
        const checkboxes = $$('input[type="checkbox"]', node);
        rawValues = checkboxes.length
          ? checkboxes.filter((input) => input.checked).map((input) => input.value)
          : $$("input", node).map((input) => input.value.trim()).filter(Boolean);
      }
      const parsed = [];
      for (const item of rawValues) {
        const result = validateScalar({ ...param, required: false }, item);
        if (result.error) {
          setError(param, result.error);
          break;
        }
        if (!result.empty) parsed.push(result.value);
      }
      if (param.required && !parsed.length) {
        setError(param, "Select or add at least one value");
        continue;
      }
      if (parsed.length) values[param.name] = parsed;
      continue;
    }
    const result = validateScalar(param, node.value);
    if (result.empty) {
      if (param.required) setError(param, "This value is required");
      continue;
    }
    if (result.error) {
      setError(param, result.error);
      continue;
    }
    values[param.name] = result.value;
  }
  if (firstError) {
    if (firstInvalid) firstInvalid.focus();
    return { error: firstError };
  }
  return { values };
}

function exportFormatLabel(format) {
  const labels = {
    json: "JSON",
    csv: "CSV",
    markdown: "Markdown",
    yaml: "YAML",
    prometheus: "Prometheus",
    grafana: "Grafana",
  };
  return labels[format] || String(format || "").toUpperCase();
}

function exportFormatOptions() {
  const formats = state.exportFormats && state.exportFormats.length
    ? state.exportFormats
    : ["json", "csv", "markdown", "yaml", "prometheus", "grafana"];
  const preferred = state.preferences?.default_export_format || "json";
  return formats.map((format) => `<option value="${esc(format)}" ${format === preferred ? "selected" : ""}>${esc(exportFormatLabel(format))}</option>`).join("");
}

function resultColumns(data) {
  if (Array.isArray(data) && data.length && typeof data[0] === "object" && data[0] !== null) {
    return [...new Set(data.flatMap((row) => (row && typeof row === "object" ? Object.keys(row) : [])))].slice(0, 12);
  }
  if (!Array.isArray(data) && data && typeof data === "object") return ["key", "value"];
  return [];
}

function renderData(data, tableKey = "") {
  if (data === null || data === undefined) return '<div class="empty">No data.</div>';
  const rowLimit = Number(state.preferences?.table_rows) || 250;
  const keyAttr = tableKey ? ` data-table-key="${esc(tableKey)}"` : "";
  if (Array.isArray(data)) {
    if (!data.length) return '<div class="empty">No rows returned.</div>';
    if (typeof data[0] === "object" && data[0] !== null) {
      const keys = resultColumns(data);
      const rows = data.slice(0, rowLimit);
      const body = rows.map((row) => {
        const searchable = esc(JSON.stringify(row).toLowerCase());
        return `<tr data-result-row data-search="${searchable}">${keys.map((key) => `<td>${fmtCell(row ? row[key] : undefined)}</td>`).join("")}</tr>`;
      }).join("");
      return `<div class="table-wrap"><table class="result-table"${keyAttr}><thead><tr>${keys.map((key) => `<th>${esc(key)}</th>`).join("")}</tr></thead><tbody>${body}</tbody></table></div>${data.length > rowLimit ? `<div class="result-count">${t("result.showingFirst", { shown: rowLimit, total: data.length })}</div>` : ""}`;
    }
    return `<div class="table-wrap"><table class="result-table"${keyAttr}><tbody>${data.slice(0, rowLimit).map((item) => `<tr data-result-row data-search="${esc(String(item).toLowerCase())}"><td>${fmtCell(item)}</td></tr>`).join("")}</tbody></table></div>`;
  }
  if (typeof data === "object") {
    const rows = Object.entries(data).map(([key, value]) => `<tr data-result-row data-search="${esc(`${key} ${JSON.stringify(value)}`.toLowerCase())}"><th>${esc(key)}</th><td>${fmtCell(value)}</td></tr>`).join("");
    return `<div class="table-wrap"><table class="result-table"${keyAttr}><tbody>${rows}</tbody></table></div>`;
  }
  return `<div class="output-block" data-result-row data-search="${esc(String(data).toLowerCase())}"><pre>${esc(data)}</pre></div>`;
}

function resultHtml(result, options = {}) {
  const interactive = options.interactive !== false;
  const parsed = result.data !== null && result.data !== undefined;
  const command = state.byId.get(result.command);
  const canReport = Boolean(command && command.supports_reports);
  const columns = resultColumns(result.data);
  const tools = interactive
    ? `<div class="result-actions">
        <div class="result-action-group">
          <button class="btn btn-sm" type="button" data-copy-cli-result ${command ? "" : "disabled"}>${icon("terminal")} <span>${t("result.copyCli")}</span></button>
          <button class="btn btn-sm" type="button" data-copy-result>${icon("copy")} <span>${t("result.copyJson")}</span></button>
          <button class="btn btn-sm" type="button" data-download-result>${icon("download")} <span>${t("result.downloadJson")}</span></button>
        </div>
        <div class="result-action-group export-control">
          <select class="export-select" data-export-format aria-label="${esc(t("result.exportFormat"))}">${exportFormatOptions()}</select>
          <button class="btn btn-sm" type="button" data-export-result>${icon("download")} <span>${t("result.export")}</span></button>
        </div>
        <button class="btn btn-sm" type="button" data-save-result title="${esc(t("result.saveEncryptedHint"))}">${icon("shield")} <span>${t("result.saveEncrypted")}</span></button>
        <button class="btn btn-sm" type="button" data-report-result ${canReport ? "" : `disabled title="${esc(t("result.reportUnavailable"))}"`}>${icon("report")} <span>${t("console.report")}</span></button>
      </div>`
    : "";
  const jsonValue = parsed ? result.data : result.stdout;
  const jsonBlock = interactive && parsed
    ? `<details class="json-view"><summary>JSON</summary><div class="output-block"><pre>${esc(JSON.stringify(jsonValue, null, 2))}</pre></div></details>`
    : "";
  const rawBlock = parsed && result.stdout
    ? `<details class="stderr"><summary>Raw stdout</summary><div class="output-block"><pre>${esc(result.stdout)}</pre></div></details>`
    : "";
  const stderrBlock = result.stderr
    ? `<details class="stderr"><summary>stderr</summary><div class="output-block"><pre>${esc(result.stderr)}</pre></div></details>`
    : "";
  const columnSelect = columns.length
    ? `<select class="result-column-select" data-result-column aria-label="${esc(t("result.filterColumn"))}"><option value="">${esc(t("result.allColumns"))}</option>${columns.map((column, index) => `<option value="${index}">${esc(column)}</option>`).join("")}</select>`
    : "";
  const filterBar = interactive && parsed
    ? `<div class="result-tools"><div class="result-search-wrap">${icon("search")}<input class="result-search" data-result-filter type="search" placeholder="${esc(t("result.filter"))}" aria-label="${esc(t("result.filter"))}"></div>${columnSelect}<span class="result-count" data-result-count>${Array.isArray(result.data) ? `${result.data.length} ${esc(t("result.rows"))}` : ""}</span></div>`
    : "";
  const output = parsed
    ? renderData(result.data, `result:${result.command || "unknown"}`)
    : `<div class="output-block"><pre>${esc(result.stdout || result.stderr || t("result.noOutput"))}</pre></div>`;
  return `
    <div class="result-meta">
      ${statusBadge(result.ok, result.exit_code)}
      ${badge("muted", fmtMs(result.duration_ms))}
      ${result.timed_out ? badge("warn", t("result.timeout")) : ""}
      ${result.encrypted_result_id ? badge("ok", t("results.encryptedBadge")) : ""}
      <span class="faint mono">${esc(result.command)}</span>
    </div>
    ${result.error ? `<p class="badge err" style="display:inline-flex">${esc(result.error)}</p>` : ""}
    ${tools}
    ${filterBar}
    ${output}
    ${jsonBlock}${rawBlock}${stderrBlock}`;
}

async function saveResultEncrypted(result) {
  if (!result) return;
  try {
    const saved = await api("/api/results", { method: "POST", body: JSON.stringify({ result }) });
    toast(t("result.savedEncrypted"), "ok");
    if (typeof refreshSavedResults === "function") await refreshSavedResults();
    return saved;
  } catch (error) {
    toast(error.message, "err");
    return null;
  }
}

function applyResultFilter(root, rawQuery) {
  const query = String(rawQuery || "").trim().toLowerCase();
  const columnSelect = root.querySelector("[data-result-column]");
  const columnIndex = columnSelect && columnSelect.value !== "" ? Number(columnSelect.value) : null;
  const rows = $$("[data-result-row]", root);
  let visible = 0;
  for (const row of rows) {
    let haystack = row.dataset.search || row.textContent.toLowerCase();
    if (columnIndex !== null && Number.isInteger(columnIndex)) {
      const cell = row.cells?.[columnIndex];
      haystack = cell ? cell.textContent.toLowerCase() : "";
    }
    const match = !query || haystack.includes(query);
    row.classList.toggle("hidden", !match);
    if (match) visible += 1;
  }
  const counter = root.querySelector("[data-result-count]");
  if (counter) counter.textContent = query ? `${visible} / ${rows.length} ${t("result.rows")}` : `${rows.length} ${t("result.rows")}`;
}

function bindResultRoot(root, getResult, onReport) {
  if (!root || root.dataset.resultBound) return;
  root.dataset.resultBound = "1";
  if (typeof enhanceResizableTables === "function") enhanceResizableTables(root);
  root.addEventListener("click", (event) => {
    const result = getResult();
    if (!result) return;
    if (event.target.closest("[data-copy-cli-result]")) {
      const target = state.byId.get(result.command);
      if (!target) {
        toast(t("result.cliUnavailable"), "err");
        return;
      }
      copyText(buildCliCommand(target, result.values || {}));
      toast(t("console.cliCopied"), "ok");
      return;
    }
    if (event.target.closest("[data-copy-result]")) {
      copyText(JSON.stringify(result.data ?? result.stdout, null, 2));
      return;
    }
    if (event.target.closest("[data-download-result]")) {
      const safe = String(result.command || "result").replace(/[^a-z0-9_-]+/gi, "-").toLowerCase();
      downloadText(`nadzoring-${safe}.json`, JSON.stringify(result, null, 2));
      return;
    }
    if (event.target.closest("[data-export-result]")) {
      const select = root.querySelector("[data-export-format]");
      exportResult(result, select ? select.value : "json");
      return;
    }
    if (event.target.closest("[data-save-result]")) {
      saveResultEncrypted(result);
      return;
    }
    if (event.target.closest("[data-report-result]")) {
      if (onReport) onReport(result);
    }
  });
  root.addEventListener("input", (event) => {
    const input = event.target.closest("[data-result-filter]");
    if (!input) return;
    applyResultFilter(root, input.value);
  });
  root.addEventListener("change", (event) => {
    const select = event.target.closest("[data-result-column]");
    if (!select) return;
    applyResultFilter(root, root.querySelector("[data-result-filter]")?.value || "");
  });
  const initialInput = root.querySelector("[data-result-filter]");
  if (initialInput) applyResultFilter(root, initialInput.value);
}

async function exportResult(result, format) {
  if (!result) return;
  try {
    const payload = {
      command: result.command,
      ok: Boolean(result.ok),
      exit_code: result.exit_code,
      duration_ms: result.duration_ms,
      data: result.data,
      timed_out: Boolean(result.timed_out),
      error: result.error || null,
    };
    if (result.data === null || result.data === undefined) payload.stdout = result.stdout || "";
    const exported = await api("/api/export", {
      method: "POST",
      body: JSON.stringify({ format, result: payload }),
    });
    downloadText(exported.filename, exported.content, exported.content_type);
    toast(`Exported as ${exportFormatLabel(format)}`, "ok");
  } catch (error) {
    toast(error.message, "err");
  }
}

async function runCommandFromForm({ form, command, button, resultRoot, setResult, onSuccess }) {
  if (state.running) return;
  const collected = collectValues(command, form);
  if (collected.error) {
    toast(collected.error, "err");
    return;
  }
  state.running = true;
  const original = button ? button.innerHTML : "";
  if (button) {
    button.disabled = true;
    button.innerHTML = '<span class="spinner"></span> Running…';
  }
  if (resultRoot) resultRoot.innerHTML = `<div class="empty"><span class="spinner"></span> Executing ${esc(command.id)}…</div>`;
  try {
    const runtimeField = form.querySelector("[data-runtime]");
    const runtime = runtimeField ? runtimeField.value : "auto";
    const payload = { command: command.id, values: collected.values, runtime };
    const encryptToggle = resultRoot && resultRoot.id === "console-result" ? $("#console-encrypt-result") : null;
    if (encryptToggle) payload.encrypt = Boolean(encryptToggle.checked);
    const result = await api("/api/run", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    setResult?.(result);
    if (result.encrypted_result_id) {
      toast(t("result.savedEncrypted"), "ok");
      if (typeof refreshSavedResults === "function") refreshSavedResults();
    }
    if (resultRoot) {
      resultRoot.innerHTML = resultHtml(result);
      if (typeof enhanceResizableTables === "function") enhanceResizableTables(resultRoot);
      const filter = resultRoot.querySelector("[data-result-filter]");
      if (filter) applyResultFilter(resultRoot, filter.value);
    }
    if (typeof recordConsoleHistory === "function") recordConsoleHistory(command.id, collected.values);
    onSuccess?.(result);
    loadOverview().catch(() => {});
  } catch (error) {
    if (resultRoot) resultRoot.innerHTML = `<div class="empty">${icon("alert")} ${esc(error.message)}</div>`;
    toast(error.message, "err");
  } finally {
    state.running = false;
    if (button) {
      button.disabled = false;
      button.innerHTML = original;
    }
  }
}

function bindCommandForm({ form, command, prefix = "", resultRoot, getResult, setResult, onSuccess }) {
  if (!form) return;
  const button = form.querySelector(`#${prefix}run-command`);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    await runCommandFromForm({ form, command, button, resultRoot, setResult, onSuccess });
  });
  form.addEventListener("click", onFormClick);
  form.addEventListener("input", onFormInput);
  form.querySelector(`#${prefix}copy-cli`)?.addEventListener("click", () => {
    const collected = collectValues(command, form);
    if (collected.error) return toast(collected.error, "err");
    const runtime = form.querySelector("[data-runtime]")?.value || "auto";
    copyText(buildCliCommand(command, collected.values, runtime));
    toast(t("console.cliCopied"), "ok");
  });
  form.querySelector(`#${prefix}add-pipeline`)?.addEventListener("click", () => {
    const collected = collectValues(command, form);
    if (collected.error) return toast(collected.error, "err");
    openAddToPipeline(command.id, collected.values);
  });
  form.querySelector(`#${prefix}generate-report`)?.addEventListener("click", () => {
    const collected = collectValues(command, form);
    if (collected.error) return toast(collected.error, "err");
    openReportModal({ commandId: command.id, values: collected.values });
  });
  bindResultRoot(resultRoot, getResult, (result) => {
    const target = state.byId.get(result.command);
    if (target && target.supports_reports) openReportModal({ commandId: result.command, values: result.values || {} });
    else toast("This command cannot generate reports", "err");
  });
}
