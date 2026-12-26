"use strict";

const CRYPTO_NAME_POOL = [
  "Alice", "Bob", "Carol", "Dave", "Eve", "Frank", "Grace", "Heidi",
  "Ivan", "Judy", "Mallory", "Niaj", "Olivia", "Peggy", "Trent", "Victor",
];
const CRYPTO_HASHES = ["sha256", "sha384", "sha512"];

function cryptoT(key, params = {}, fallback = null) {
  if (typeof t !== "function") return fallback === null ? key : fallback;
  const translated = t(key, params);
  if (translated === key && fallback !== null) return fallback;
  return translated;
}

function cryptoRandomNames(count = 2) {
  const pool = [...CRYPTO_NAME_POOL];
  const picked = [];
  while (picked.length < count && pool.length) {
    const index = Math.floor(Math.random() * pool.length);
    picked.push(pool.splice(index, 1)[0]);
  }
  return picked;
}

function cryptoDefaultHash() {
  const preferred = state.preferences?.crypto_hash_algorithm;
  return CRYPTO_HASHES.includes(preferred) ? preferred : "sha256";
}

function cryptoScenarios() {
  const raw = state.uiState && state.uiState.cryptoScenarios;
  if (!Array.isArray(raw)) return [];
  return raw.filter((item) => item && typeof item === "object" && typeof item.id === "string").slice(0, 50).map((item) => {
    const names = Array.isArray(item.participants) && item.participants.length === 2
      ? item.participants.map((name) => String(name || "").trim().slice(0, 32))
      : ["Alice", "Bob"];
    return {
      id: String(item.id).slice(0, 64),
      name: String(item.name || "Scenario").trim().slice(0, 80) || "Scenario",
      participants: [names[0] || "Alice", names[1] || "Bob"],
      message: String(item.message ?? "Nadzoring secure handshake").slice(0, 500),
      hash_algorithm: CRYPTO_HASHES.includes(item.hash_algorithm) ? item.hash_algorithm : cryptoDefaultHash(),
    };
  });
}

function storeCryptoScenarios(scenarios) {
  persistUiState({ cryptoScenarios: scenarios.slice(0, 50) });
}

function cryptoSelectedScenario() {
  return cryptoScenarios().find((item) => item.id === state.cryptoScenarioId) || null;
}

function cryptoFormState() {
  if (!state.cryptoForm) {
    const [first, second] = cryptoRandomNames(2);
    state.cryptoForm = {
      participants: [first, second],
      message: "Nadzoring secure handshake",
      hash_algorithm: cryptoDefaultHash(),
    };
  }
  return state.cryptoForm;
}

function collectCryptoForm() {
  const form = cryptoFormState();
  const aliceInput = $("#crypto-alice");
  const bobInput = $("#crypto-bob");
  const messageInput = $("#crypto-message");
  const hashSelect = $("#crypto-hash");
  if (aliceInput && bobInput) form.participants = [aliceInput.value.trim(), bobInput.value.trim()];
  if (messageInput) form.message = messageInput.value;
  if (hashSelect) form.hash_algorithm = hashSelect.value;
  return form;
}

function cryptoOptions(values, selected) {
  const list = Array.isArray(values) && values.length ? values : [selected];
  return list.map((value) => `<option value="${esc(value)}" ${String(value) === String(selected) ? "selected" : ""}>${esc(value)}</option>`).join("");
}

async function loadCrypto() {
  const requests = [api("/api/crypto/status")];
  if (!state.cryptoTemplates) {
    requests.push(api("/api/pipelines/templates").then((data) => data.templates || []).catch(() => []));
  }
  const [status, templates] = await Promise.all(requests);
  state.cryptoStatus = status;
  if (templates) state.cryptoTemplates = templates;
}

function cryptoStatusDefaults() {
  const policy = state.cryptoStatus?.policy || {};
  const preferences = state.preferences || {};
  return {
    symmetric_ciphers: state.cryptoStatus?.algorithms?.symmetric_ciphers || ["aes-256-gcm", "chacha20-poly1305"],
    key_algorithms: state.cryptoStatus?.algorithms?.key_algorithms || ["rsa", "ec", "ed25519", "ed448"],
    ec_curves: state.cryptoStatus?.algorithms?.ec_curves || ["secp256r1", "secp384r1", "secp521r1"],
    hashes: state.cryptoStatus?.algorithms?.hashes || CRYPTO_HASHES,
    ssh_algorithms: state.cryptoStatus?.algorithms?.ssh_algorithms || ["ed25519", "rsa"],
    rsa_bits: state.cryptoStatus?.algorithms?.rsa_bits || [2048, 3072, 4096, 8192],
    policy,
    cipher: preferences.crypto_symmetric_cipher || "aes-256-gcm",
    keyAlgorithm: preferences.crypto_key_algorithm || "rsa",
    rsaBits: preferences.crypto_rsa_bits || 2048,
    curve: preferences.crypto_ec_curve || "secp256r1",
    hash: preferences.crypto_hash_algorithm || "sha256",
    sshAlgorithm: preferences.crypto_ssh_algorithm || "ed25519",
    certDays: preferences.crypto_cert_days || 365,
  };
}

function cryptoParticipantNames(result) {
  const names = {};
  for (const item of result?.participants || []) {
    if (item && item.id) names[item.id] = item.name || item.id;
  }
  return names;
}

function cryptoNodeLabel(node, result) {
  const fallback = node.label || node.kind || node.id || "";
  if (!node.label_key) return fallback;
  return cryptoT(node.label_key, { ...(node.label_params || {}), ...cryptoParticipantNames(result) }, fallback);
}

function cryptoNodeDetail(node, result) {
  const fallback = node.detail || "";
  if (!node.detail_key) return fallback;
  return cryptoT(node.detail_key, { ...(node.detail_params || {}), ...cryptoParticipantNames(result) }, fallback);
}

function cryptoEdgeLabel(edge, result) {
  const fallback = edge.label || "";
  if (!edge.label_key) return fallback;
  return cryptoT(edge.label_key, cryptoParticipantNames(result), fallback);
}

function cryptoWorkflowGraph(result) {
  const nodes = Array.isArray(result.nodes) ? result.nodes : [];
  if (!nodes.length) return `<div class="empty small-empty">${cryptoT("crypto.graph.empty", {}, "No workflow nodes.")}</div>`;
  const edges = Array.isArray(result.edges) ? result.edges : [];
  const names = cryptoParticipantNames(result);
  const width = 860;
  const boxW = 250;
  const boxH = 58;
  const rowH = 96;
  const top = 68;
  const leftX = 24;
  const rightX = width - 24 - boxW;
  const counters = { alice: 0, bob: 0, other: 0 };
  const positions = new Map();
  nodes.forEach((node) => {
    const lane = node.actor === "bob" ? "bob" : node.actor === "alice" ? "alice" : "other";
    const row = counters[lane]++;
    positions.set(node.id, {
      x: lane === "bob" ? rightX : leftX,
      y: top + row * rowH,
      node,
      lane,
    });
  });
  const maxRows = Math.max(counters.alice, counters.bob, counters.other, 1);
  const height = top + maxRows * rowH + 12;
  const aliceName = names.alice || cryptoT("crypto.role.sender", {}, "Sender");
  const bobName = names.bob || cryptoT("crypto.role.recipient", {}, "Recipient");
  const lanes = `
    <rect class="workflow-lane" x="12" y="12" width="${(width / 2) - 20}" height="${height - 24}" rx="12"/>
    <rect class="workflow-lane" x="${(width / 2) + 8}" y="12" width="${(width / 2) - 20}" height="${height - 24}" rx="12"/>
    <text class="workflow-lane-title" x="28" y="38">${esc(aliceName)} · ${esc(cryptoT("crypto.role.sender", {}, "Sender"))}</text>
    <text class="workflow-lane-title" x="${width - 28}" y="38" text-anchor="end">${esc(bobName)} · ${esc(cryptoT("crypto.role.recipient", {}, "Recipient"))}</text>`;
  const edgeMarkup = edges.map((edge) => {
    const from = positions.get(edge.from);
    const to = positions.get(edge.to);
    if (!from || !to) return "";
    const fromCenter = from.x + boxW / 2;
    const toCenter = to.x + boxW / 2;
    const startX = toCenter >= fromCenter ? from.x + boxW : from.x;
    const endX = toCenter >= fromCenter ? to.x : to.x + boxW;
    const startY = from.y + boxH / 2;
    const endY = to.y + boxH / 2;
    const bend = Math.max(42, Math.abs(endX - startX) * 0.32);
    const direction = endX >= startX ? 1 : -1;
    const path = `M ${startX} ${startY} C ${startX + bend * direction} ${startY}, ${endX - bend * direction} ${endY}, ${endX} ${endY}`;
    const label = cryptoEdgeLabel(edge, result);
    const labelX = (startX + endX) / 2;
    const labelY = (startY + endY) / 2 - 4;
    const labelW = Math.max(36, label.length * 5.5 + 12);
    return `<g class="workflow-edge-group"><path class="workflow-edge" d="${path}" marker-end="url(#crypto-arrow)"/><rect class="workflow-edge-label-bg" x="${(labelX - labelW / 2).toFixed(1)}" y="${(labelY - 10).toFixed(1)}" width="${labelW.toFixed(1)}" height="16" rx="8"/><text class="workflow-edge-label" x="${labelX.toFixed(1)}" y="${(labelY + 2).toFixed(1)}" text-anchor="middle">${esc(label)}</text></g>`;
  }).join("");
  const nodeMarkup = nodes.map((node) => {
    const position = positions.get(node.id);
    if (!position) return "";
    const label = cryptoNodeLabel(node, result);
    const detail = cryptoNodeDetail(node, result);
    return `<g class="workflow-node" transform="translate(${position.x}, ${position.y})">
      <title>${esc(`${label} · ${detail} · ${fmtMs(node.duration_ms)}`)}</title>
      <rect class="workflow-node-box" width="${boxW}" height="${boxH}" rx="10"/>
      <rect class="workflow-node-stripe ${esc(node.kind || "keygen")}" x="0" y="0" width="4" height="${boxH}" rx="2"/>
      <circle class="workflow-node-ring ${esc(node.kind || "keygen")}" cx="22" cy="${boxH / 2}" r="7"/>
      <circle class="workflow-node-core" cx="22" cy="${boxH / 2}" r="2.4"/>
      <text class="workflow-node-title" x="38" y="24">${esc(label.slice(0, 31))}</text>
      <text class="workflow-node-detail" x="38" y="43">${esc(detail.slice(0, 34))}</text>
      <text class="workflow-node-time" x="${boxW - 12}" y="22" text-anchor="end">${esc(fmtMs(node.duration_ms))}</text>
    </g>`;
  }).join("");
  return `<div class="chart-wrap workflow-graph-wrap">
    <svg class="workflow-graph" viewBox="0 0 ${width} ${height}" role="img" aria-label="${esc(cryptoT("crypto.graph.aria", {}, "Cryptographic workflow graph"))}">
      <defs><marker id="crypto-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 0 L 10 5 L 0 10 z" class="workflow-arrow-head"/></marker></defs>
      ${lanes}${edgeMarkup}${nodeMarkup}
    </svg>
  </div>`;
}

function cryptoTimingChart(chart, result = null) {
  const rows = (chart || []).filter((item) => Number.isFinite(Number(item.duration_ms)));
  if (!rows.length) return `<div class="chart-empty">${cryptoT("crypto.chart.empty", {}, "No timings recorded.")}</div>`;
  const maxValue = Math.max(...rows.map((item) => Number(item.duration_ms)), 0.001);
  const width = 640;
  const left = 215;
  const right = 76;
  const rowH = 32;
  const top = 24;
  const plotW = width - left - right;
  const height = top + rows.length * rowH + 8;
  const grid = [0, 0.5, 1].map((fraction) => {
    const x = left + plotW * fraction;
    return `<line class="chart-grid-line" x1="${x.toFixed(1)}" y1="${top - 4}" x2="${x.toFixed(1)}" y2="${height - 4}"/><text class="chart-axis-text" x="${x.toFixed(1)}" y="${top - 10}" text-anchor="middle">${esc(fmtMs(maxValue * fraction))}</text>`;
  }).join("");
  const bars = rows.map((item, index) => {
    const value = Number(item.duration_ms);
    const label = item.label_key ? cryptoT(item.label_key, { ...(item.label_params || {}), ...cryptoParticipantNames(result) }, item.label || "") : String(item.label || "");
    const barWidth = Math.max(2, (value / maxValue) * plotW);
    const y = top + index * rowH;
    return `<g><text class="chart-axis-text crypto-chart-label" x="${left - 10}" y="${y + 15}" text-anchor="end">${esc(label.slice(0, 32))}</text><rect class="chart-bar-track" x="${left}" y="${y + 4}" width="${plotW}" height="16" rx="5"/><rect class="chart-bar ok" x="${left}" y="${y + 4}" width="${barWidth.toFixed(1)}" height="16" rx="5"><title>${esc(label)} · ${esc(fmtMs(value))}</title></rect><text class="chart-axis-text" x="${Math.min(width - 8, left + barWidth + 6).toFixed(1)}" y="${y + 16}">${esc(fmtMs(value))}</text></g>`;
  }).join("");
  return `<div class="chart-wrap crypto-timing-wrap"><svg viewBox="0 0 ${width} ${height}" role="img" aria-label="${esc(cryptoT("crypto.chart.aria", {}, "Workflow step durations"))}">${grid}${bars}</svg></div>`;
}

function cryptoParticipantCards(result) {
  const participants = Array.isArray(result.participants) ? result.participants : [];
  return participants.map((participant) => `
    <article class="crypto-participant">
      <div class="crypto-participant-head">${icon("key")}<strong>${esc(participant.name)}</strong><span class="badge muted">${esc(participant.role_key ? cryptoT(participant.role_key, {}, participant.role || "") : (participant.role || ""))}</span></div>
      <div class="faint small">${esc(participant.algorithm || "")}</div>
      <div class="mono small">${esc(participant.fingerprint || "")}</div>
      <details class="json-view"><summary>${esc(cryptoT("crypto.preview.publicKey", {}, "Public key preview"))}</summary><pre>${esc(participant.public_key_preview || "")}</pre></details>
    </article>`).join("");
}

function cryptoPreviewHtml(result) {
  const preview = result.preview || {};
  const verified = Boolean(preview.verified);
  return `
    <div class="crypto-preview-grid">
      <div class="crypto-preview-row"><span>${esc(cryptoT("crypto.preview.message", {}, "Message"))}</span><code>${esc(preview.message || "")}</code></div>
      <div class="crypto-preview-row"><span>${esc(cryptoT("crypto.preview.hash", {}, "Hash algorithm"))}</span><span class="mono">${esc(preview.hash_algorithm || "")}</span></div>
      <div class="crypto-preview-row"><span>${esc(cryptoT("crypto.preview.ciphertext", {}, "Ciphertext preview"))}</span><code>${esc(preview.ciphertext_preview || "")}</code></div>
      <div class="crypto-preview-row"><span>${esc(cryptoT("crypto.preview.ciphertextLength", {}, "Ciphertext length"))}</span><span>${esc(preview.ciphertext_length ?? 0)} ${esc(cryptoT("crypto.preview.chars", {}, "chars"))}</span></div>
      <div class="crypto-preview-row"><span>${esc(cryptoT("crypto.preview.decrypted", {}, "Decrypted"))}</span><code>${esc(preview.decrypted || "")}</code></div>
      <div class="crypto-preview-row"><span>${esc(cryptoT("crypto.preview.signature", { algorithm: preview.signature_algorithm || "" }, "Signature"))}</span><code>${esc(preview.signature_preview || "")}</code></div>
      <div class="crypto-preview-row"><span>${esc(cryptoT("crypto.preview.verification", {}, "Verification"))}</span>${badge(verified ? "ok" : "err", verified ? cryptoT("crypto.preview.verified", {}, "verified") : cryptoT("crypto.preview.failed", {}, "failed"))}</div>
      <div class="crypto-preview-row"><span>${esc(cryptoT("crypto.preview.totalDuration", {}, "Total duration"))}</span><span>${esc(fmtMs(result.total_duration_ms))}</span></div>
    </div>`;
}

function cryptoWorkflowResultHtml(result) {
  if (!result) {
    return `<div class="empty">${icon("graph")}<p>${esc(cryptoT("crypto.workflow.empty", {}, "Run the cryptographic workflow to generate a visual graph and preview."))}</p></div>`;
  }
  const form = cryptoFormState();
  return `
    <div class="crypto-workflow-head">
      <div><strong>${esc(result.title || "")}</strong><span class="faint"> · ${esc(fmtDateLong(result.generated_at))}</span></div>
      <div class="page-actions">
        <button class="btn btn-sm" id="crypto-copy-json" type="button">${icon("copy")} <span>${esc(cryptoT("crypto.copyJson", {}, "Copy JSON"))}</span></button>
        <button class="btn btn-sm" id="crypto-download-json" type="button">${icon("download")} <span>${esc(cryptoT("crypto.downloadJson", {}, "Download JSON"))}</span></button>
      </div>
    </div>
    <div class="crypto-participants">${cryptoParticipantCards(result)}</div>
    <div class="crypto-workflow-layout">
      <div class="crypto-workflow-main">
        <section class="crypto-panel">
          <h3>${icon("graph")} ${esc(cryptoT("crypto.workflow.graph", {}, "Workflow graph"))}</h3>
          ${cryptoWorkflowGraph(result)}
          <div class="crypto-graph-legend"><span><i class="legend-dot keygen"></i>${esc(cryptoT("crypto.legend.keygen", {}, "key generation"))}</span><span><i class="legend-dot encrypt"></i>${esc(cryptoT("crypto.legend.encrypt", {}, "encryption"))}</span><span><i class="legend-dot sign"></i>${esc(cryptoT("crypto.legend.sign", {}, "signature"))}</span><span><i class="legend-dot verify"></i>${esc(cryptoT("crypto.legend.verify", {}, "verification"))}</span></div>
        </section>
        <section class="crypto-panel">
          <h3>${icon("chart")} ${esc(cryptoT("crypto.workflow.timings", {}, "Step timings"))}</h3>
          ${cryptoTimingChart(result.chart, result)}
        </section>
      </div>
      <div class="resize-handle crypto-preview-resize" id="crypto-preview-resize" role="separator" aria-orientation="vertical" tabindex="0" aria-label="${esc(cryptoT("crypto.preview.resize", {}, "Resize preview panel"))}"></div>
      <aside class="crypto-preview">
        <div class="crypto-preview-head"><h3>${icon("eye")} ${esc(cryptoT("crypto.preview.title", {}, "Data preview"))}</h3>${badge("muted", cryptoT("crypto.preview.noKeys", {}, "no private keys"))}</div>
        ${cryptoPreviewHtml(result)}
        <p class="faint small">${esc(cryptoT("crypto.preview.participants", {}, "Participants"))}: ${esc((result.participants || []).map((item) => item.name).join(" → "))} · ${esc(cryptoT("crypto.preview.hash", {}, "hash"))} ${esc(result.preview?.hash_algorithm || form.hash_algorithm)}</p>
      </aside>
    </div>`;
}

function cryptoScenarioBar() {
  const scenarios = cryptoScenarios();
  const selected = cryptoSelectedScenario();
  const options = [`<option value="">${esc(cryptoT("crypto.scenario.choose", {}, "Choose a scenario…"))}</option>`, ...scenarios.map((scenario) => `<option value="${esc(scenario.id)}" ${selected && selected.id === scenario.id ? "selected" : ""}>${esc(scenario.name)} · ${esc(scenario.participants[0])} → ${esc(scenario.participants[1])}</option>`)].join("");
  const disabled = selected ? "" : "disabled";
  return `
    <div class="crypto-scenario-bar">
      <div class="field crypto-scenario-field"><label for="crypto-scenario-select">${esc(cryptoT("crypto.scenario.label", {}, "Saved scenarios"))}</label><select id="crypto-scenario-select">${options}</select></div>
      <div class="form-actions crypto-scenario-actions">
        <button class="btn btn-sm" id="crypto-scenario-load" type="button" ${disabled}>${icon("play")} <span>${esc(cryptoT("crypto.scenario.load", {}, "Load"))}</span></button>
        <button class="btn btn-sm" id="crypto-scenario-save" type="button">${icon("save")} <span>${esc(cryptoT("crypto.scenario.save", {}, "Save current"))}</span></button>
        <button class="btn btn-sm" id="crypto-scenario-edit" type="button" ${disabled}>${icon("edit")} <span>${esc(cryptoT("crypto.scenario.edit", {}, "Edit"))}</span></button>
        <button class="btn btn-sm btn-danger" id="crypto-scenario-delete" type="button" ${disabled}>${icon("trash")} <span>${esc(cryptoT("crypto.scenario.delete", {}, "Delete"))}</span></button>
        <button class="btn btn-sm" id="crypto-scenario-new" type="button">${icon("plus")} <span>${esc(cryptoT("crypto.scenario.new", {}, "New"))}</span></button>
      </div>
    </div>`;
}

function cryptoWorkflowPanel() {
  const form = cryptoFormState();
  const defaults = cryptoStatusDefaults();
  const names = form.participants || ["Alice", "Bob"];
  return `
    <div class="card-body">
      <div class="auth-note" style="margin-bottom:12px">${icon("shield")}<span>${esc(cryptoT("crypto.workflow.note", {}, "Keys are generated in memory for each run; private keys are never returned by the API or written to the activity log. Save, edit and reuse scenarios below."))}</span></div>
      ${cryptoScenarioBar()}
      <div class="form-grid">
        <div class="field"><label for="crypto-alice"><span class="label-main">${esc(cryptoT("crypto.field.sender", {}, "Sender name"))}</span><span class="type-tag">${esc(cryptoT("crypto.field.firstParty", {}, "first party"))}</span></label><input id="crypto-alice" type="text" maxlength="32" value="${esc(names[0] || "")}" placeholder="Alice"></div>
        <div class="field"><label for="crypto-bob"><span class="label-main">${esc(cryptoT("crypto.field.recipient", {}, "Recipient name"))}</span><span class="type-tag">${esc(cryptoT("crypto.field.secondParty", {}, "second party"))}</span></label><input id="crypto-bob" type="text" maxlength="32" value="${esc(names[1] || "")}" placeholder="Bob"></div>
        <div class="field"><label for="crypto-message"><span class="label-main">${esc(cryptoT("crypto.field.message", {}, "Message"))}</span><span class="type-tag">${esc(cryptoT("crypto.field.max500", {}, "max 500 chars"))}</span></label><input id="crypto-message" type="text" maxlength="500" value="${esc(form.message || "")}"></div>
        <div class="field"><label for="crypto-hash"><span class="label-main">${esc(cryptoT("crypto.field.oaepHash", {}, "OAEP hash"))}</span></label><select id="crypto-hash">${cryptoOptions(defaults.hashes, form.hash_algorithm)}</select></div>
      </div>
      <div class="form-actions" style="margin-top:10px">
        <button class="btn" id="crypto-random-names" type="button">${icon("shuffle")} <span>${esc(cryptoT("crypto.button.randomNames", {}, "Random names"))}</span></button>
        <button class="btn btn-primary" id="crypto-run-workflow" type="button">${icon("play")} <span>${esc(cryptoT("crypto.button.run", {}, "Run workflow"))}</span></button>
        <button class="btn btn-ghost" id="crypto-refresh-status" type="button" title="${esc(cryptoT("common.refresh", {}, "Refresh"))}">${icon("refresh")}</button>
      </div>
      <div id="crypto-workflow-result" style="margin-top:14px">${cryptoWorkflowResultHtml(state.cryptoResult)}</div>
    </div>`;
}

function cryptoSymmetricPanel() {
  const defaults = cryptoStatusDefaults();
  return `
    <div class="card-body">
      <div class="form-grid">
        <div class="field wide"><label for="crypto-sym-input"><span class="label-main">${esc(cryptoT("crypto.symmetric.input", {}, "Text or token"))}</span><span class="type-tag">${esc(cryptoT("crypto.symmetric.tokenHint", {}, "nzsym:v1: token to decrypt"))}</span></label><textarea id="crypto-sym-input" rows="3" placeholder="${esc(cryptoT("crypto.symmetric.inputPlaceholder", {}, "Text to encrypt or nzsym:v1: token to decrypt"))}"></textarea></div>
        <div class="field"><label for="crypto-sym-passphrase">${esc(cryptoT("crypto.field.passphrase", {}, "Passphrase"))}</label><input id="crypto-sym-passphrase" type="password" autocomplete="off" placeholder="${esc(cryptoT("crypto.field.passphrase", {}, "Passphrase"))}"></div>
        <div class="field"><label for="crypto-sym-algorithm">${esc(cryptoT("crypto.field.cipher", {}, "Cipher"))}</label><select id="crypto-sym-algorithm">${cryptoOptions(defaults.symmetric_ciphers, defaults.cipher)}</select></div>
      </div>
      <div class="form-actions" style="margin-top:10px">
        <button class="btn btn-primary" id="crypto-sym-encrypt" type="button">${icon("lock")} <span>${esc(cryptoT("crypto.button.encrypt", {}, "Encrypt"))}</span></button>
        <button class="btn" id="crypto-sym-decrypt" type="button">${icon("key")} <span>${esc(cryptoT("crypto.button.decrypt", {}, "Decrypt"))}</span></button>
        <button class="btn" id="crypto-sym-copy" type="button">${icon("copy")} <span>${esc(cryptoT("crypto.button.copyOutput", {}, "Copy output"))}</span></button>
      </div>
      <div class="field wide" style="margin-top:10px"><label for="crypto-sym-output">${esc(cryptoT("crypto.field.result", {}, "Result"))}</label><textarea id="crypto-sym-output" rows="4" readonly placeholder="${esc(cryptoT("crypto.field.result", {}, "Result"))}"></textarea></div>
    </div>`;
}

function cryptoKeysPanel() {
  const defaults = cryptoStatusDefaults();
  return `
    <div class="card-body">
      <div class="crypto-tool-grid">
        <section class="crypto-subpanel">
          <h3>${icon("key")} ${esc(cryptoT("crypto.keys.keypair", {}, "Key pair & certificate"))}</h3>
          <div class="form-grid">
            <div class="field"><label for="crypto-key-algorithm">${esc(cryptoT("crypto.field.keyAlgorithm", {}, "Key algorithm"))}</label><select id="crypto-key-algorithm">${cryptoOptions(defaults.key_algorithms, defaults.keyAlgorithm)}</select></div>
            <div class="field"><label for="crypto-key-size">${esc(cryptoT("crypto.field.rsaBits", {}, "RSA key size"))}</label><select id="crypto-key-size">${cryptoOptions(defaults.rsa_bits, defaults.rsaBits)}</select></div>
            <div class="field"><label for="crypto-key-curve">${esc(cryptoT("crypto.field.curve", {}, "EC curve"))}</label><select id="crypto-key-curve">${cryptoOptions(defaults.ec_curves, defaults.curve)}</select></div>
            <div class="field"><label for="crypto-cert-hash">${esc(cryptoT("crypto.field.hash", {}, "Hash algorithm"))}</label><select id="crypto-cert-hash">${cryptoOptions(defaults.hashes, defaults.hash)}</select></div>
            <div class="field"><label for="crypto-cert-cn">${esc(cryptoT("crypto.field.commonName", {}, "Certificate common name"))}</label><input id="crypto-cert-cn" type="text" placeholder="example.com"></div>
            <div class="field"><label for="crypto-cert-san">${esc(cryptoT("crypto.field.san", {}, "SAN list (comma separated)"))}</label><input id="crypto-cert-san" type="text" placeholder="example.com, www.example.com"></div>
            <div class="field"><label for="crypto-cert-days">${esc(cryptoT("crypto.field.validityDays", {}, "Validity (days)"))}</label><input id="crypto-cert-days" type="number" min="1" max="3650" value="${esc(defaults.certDays)}"></div>
            <div class="field"><label for="crypto-cert-hostname">${esc(cryptoT("crypto.field.inspectHostname", {}, "Inspect hostname"))}</label><input id="crypto-cert-hostname" type="text" placeholder="${esc(cryptoT("crypto.field.optional", {}, "optional"))}"></div>
          </div>
          <div class="form-actions" style="margin-top:10px">
            <button class="btn btn-primary" id="crypto-keypair-btn" type="button">${icon("key")} <span>${esc(cryptoT("crypto.button.generateKeypair", {}, "Generate key pair"))}</span></button>
            <button class="btn" id="crypto-cert-btn" type="button">${icon("file")} <span>${esc(cryptoT("crypto.button.createCert", {}, "Create certificate"))}</span></button>
            <button class="btn" id="crypto-inspect-btn" type="button">${icon("search")} <span>${esc(cryptoT("crypto.button.inspectCert", {}, "Inspect certificate"))}</span></button>
            <button class="btn" id="crypto-keys-copy" type="button">${icon("copy")} <span>${esc(cryptoT("crypto.button.copyOutput", {}, "Copy output"))}</span></button>
          </div>
          <div class="field wide" style="margin-top:10px"><label for="crypto-cert-output">${esc(cryptoT("crypto.field.resultOrPem", {}, "Result / certificate PEM for inspection"))}</label><textarea id="crypto-cert-output" rows="7" placeholder="${esc(cryptoT("crypto.field.keyOutputPlaceholder", {}, "Generated key pair or certificate JSON"))}"></textarea></div>
        </section>
        <section class="crypto-subpanel">
          <h3>${icon("shield")} ${esc(cryptoT("crypto.asymmetric.title", {}, "Asymmetric encrypt / decrypt"))}</h3>
          <div class="form-grid">
            <div class="field wide"><label for="crypto-asym-text">${esc(cryptoT("crypto.asymmetric.text", {}, "Text or nzasym:v1: token"))}</label><textarea id="crypto-asym-text" rows="2" placeholder="${esc(cryptoT("crypto.asymmetric.textPlaceholder", {}, "Text to encrypt or nzasym:v1: token to decrypt"))}"></textarea></div>
            <div class="field"><label for="crypto-asym-hash">${esc(cryptoT("crypto.field.oaepHash", {}, "OAEP hash"))}</label><select id="crypto-asym-hash">${cryptoOptions(defaults.hashes, defaults.hash)}</select></div>
            <div class="field wide"><label for="crypto-asym-public">${esc(cryptoT("crypto.asymmetric.publicKey", {}, "RSA public key PEM"))}</label><textarea id="crypto-asym-public" rows="3" placeholder="-----BEGIN PUBLIC KEY-----"></textarea></div>
            <div class="field wide"><label for="crypto-asym-private">${esc(cryptoT("crypto.asymmetric.privateKey", {}, "RSA private key PEM"))}</label><textarea id="crypto-asym-private" rows="3" placeholder="-----BEGIN PRIVATE KEY-----"></textarea></div>
          </div>
          <div class="form-actions" style="margin-top:10px">
            <button class="btn btn-primary" id="crypto-asym-encrypt-btn" type="button">${icon("lock")} <span>${esc(cryptoT("crypto.button.encrypt", {}, "Encrypt"))}</span></button>
            <button class="btn" id="crypto-asym-decrypt-btn" type="button">${icon("key")} <span>${esc(cryptoT("crypto.button.decrypt", {}, "Decrypt"))}</span></button>
            <button class="btn" id="crypto-asym-copy" type="button">${icon("copy")} <span>${esc(cryptoT("crypto.button.copyOutput", {}, "Copy output"))}</span></button>
          </div>
          <div class="field wide" style="margin-top:10px"><label for="crypto-asym-output">${esc(cryptoT("crypto.field.result", {}, "Result"))}</label><textarea id="crypto-asym-output" rows="4" readonly placeholder="${esc(cryptoT("crypto.field.result", {}, "Result"))}"></textarea></div>
        </section>
      </div>
    </div>`;
}

function cryptoSignPanel() {
  const defaults = cryptoStatusDefaults();
  return `
    <div class="card-body">
      <div class="form-grid">
        <div class="field wide"><label for="crypto-sign-text">${esc(cryptoT("crypto.sign.text", {}, "Text to sign / verify"))}</label><textarea id="crypto-sign-text" rows="2">Nadzoring secure handshake</textarea></div>
        <div class="field"><label for="crypto-sign-hash">${esc(cryptoT("crypto.field.hash", {}, "Hash algorithm"))}</label><select id="crypto-sign-hash">${cryptoOptions(defaults.hashes, defaults.hash)}</select></div>
        <div class="field wide"><label for="crypto-sign-key">${esc(cryptoT("crypto.sign.key", {}, "Private key PEM (sign) / public key PEM (verify)"))}</label><textarea id="crypto-sign-key" rows="4" placeholder="-----BEGIN ...-----"></textarea></div>
        <div class="field wide"><label for="crypto-sign-signature">${esc(cryptoT("crypto.sign.signature", {}, "Signature (verify)"))}</label><textarea id="crypto-sign-signature" rows="2" placeholder="base64 signature"></textarea></div>
      </div>
      <div class="form-actions" style="margin-top:10px">
        <button class="btn btn-primary" id="crypto-sign-btn" type="button">${icon("key")} <span>${esc(cryptoT("crypto.button.sign", {}, "Sign"))}</span></button>
        <button class="btn" id="crypto-verify-btn" type="button">${icon("check-circle")} <span>${esc(cryptoT("crypto.button.verify", {}, "Verify"))}</span></button>
        <button class="btn" id="crypto-sign-copy" type="button">${icon("copy")} <span>${esc(cryptoT("crypto.button.copyOutput", {}, "Copy output"))}</span></button>
      </div>
      <div id="crypto-sign-result" class="empty small-empty" style="margin-top:10px">${esc(cryptoT("crypto.sign.empty", {}, "Signature and verification result appear here."))}</div>
    </div>`;
}

function cryptoSshPanel() {
  const defaults = cryptoStatusDefaults();
  return `
    <div class="card-body">
      <div class="form-grid">
        <div class="field"><label for="crypto-ssh-algorithm">${esc(cryptoT("crypto.field.sshAlgorithm", {}, "SSH algorithm"))}</label><select id="crypto-ssh-algorithm">${cryptoOptions(defaults.ssh_algorithms, defaults.sshAlgorithm)}</select></div>
        <div class="field"><label for="crypto-ssh-comment">${esc(cryptoT("crypto.field.comment", {}, "Comment"))}</label><input id="crypto-ssh-comment" type="text" placeholder="me@host"></div>
        <div class="field"><label for="crypto-ssh-key-size">${esc(cryptoT("crypto.field.rsaBits", {}, "RSA key size"))}</label><select id="crypto-ssh-key-size">${cryptoOptions(defaults.rsa_bits, defaults.rsaBits)}</select></div>
        <div class="field"><label for="crypto-random-bytes">${esc(cryptoT("crypto.field.randomBytes", {}, "Random bytes"))}</label><input id="crypto-random-bytes" type="number" min="1" max="1024" value="32"></div>
        <div class="field"><label for="crypto-random-encoding">${esc(cryptoT("crypto.field.randomEncoding", {}, "Random encoding"))}</label><select id="crypto-random-encoding"><option value="hex">hex</option><option value="base64">base64</option></select></div>
        <div class="field wide"><label for="crypto-ssh-public">${esc(cryptoT("crypto.field.publicKeyFingerprint", {}, "Public key for fingerprint"))}</label><textarea id="crypto-ssh-public" rows="2" placeholder="ssh-ed25519 AAAA... comment"></textarea></div>
      </div>
      <div class="form-actions" style="margin-top:10px">
        <button class="btn btn-primary" id="crypto-ssh-generate" type="button">${icon("key")} <span>${esc(cryptoT("crypto.button.generateSsh", {}, "Generate SSH key"))}</span></button>
        <button class="btn" id="crypto-ssh-fingerprint-btn" type="button">${icon("search")} <span>${esc(cryptoT("crypto.button.fingerprint", {}, "Fingerprint"))}</span></button>
        <button class="btn" id="crypto-random-btn" type="button">${icon("shuffle")} <span>${esc(cryptoT("crypto.button.random", {}, "Generate random"))}</span></button>
        <button class="btn" id="crypto-ssh-copy" type="button">${icon("copy")} <span>${esc(cryptoT("crypto.button.copyOutput", {}, "Copy output"))}</span></button>
      </div>
      <div class="field wide" style="margin-top:10px"><label for="crypto-ssh-output">${esc(cryptoT("crypto.field.result", {}, "Result"))}</label><textarea id="crypto-ssh-output" rows="7" readonly placeholder="${esc(cryptoT("crypto.ssh.placeholder", {}, "SSH key, fingerprint or random value"))}"></textarea></div>
    </div>`;
}

function cryptoPipelinesPanel() {
  const templates = (state.cryptoTemplates || []).filter((template) => /crypto/i.test(`${template.id || ""} ${template.name || ""}`));
  const cards = templates.map((template) => `
    <button class="template-card" type="button" data-crypto-template="${esc(template.id)}">
      <span class="template-card-head">${icon("pipeline")} <strong>${esc(template.name)}</strong></span>
      <span class="muted">${esc(template.description || "")}</span>
      <span class="faint">${esc(template.stages ?? 0)} ${esc(cryptoT("crypto.pipelines.stages", {}, "stages"))} · ${esc(template.steps ?? 0)} ${esc(cryptoT("crypto.pipelines.steps", {}, "steps"))}</span>
    </button>`).join("");
  return `
    <div class="card-body">
      <div class="auth-note" style="margin-bottom:12px">${icon("pipeline")}<span>${esc(cryptoT("crypto.pipelines.note", {}, "Cryptographic pipelines chain offline tools: key generation, certificates, hashing, secure randomness and TLS/SSH audits. Create a pipeline from a template or from the current workflow scenario."))}</span></div>
      <div class="page-actions" style="margin-bottom:10px">
        <button class="btn btn-primary" id="crypto-create-workflow-pipeline" type="button">${icon("plus")} <span>${esc(cryptoT("crypto.pipelines.create", {}, "Create pipeline from workflow"))}</span></button>
        <button class="btn" id="crypto-refresh-templates" type="button">${icon("refresh")} <span>${esc(cryptoT("crypto.pipelines.refresh", {}, "Refresh templates"))}</span></button>
        <a class="btn" href="#pipelines">${icon("pipeline")} <span>${esc(cryptoT("crypto.pipelines.open", {}, "Open pipelines"))}</span></a>
      </div>
      <div class="template-grid">${cards || `<div class="empty">${esc(cryptoT("crypto.pipelines.empty", {}, "No cryptographic pipeline templates are available."))}</div>`}</div>
      <div class="crypto-pipeline-note">
        <h3>${icon("graph")} ${esc(cryptoT("crypto.pipelines.workflowTitle", {}, "Interactive workflow"))}</h3>
        <p class="muted">${esc(cryptoT("crypto.pipelines.workflowNote", {}, "The Workflow tab runs a full Alice → Bob hybrid encryption, Ed25519 signing and verification scenario with random participant names, a graph, timings and a secret-free preview. Each run is recorded as a crypto event in the activity log."))}</p>
      </div>
    </div>`;
}

function renderCrypto() {
  setTitle("Cryptography");
  const ui = state.uiState || defaultUiState();
  const activeTab = ["workflow", "symmetric", "keys", "sign", "ssh", "pipelines"].includes(ui.cryptoTab) ? ui.cryptoTab : "workflow";
  const defaults = cryptoStatusDefaults();
  const policy = defaults.policy || {};
  const cryptoCount = (state.cryptoTemplates || []).filter((item) => /crypto/i.test(`${item.id} ${item.name}`)).length;
  const tabs = [
    ["workflow", cryptoT("crypto.tab.workflow", {}, "Workflow"), "graph"],
    ["symmetric", cryptoT("crypto.tab.symmetric", {}, "Symmetric"), "lock"],
    ["keys", cryptoT("crypto.tab.keys", {}, "Keys & certs"), "key"],
    ["sign", cryptoT("crypto.tab.sign", {}, "Sign & verify"), "shield"],
    ["ssh", cryptoT("crypto.tab.ssh", {}, "SSH & random"), "terminal"],
    ["pipelines", cryptoT("crypto.tab.pipelines", {}, "Pipelines"), "pipeline", cryptoCount || ""],
  ];
  $("#view").innerHTML = `
    <div class="page-head">
      <div><h1>${esc(cryptoT("crypto.title", {}, "Cryptography"))}</h1><p>${esc(cryptoT("crypto.subtitle", {}, "Visual Alice → Bob cryptography workflow with random participant names, graph, timing charts and secret-free preview, plus offline crypto tools, keys, certificates, asymmetric encryption and cryptographic pipelines."))}</p></div>
      <div class="page-actions">
        <button class="btn" id="crypto-page-refresh" type="button">${icon("refresh")} <span>${esc(cryptoT("common.refresh", {}, "Refresh"))}</span></button>
        <span class="badge ${policy.enabled ? "ok" : "muted"}">${icon("shield")} ${policy.enabled ? esc(cryptoT("crypto.policy.strict", {}, "strict crypto mode")) : esc(cryptoT("crypto.policy.standard", {}, "standard policy"))}</span>
      </div>
    </div>
    ${tabsHtml(tabs, activeTab, "data-crypto-tab", cryptoT("crypto.sections", {}, "Cryptography sections"))}
    <div class="crypto-tabs-content">
      <section class="card tab-panel ${activeTab === "workflow" ? "" : "hidden"}" data-tab-panel="workflow">
        <div class="card-head"><h2>${icon("graph")} ${esc(cryptoT("crypto.workflow.title", {}, "Cryptographic workflow"))}</h2><span class="faint">RSA-2048 OAEP + AES-256-GCM · Ed25519</span></div>
        ${cryptoWorkflowPanel()}
      </section>
      <section class="card tab-panel ${activeTab === "symmetric" ? "" : "hidden"}" data-tab-panel="symmetric">
        <div class="card-head"><h2>${icon("lock")} ${esc(cryptoT("crypto.symmetric.title", {}, "Symmetric encryption"))}</h2><span class="faint">scrypt KDF · authenticated cipher</span></div>
        ${cryptoSymmetricPanel()}
      </section>
      <section class="card tab-panel ${activeTab === "keys" ? "" : "hidden"}" data-tab-panel="keys">
        <div class="card-head"><h2>${icon("key")} ${esc(cryptoT("crypto.keys.title", {}, "Keys & certificates"))}</h2><span class="faint">RSA · EC · Ed25519 · Ed448</span></div>
        ${cryptoKeysPanel()}
      </section>
      <section class="card tab-panel ${activeTab === "sign" ? "" : "hidden"}" data-tab-panel="sign">
        <div class="card-head"><h2>${icon("shield")} ${esc(cryptoT("crypto.sign.title", {}, "Sign & verify"))}</h2><span class="faint">private key stays local</span></div>
        ${cryptoSignPanel()}
      </section>
      <section class="card tab-panel ${activeTab === "ssh" ? "" : "hidden"}" data-tab-panel="ssh">
        <div class="card-head"><h2>${icon("terminal")} ${esc(cryptoT("crypto.ssh.title", {}, "SSH keys & random"))}</h2><span class="faint">OpenSSH · CSPRNG</span></div>
        ${cryptoSshPanel()}
      </section>
      <section class="card tab-panel ${activeTab === "pipelines" ? "" : "hidden"}" data-tab-panel="pipelines">
        <div class="card-head"><h2>${icon("pipeline")} ${esc(cryptoT("crypto.pipelines.title", {}, "Cryptographic pipelines & workflows"))}</h2><span class="faint">CRYPTO templates</span></div>
        ${cryptoPipelinesPanel()}
      </section>
    </div>`;
  bindCryptoTabs(activeTab);
  bindCryptoEvents();
  if (!state.cryptoResult) runCryptoWorkflow({ silent: true }).catch(() => {});
}

function bindCryptoTabs(activeTab) {
  const view = $("#view");
  view?.querySelector(".tabs")?.addEventListener("click", (event) => {
    const tab = event.target.closest("[data-crypto-tab]");
    if (!tab) return;
    const key = tab.dataset.cryptoTab;
    persistUiState({ cryptoTab: key });
    showTabPanel(view, "data-crypto-tab", key);
  });
  showTabPanel(view, "data-crypto-tab", activeTab);
}

function setCryptoOutput(selector, value) {
  const node = $(selector);
  if (!node) return;
  node.value = typeof value === "string" ? value : JSON.stringify(value, null, 2);
}

function bindWorkflowResult(root) {
  $("#crypto-copy-json", root)?.addEventListener("click", () => { if (state.cryptoResult) copyText(JSON.stringify(state.cryptoResult, null, 2)); });
  $("#crypto-download-json", root)?.addEventListener("click", () => { if (state.cryptoResult) downloadText("crypto-workflow.json", JSON.stringify(state.cryptoResult, null, 2)); });
  bindSplitResize({
    handle: $("#crypto-preview-resize", root),
    container: root.querySelector(".crypto-workflow-layout"),
    cssVar: "--crypto-preview-width",
    stateKey: "cryptoPreviewWidth",
    min: 280,
    max: 620,
    fallback: 380,
  });
}

async function runCryptoWorkflow({ silent = false } = {}) {
  const form = collectCryptoForm();
  const payload = { participants: form.participants, message: form.message, hash_algorithm: form.hash_algorithm };
  const resultRoot = $("#crypto-workflow-result");
  const button = $("#crypto-run-workflow");
  if (button && !silent) {
    button.disabled = true;
    button.innerHTML = `<span class="spinner"></span> <span>${esc(cryptoT("crypto.button.running", {}, "Running…"))}</span>`;
  }
  if (resultRoot && !silent) resultRoot.innerHTML = `<div class="empty"><span class="spinner"></span> ${esc(cryptoT("crypto.workflow.running", {}, "Generating keys and running workflow…"))}</div>`;
  try {
    const result = await api("/api/crypto/workflow", { method: "POST", body: JSON.stringify(payload) });
    state.cryptoResult = result;
    if (resultRoot) {
      resultRoot.innerHTML = cryptoWorkflowResultHtml(result);
      bindWorkflowResult(resultRoot);
    }
    if (!silent) toast(cryptoT("crypto.workflow.completed", {}, "Crypto workflow completed"), "ok");
  } catch (error) {
    if (resultRoot && !silent) resultRoot.innerHTML = `<div class="empty">${icon("alert")} ${esc(error.message)}</div>`;
    if (!silent) toast(error.message, "err");
    throw error;
  } finally {
    if (button) {
      button.disabled = false;
      button.innerHTML = `${icon("play")} <span>${esc(cryptoT("crypto.button.run", {}, "Run workflow"))}</span>`;
    }
  }
}

function updateCryptoScenarioButtons() {
  const selected = Boolean(state.cryptoScenarioId && cryptoScenarios().some((item) => item.id === state.cryptoScenarioId));
  for (const id of ["crypto-scenario-load", "crypto-scenario-edit", "crypto-scenario-delete"]) {
    const button = document.getElementById(id);
    if (button) button.disabled = !selected;
  }
}

function openCryptoScenarioModal(scenario = null, { isEdit = false } = {}) {
  const form = collectCryptoForm();
  const defaults = cryptoStatusDefaults();
  const value = scenario || {
    name: `${form.participants[0] || "Alice"} → ${form.participants[1] || "Bob"}`,
    participants: form.participants || ["Alice", "Bob"],
    message: form.message || "Nadzoring secure handshake",
    hash_algorithm: form.hash_algorithm || cryptoDefaultHash(),
  };
  const body = openModal(isEdit ? cryptoT("crypto.scenario.modalEdit", {}, "Edit scenario") : cryptoT("crypto.scenario.modalSave", {}, "Save scenario"), `
    <div class="form-grid">
      <div class="field wide"><label for="scenario-name">${esc(cryptoT("crypto.scenario.name", {}, "Scenario name"))}</label><input id="scenario-name" type="text" maxlength="80" value="${esc(value.name || "")}" placeholder="Default handshake"></div>
      <div class="field"><label for="scenario-alice">${esc(cryptoT("crypto.field.sender", {}, "Sender name"))}</label><input id="scenario-alice" type="text" maxlength="32" value="${esc(value.participants?.[0] || "Alice")}"></div>
      <div class="field"><label for="scenario-bob">${esc(cryptoT("crypto.field.recipient", {}, "Recipient name"))}</label><input id="scenario-bob" type="text" maxlength="32" value="${esc(value.participants?.[1] || "Bob")}"></div>
      <div class="field wide"><label for="scenario-message">${esc(cryptoT("crypto.field.message", {}, "Message"))}</label><input id="scenario-message" type="text" maxlength="500" value="${esc(value.message || "")}"></div>
      <div class="field"><label for="scenario-hash">${esc(cryptoT("crypto.field.oaepHash", {}, "OAEP hash"))}</label><select id="scenario-hash">${cryptoOptions(defaults.hashes, value.hash_algorithm || cryptoDefaultHash())}</select></div>
    </div>
    <div class="modal-actions"><button class="btn" type="button" data-close>${esc(cryptoT("common.cancel", {}, "Cancel"))}</button><button class="btn btn-primary" type="button" id="confirm-crypto-scenario">${icon("check")} <span>${esc(cryptoT("common.save", {}, "Save"))}</span></button></div>`);
  $("#confirm-crypto-scenario", body).addEventListener("click", () => {
    const name = $("#scenario-name", body).value.trim();
    const alice = $("#scenario-alice", body).value.trim();
    const bob = $("#scenario-bob", body).value.trim();
    const message = $("#scenario-message", body).value;
    const hashAlgorithm = $("#scenario-hash", body).value;
    if (!name) return toast(cryptoT("crypto.scenario.nameRequired", {}, "Scenario name is required"), "err");
    if (!alice || !bob) return toast(cryptoT("crypto.scenario.participantsRequired", {}, "Both participant names are required"), "err");
    if (alice.toLocaleLowerCase() === bob.toLocaleLowerCase()) return toast(cryptoT("crypto.scenario.participantsDistinct", {}, "Participant names must be distinct"), "err");
    if (!message.trim()) return toast(cryptoT("crypto.scenario.messageRequired", {}, "Message must not be empty"), "err");
    const scenarios = cryptoScenarios();
    if (isEdit && scenario) {
      const index = scenarios.findIndex((item) => item.id === scenario.id);
      if (index < 0) return toast(cryptoT("crypto.scenario.missing", {}, "Scenario not found"), "err");
      scenarios[index] = { ...scenarios[index], name, participants: [alice, bob], message, hash_algorithm: hashAlgorithm };
      state.cryptoScenarioId = scenario.id;
    } else {
      const id = `scenario-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 7)}`;
      scenarios.unshift({ id, name, participants: [alice, bob], message, hash_algorithm: hashAlgorithm });
      state.cryptoScenarioId = id;
    }
    storeCryptoScenarios(scenarios);
    state.cryptoForm = { participants: [alice, bob], message, hash_algorithm: hashAlgorithm };
    closeModal();
    renderCrypto();
    toast(cryptoT("crypto.scenario.saved", {}, "Scenario saved"), "ok");
  });
}

async function createCryptoWorkflowPipeline() {
  const form = collectCryptoForm();
  const alice = form.participants?.[0] || "Alice";
  const bob = form.participants?.[1] || "Bob";
  const document = {
    version: 1,
    name: `Crypto workflow: ${alice} → ${bob}`,
    description: "Cryptographic workflow pipeline generated from the dashboard scenario",
    stop_on_error: true,
    timeout: 60,
    inputs: { message: form.message || "Nadzoring secure handshake" },
    variables: { source: "crypto-workflow", hash_algorithm: form.hash_algorithm || "sha256" },
    stages: [
      {
        name: "Integrity",
        description: "Hash the workflow message",
        steps: [{
          id: "hash",
          label: "Hash message",
          command: "security hash",
          values: { value: "{{inputs.message}}", algorithm: form.hash_algorithm || "sha256" },
          artifacts: [{ name: "hash.txt", content: "{{steps.hash.stdout}}" }],
        }],
      },
      {
        name: "Random",
        description: "Generate secure random bytes",
        steps: [{
          id: "random",
          label: "Generate random bytes",
          command: "crypto random",
          values: { num_bytes: 32, encoding: "hex" },
          artifacts: [{ name: "random-hex.txt", content: "{{steps.random.stdout}}" }],
        }],
      },
    ],
  };
  try {
    const created = await api("/api/pipelines", { method: "POST", body: JSON.stringify(document) });
    await loadPipelines();
    state.selectedPipelineId = created.id;
    state.pipelineResult = null;
    toast(cryptoT("crypto.pipelines.created", {}, "Crypto pipeline created"), "ok");
    navigate("#pipelines");
  } catch (error) {
    toast(error.message, "err");
  }
}

async function bindCryptoEvents() {
  const view = $("#view");
  if (!view) return;
  const select = $("#crypto-scenario-select");
  select?.addEventListener("change", () => {
    state.cryptoScenarioId = select.value || null;
    updateCryptoScenarioButtons();
  });
  $("#crypto-scenario-load")?.addEventListener("click", () => {
    const scenario = cryptoSelectedScenario();
    if (!scenario) return;
    state.cryptoForm = { participants: [...scenario.participants], message: scenario.message, hash_algorithm: scenario.hash_algorithm };
    state.cryptoResult = null;
    renderCrypto();
    toast(cryptoT("crypto.scenario.loaded", { name: scenario.name }, "Scenario loaded"), "ok");
  });
  $("#crypto-scenario-save")?.addEventListener("click", () => openCryptoScenarioModal(null, { isEdit: false }));
  $("#crypto-scenario-edit")?.addEventListener("click", () => {
    const scenario = cryptoSelectedScenario();
    if (scenario) openCryptoScenarioModal(scenario, { isEdit: true });
  });
  $("#crypto-scenario-delete")?.addEventListener("click", () => {
    const scenario = cryptoSelectedScenario();
    if (!scenario) return;
    if (!confirmDestructive(cryptoT("crypto.scenario.deleteConfirm", { name: scenario.name }, "Delete scenario?"))) return;
    storeCryptoScenarios(cryptoScenarios().filter((item) => item.id !== scenario.id));
    state.cryptoScenarioId = null;
    renderCrypto();
    toast(cryptoT("crypto.scenario.deleted", {}, "Scenario deleted"), "ok");
  });
  $("#crypto-scenario-new")?.addEventListener("click", () => {
    const [first, second] = cryptoRandomNames(2);
    state.cryptoForm = { participants: [first, second], message: "Nadzoring secure handshake", hash_algorithm: cryptoDefaultHash() };
    state.cryptoScenarioId = null;
    state.cryptoResult = null;
    renderCrypto();
  });
  updateCryptoScenarioButtons();
  $("#crypto-page-refresh")?.addEventListener("click", async () => {
    try {
      await loadCrypto();
      renderCrypto();
      toast(cryptoT("crypto.statusRefreshed", {}, "Crypto status refreshed"), "ok");
    } catch (error) {
      toast(error.message, "err");
    }
  });
  $("#crypto-random-names")?.addEventListener("click", () => {
    const [first, second] = cryptoRandomNames(2);
    const form = cryptoFormState();
    form.participants = [first, second];
    const alice = $("#crypto-alice");
    const bob = $("#crypto-bob");
    if (alice) alice.value = first;
    if (bob) bob.value = second;
  });
  $("#crypto-run-workflow")?.addEventListener("click", () => runCryptoWorkflow().catch(() => {}));
  $("#crypto-refresh-status")?.addEventListener("click", async () => {
    try {
      await loadCrypto();
      renderCrypto();
    } catch (error) {
      toast(error.message, "err");
    }
  });
  const workflowResult = $("#crypto-workflow-result");
  if (workflowResult) bindWorkflowResult(workflowResult);

  $("#crypto-sym-encrypt")?.addEventListener("click", async () => {
    const body = {
      text: $("#crypto-sym-input")?.value || "",
      passphrase: $("#crypto-sym-passphrase")?.value || "",
      algorithm: $("#crypto-sym-algorithm")?.value || undefined,
    };
    try {
      const data = await api("/api/crypto/encrypt", { method: "POST", body: JSON.stringify(body) });
      setCryptoOutput("#crypto-sym-output", data.token);
      toast(cryptoT("crypto.toast.encrypted", {}, "Encrypted"), "ok");
    } catch (error) { toast(error.message, "err"); }
  });
  $("#crypto-sym-decrypt")?.addEventListener("click", async () => {
    const token = (($("#crypto-sym-input")?.value || "") || ($("#crypto-sym-output")?.value || "")).trim();
    try {
      const data = await api("/api/crypto/decrypt", { method: "POST", body: JSON.stringify({ token, passphrase: $("#crypto-sym-passphrase")?.value || "" }) });
      setCryptoOutput("#crypto-sym-output", data.plaintext);
      toast(cryptoT("crypto.toast.decrypted", {}, "Decrypted"), "ok");
    } catch (error) { toast(error.message, "err"); }
  });
  $("#crypto-sym-copy")?.addEventListener("click", () => copyText($("#crypto-sym-output")?.value || ""));

  const keyPayload = () => ({
    algorithm: $("#crypto-key-algorithm")?.value || "rsa",
    key_size: Number($("#crypto-key-size")?.value || 2048),
    curve: $("#crypto-key-curve")?.value || "secp256r1",
  });
  $("#crypto-keypair-btn")?.addEventListener("click", async () => {
    try {
      const data = await api("/api/crypto/keypair", { method: "POST", body: JSON.stringify(keyPayload()) });
      setCryptoOutput("#crypto-cert-output", data.keypair || data);
      toast(cryptoT("crypto.toast.keypair", {}, "Key pair generated"), "ok");
    } catch (error) { toast(error.message, "err"); }
  });
  $("#crypto-cert-btn")?.addEventListener("click", async () => {
    const san = ($("#crypto-cert-san")?.value || "").split(",").map((item) => item.trim()).filter(Boolean);
    try {
      const data = await api("/api/crypto/certificate", {
        method: "POST",
        body: JSON.stringify({
          ...keyPayload(),
          common_name: ($("#crypto-cert-cn")?.value || "").trim(),
          ...(san.length ? { san } : {}),
          days: Number($("#crypto-cert-days")?.value || 365),
          hash_algorithm: $("#crypto-cert-hash")?.value || "sha256",
        }),
      });
      setCryptoOutput("#crypto-cert-output", data.certificate?.certificate_pem || data);
      toast(cryptoT("crypto.toast.certificate", {}, "Certificate created"), "ok");
    } catch (error) { toast(error.message, "err"); }
  });
  $("#crypto-inspect-btn")?.addEventListener("click", async () => {
    try {
      const hostname = ($("#crypto-cert-hostname")?.value || "").trim();
      const data = await api("/api/crypto/certificate/inspect", {
        method: "POST",
        body: JSON.stringify({
          certificate: $("#crypto-cert-output")?.value || "",
          ...(hostname ? { hostname } : {}),
        }),
      });
      setCryptoOutput("#crypto-cert-output", data.certificate);
      toast(cryptoT("crypto.toast.inspected", {}, "Certificate inspected"), "ok");
    } catch (error) { toast(error.message, "err"); }
  });
  $("#crypto-keys-copy")?.addEventListener("click", () => copyText($("#crypto-cert-output")?.value || ""));

  $("#crypto-asym-encrypt-btn")?.addEventListener("click", async () => {
    try {
      const data = await api("/api/crypto/encrypt-asymmetric", {
        method: "POST",
        body: JSON.stringify({
          text: $("#crypto-asym-text")?.value || "",
          public_key: $("#crypto-asym-public")?.value || "",
          hash_algorithm: $("#crypto-asym-hash")?.value || undefined,
        }),
      });
      setCryptoOutput("#crypto-asym-output", data.token);
      toast(cryptoT("crypto.toast.encrypted", {}, "Encrypted"), "ok");
    } catch (error) { toast(error.message, "err"); }
  });
  $("#crypto-asym-decrypt-btn")?.addEventListener("click", async () => {
    const token = (($("#crypto-asym-text")?.value || "").trim()) || (($("#crypto-asym-output")?.value || "").trim());
    try {
      const data = await api("/api/crypto/decrypt-asymmetric", {
        method: "POST",
        body: JSON.stringify({ token, private_key: $("#crypto-asym-private")?.value || "" }),
      });
      setCryptoOutput("#crypto-asym-output", data.plaintext);
      toast(cryptoT("crypto.toast.decrypted", {}, "Decrypted"), "ok");
    } catch (error) { toast(error.message, "err"); }
  });
  $("#crypto-asym-copy")?.addEventListener("click", () => copyText($("#crypto-asym-output")?.value || ""));

  const signResult = () => $("#crypto-sign-result");
  $("#crypto-sign-btn")?.addEventListener("click", async () => {
    try {
      const data = await api("/api/crypto/sign", {
        method: "POST",
        body: JSON.stringify({
          text: $("#crypto-sign-text")?.value || "",
          private_key: $("#crypto-sign-key")?.value || "",
          hash_algorithm: $("#crypto-sign-hash")?.value || "sha256",
        }),
      });
      const node = signResult();
      if (node) node.innerHTML = `<div class="output-block"><pre id="crypto-signature-value">${esc(data.signature)}</pre></div><button class="btn btn-sm" id="crypto-signature-copy" type="button">${icon("copy")} <span>${esc(cryptoT("crypto.button.copySignature", {}, "Copy signature"))}</span></button>`;
      $("#crypto-signature-copy")?.addEventListener("click", () => copyText(data.signature));
      const signatureField = $("#crypto-sign-signature");
      if (signatureField && !signatureField.value) signatureField.value = data.signature;
      toast(cryptoT("crypto.toast.signed", {}, "Data signed"), "ok");
    } catch (error) { toast(error.message, "err"); }
  });
  $("#crypto-verify-btn")?.addEventListener("click", async () => {
    try {
      const data = await api("/api/crypto/verify", {
        method: "POST",
        body: JSON.stringify({
          text: $("#crypto-sign-text")?.value || "",
          signature: $("#crypto-sign-signature")?.value || "",
          public_key: $("#crypto-sign-key")?.value || "",
          hash_algorithm: $("#crypto-sign-hash")?.value || "sha256",
        }),
      });
      const node = signResult();
      if (node) node.innerHTML = `<div class="result-meta">${badge(data.valid ? "ok" : "err", data.valid ? cryptoT("crypto.preview.verified", {}, "signature valid") : cryptoT("crypto.preview.failed", {}, "signature invalid"))} ${badge("muted", data.hash_algorithm)}</div>`;
      toast(data.valid ? cryptoT("crypto.toast.valid", {}, "Signature valid") : cryptoT("crypto.toast.invalid", {}, "Signature invalid"), data.valid ? "ok" : "err");
    } catch (error) { toast(error.message, "err"); }
  });
  $("#crypto-sign-copy")?.addEventListener("click", () => copyText(signResult()?.textContent || ""));

  $("#crypto-ssh-generate")?.addEventListener("click", async () => {
    try {
      const data = await api("/api/crypto/ssh-keypair", {
        method: "POST",
        body: JSON.stringify({
          algorithm: $("#crypto-ssh-algorithm")?.value || "ed25519",
          key_size: Number($("#crypto-ssh-key-size")?.value || 2048),
          comment: ($("#crypto-ssh-comment")?.value || "").trim() || undefined,
        }),
      });
      setCryptoOutput("#crypto-ssh-output", data.keypair || data);
      toast(cryptoT("crypto.toast.ssh", {}, "SSH key pair generated"), "ok");
    } catch (error) { toast(error.message, "err"); }
  });
  $("#crypto-ssh-fingerprint-btn")?.addEventListener("click", async () => {
    try {
      const data = await api("/api/crypto/ssh-fingerprint", { method: "POST", body: JSON.stringify({ public_key: $("#crypto-ssh-public")?.value || "" }) });
      setCryptoOutput("#crypto-ssh-output", data.fingerprint);
      toast(cryptoT("crypto.toast.fingerprint", {}, "Fingerprint computed"), "ok");
    } catch (error) { toast(error.message, "err"); }
  });
  $("#crypto-random-btn")?.addEventListener("click", async () => {
    try {
      const data = await api("/api/crypto/random", {
        method: "POST",
        body: JSON.stringify({
          bytes: Number($("#crypto-random-bytes")?.value || 32),
          encoding: $("#crypto-random-encoding")?.value || "hex",
        }),
      });
      setCryptoOutput("#crypto-ssh-output", data.value);
      toast(cryptoT("crypto.toast.random", {}, "Secure random generated"), "ok");
    } catch (error) { toast(error.message, "err"); }
  });
  $("#crypto-ssh-copy")?.addEventListener("click", () => copyText($("#crypto-ssh-output")?.value || ""));

  $("#crypto-refresh-templates")?.addEventListener("click", async () => {
    try {
      const data = await api("/api/pipelines/templates");
      state.cryptoTemplates = data.templates || [];
      renderCrypto();
    } catch (error) { toast(error.message, "err"); }
  });
  $("#crypto-create-workflow-pipeline")?.addEventListener("click", () => createCryptoWorkflowPipeline());
  view.querySelector(".template-grid")?.addEventListener("click", async (event) => {
    const templateButton = event.target.closest("[data-crypto-template]");
    if (!templateButton) return;
    try {
      const template = await api(`/api/pipelines/templates/${encodeURIComponent(templateButton.dataset.cryptoTemplate)}`);
      const created = await api("/api/pipelines", { method: "POST", body: JSON.stringify(template.pipeline) });
      await loadPipelines();
      state.selectedPipelineId = created.id;
      toast(cryptoT("crypto.pipelines.createdNamed", { name: created.name }, "Crypto pipeline created"), "ok");
      navigate("#pipelines");
    } catch (error) { toast(error.message, "err"); }
  });
}
