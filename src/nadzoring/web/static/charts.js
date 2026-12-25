"use strict";

function chartAxisTime(timestamp) {
  const date = new Date(timestamp);
  if (Number.isNaN(date.getTime())) return "";
  return date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

function lineChart(series, chartType = "line") {
  const mode = ["line", "area", "bar"].includes(chartType) ? chartType : "line";
  const usable = [];
  for (const entry of series || []) {
    const points = (entry.points || [])
      .map((point, index) => ({
        ts: Date.parse(point.timestamp),
        index,
        latency: Number(point.latency_ms),
        status: point.status || "unknown",
        timestamp: point.timestamp || "",
      }))
      .filter((point) => Number.isFinite(point.latency));
    if (points.length) usable.push({ kind: entry.kind || "", target: entry.target || "", points });
  }
  if (!usable.length) {
    return '<div class="chart-empty">No latency samples yet. Run a monitor or availability check to populate the chart.</div>';
  }
  const allPoints = usable.flatMap((entry) => entry.points);
  const validTimes = allPoints.map((point) => point.ts).filter(Number.isFinite);
  const useTime = validTimes.length > 0;
  let xMin = useTime ? Math.min(...validTimes) : 0;
  let xMax = useTime ? Math.max(...validTimes) : 1;
  if (xMax === xMin) xMax = xMin + 1;
  const latencies = allPoints.map((point) => point.latency);
  let yMin = Math.min(...latencies);
  let yMax = Math.max(...latencies);
  if (yMin === yMax) {
    const pad = Math.max(1, Math.abs(yMin) * 0.1);
    yMin -= pad;
    yMax += pad;
  }
  const width = 560;
  const height = 195;
  const left = 42;
  const right = 12;
  const top = 12;
  const bottom = 24;
  const plotW = width - left - right;
  const plotH = height - top - bottom;
  const maxPoints = Math.max(...usable.map((entry) => entry.points.length), 2);
  const xFor = (point, position) => {
    if (useTime && Number.isFinite(point.ts)) {
      return left + ((point.ts - xMin) / (xMax - xMin)) * plotW;
    }
    return left + (position / Math.max(1, maxPoints - 1)) * plotW;
  };
  const yFor = (value) => top + plotH - ((value - yMin) / (yMax - yMin)) * plotH;
  const grid = [0, 0.33, 0.66, 1].map((fraction) => {
    const y = top + plotH * fraction;
    const labelValue = yMax - (yMax - yMin) * fraction;
    return `<line class="chart-grid-line" x1="${left}" y1="${y.toFixed(1)}" x2="${width - right}" y2="${y.toFixed(1)}"/>`
      + `<text class="chart-axis-text" x="${left - 6}" y="${(y + 3).toFixed(1)}" text-anchor="end">${esc(Math.round(labelValue))}</text>`;
  }).join("");
  const lines = usable.map((entry, seriesIndex) => {
    const cls = `s${Math.min(seriesIndex + 1, 4)}`;
    const color = `var(--chart-${Math.min(seriesIndex + 1, 4)})`;
    const points = entry.points.map((point, position) => ({ x: xFor(point, position), y: yFor(point.latency), raw: point }));
    const titles = points.map((point) => `<title>${esc(entry.kind)} ${esc(entry.target)} · ${esc(point.raw.latency)} ms · ${esc(point.raw.status)} · ${esc(fmtDate(point.raw.timestamp))}</title>`).join("");
    if (mode === "bar") {
      const barWidth = Math.max(2, Math.min(12, (plotW / Math.max(maxPoints, 2)) * 0.55));
      const bars = points.map((point) => `<rect class="chart-bar ${cls}" x="${(point.x - barWidth / 2).toFixed(1)}" y="${point.y.toFixed(1)}" width="${barWidth.toFixed(1)}" height="${Math.max(1, top + plotH - point.y).toFixed(1)}" rx="1.5" style="fill:${color}"><title>${esc(entry.kind)} ${esc(entry.target)} · ${esc(point.raw.latency)} ms · ${esc(point.raw.status)}</title></rect>`).join("");
      return bars;
    }
    const polyline = points.map((point) => `${point.x.toFixed(1)},${point.y.toFixed(1)}`).join(" ");
    const circles = points.map((point) => `<circle class="chart-point" cx="${point.x.toFixed(1)}" cy="${point.y.toFixed(1)}" r="${points.length > 80 ? 1.5 : 2.3}" style="fill:${color}"><title>${esc(entry.kind)} ${esc(entry.target)} · ${esc(point.raw.latency)} ms · ${esc(point.raw.status)} · ${esc(fmtDate(point.raw.timestamp))}</title></circle>`).join("");
    const area = mode === "area" && points.length > 1
      ? `<polygon class="chart-area ${cls}" points="${left},${(top + plotH).toFixed(1)} ${polyline} ${points[points.length - 1].x.toFixed(1)},${(top + plotH).toFixed(1)}" style="fill:${color}"/>`
      : "";
    return `${area}<polyline class="chart-line ${cls}" points="${polyline}"/>${circles}${titles ? "" : ""}`;
  }).join("");
  const firstLabel = useTime ? chartAxisTime(xMin) : "";
  const lastLabel = useTime ? chartAxisTime(xMax) : "";
  const legend = usable.slice(0, 8).map((entry, seriesIndex) => `<span><span class="chart-swatch s${Math.min(seriesIndex + 1, 4)}"></span>${esc(entry.kind)} ${esc(entry.target)}</span>`).join("");
  return `<div class="chart-wrap"><svg viewBox="0 0 ${width} ${height}" role="img" aria-label="Latency over time (${esc(mode)})">${grid}${lines}
    <text class="chart-axis-text" x="${left}" y="${height - 6}">${esc(firstLabel)}</text>
    <text class="chart-axis-text" x="${width - right}" y="${height - 6}" text-anchor="end">${esc(lastLabel)}</text></svg></div>
    <div class="chart-legend">${legend}</div>`;
}

function barChart(points) {
  const rows = (points || [])
    .filter((point) => Number.isFinite(Number(point.duration_ms)))
    .slice(-24);
  if (!rows.length) {
    return '<div class="chart-empty">No command runs yet. Execute a command to see durations.</div>';
  }
  const width = 560;
  const height = 175;
  const left = 42;
  const right = 12;
  const top = 12;
  const bottom = 24;
  const plotW = width - left - right;
  const plotH = height - top - bottom;
  const maxValue = Math.max(...rows.map((row) => Number(row.duration_ms)), 1);
  const slot = plotW / rows.length;
  const barWidth = Math.max(3, Math.min(18, slot * 0.62));
  const bars = rows.map((row, index) => {
    const value = Number(row.duration_ms);
    const barH = Math.max(1, (value / maxValue) * plotH);
    const x = left + index * slot + (slot - barWidth) / 2;
    const y = top + plotH - barH;
    const cls = `chart-bar ${row.ok ? "ok" : "err"}`;
    return `<rect class="${cls}" x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${barWidth.toFixed(1)}" height="${barH.toFixed(1)}" rx="1.5"><title>${esc(row.command)} · ${esc(fmtMs(value))} · ${row.ok ? "ok" : "failed"} · ${esc(fmtDate(row.timestamp))}</title></rect>`;
  }).join("");
  const grid = [0, 0.5, 1].map((fraction) => {
    const y = top + plotH * fraction;
    const labelValue = maxValue * (1 - fraction);
    return `<line class="chart-grid-line" x1="${left}" y1="${y.toFixed(1)}" x2="${width - right}" y2="${y.toFixed(1)}"/>`
      + `<text class="chart-axis-text" x="${left - 6}" y="${(y + 3).toFixed(1)}" text-anchor="end">${esc(Math.round(labelValue))}</text>`;
  }).join("");
  return `<div class="chart-wrap"><svg viewBox="0 0 ${width} ${height}" role="img" aria-label="Recent run durations">${grid}${bars}
    <text class="chart-axis-text" x="${left}" y="${height - 6}">${esc(fmtDate(rows[0].timestamp))}</text>
    <text class="chart-axis-text" x="${width - right}" y="${height - 6}" text-anchor="end">${esc(fmtDate(rows[rows.length - 1].timestamp))}</text></svg></div>`;
}

function statusBars(counts) {
  const source = counts || {};
  const order = ["ok", "degraded", "down", "error"];
  const keys = [...order.filter((key) => key in source), ...Object.keys(source).filter((key) => !order.includes(key))];
  const total = keys.reduce((sum, key) => sum + Number(source[key] || 0), 0);
  if (!total) return '<div class="chart-empty">No observation statuses yet.</div>';
  const rows = keys.map((key) => {
    const value = Number(source[key] || 0);
    if (!value) return "";
    const pct = Math.round((value / total) * 1000) / 10;
    const tone = ["ok", "degraded", "down", "error"].includes(key) ? key : "";
    return `<div class="status-row"><span>${esc(key)}</span><div class="status-track"><div class="status-fill ${tone}" style="width:${Math.max(pct, 1)}%"></div></div><span class="num">${value}</span></div>`;
  }).join("");
  return `<div class="status-bars">${rows}</div>`;
}
