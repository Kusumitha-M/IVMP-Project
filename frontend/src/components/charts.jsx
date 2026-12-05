// Charts follow the dataviz method: thin marks, 4px rounded data-ends on the baseline, 2px lines, recessive grid,
// hover tooltips by default, direct labels where few, legend for >=2 series, a table view toggle.
import { useState } from "react";
import {
  Bar, BarChart, CartesianGrid, Cell, LabelList, Line, LineChart, ReferenceLine, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from "recharts";
import { BANDS, BAND_COLOR, INK, SERIES_1 } from "../lib/format";

const axis = { stroke: INK.axis, tick: { fill: INK.secondary, fontSize: 11 }, tickLine: false };

function TipBox({ active, payload, label, fmt }) {
  if (!active || !payload?.length) return null;
  return (
    <div className="rounded-md border border-black/10 bg-white px-2.5 py-1.5 text-xs shadow-sm">
      {label !== undefined && <div className="mb-0.5 font-medium">{label}</div>}
      {payload.map((p) => (
        <div key={p.dataKey} className="flex items-center gap-1.5 num">
          <span className="inline-block h-2 w-2 rounded-sm" style={{ background: p.payload?.fill || p.color || p.stroke }} />
          <span className="text-ink-muted">{p.name}:</span> <span>{fmt ? fmt(p.value) : p.value}</span>
        </div>
      ))}
    </div>
  );
}

export function TableToggle({ rows, columns, children }) {
  const [table, setTable] = useState(false);
  return (
    <div>
      <div className="mb-1 flex justify-end">
        <button className="text-xs text-ink-muted underline" onClick={() => setTable(!table)}>{table ? "Show chart" : "Show table"}</button>
      </div>
      {table ? (
        <div className="max-h-64 overflow-auto">
          <table className="w-full"><thead><tr>{columns.map((c) => <th key={c.key} className="th">{c.label}</th>)}</tr></thead>
            <tbody>{rows.map((r, i) => <tr key={i}>{columns.map((c) => <td key={c.key} className="td num">{r[c.key]}</td>)}</tr>)}</tbody></table>
        </div>
      ) : children}
    </div>
  );
}

export function BandBars({ counts, height = 200 }) {
  const data = BANDS.map((b) => ({ band: b, count: counts?.[b] || 0, fill: BAND_COLOR[b] }));
  return (
    <TableToggle rows={data} columns={[{ key: "band", label: "Band" }, { key: "count", label: "Open findings" }]}>
      <ResponsiveContainer width="100%" height={height}>
        <BarChart data={data} margin={{ top: 18, right: 8, left: -12, bottom: 0 }} barCategoryGap="28%">
          <CartesianGrid vertical={false} stroke={INK.grid} />
          <XAxis dataKey="band" {...axis} />
          <YAxis allowDecimals={false} {...axis} axisLine={false} />
          <Tooltip cursor={{ fill: "rgba(0,0,0,0.04)" }} content={<TipBox />} />
          <Bar dataKey="count" name="Open findings" radius={[4, 4, 0, 0]} isAnimationActive={false}>
            {data.map((d) => <Cell key={d.band} fill={d.fill} />)}
            <LabelList dataKey="count" position="top" fill={INK.primary} fontSize={11} />
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </TableToggle>
  );
}

export function TrendLine({ data, dataKey = "open", name = "Open findings", height = 220 }) {
  const rows = (data || []).map((d) => ({ ...d, label: d.date.slice(5) }));
  return (
    <TableToggle rows={rows} columns={[{ key: "date", label: "Date" }, { key: dataKey, label: name }, { key: "fixed", label: "Fixed that day" }]}>
      <ResponsiveContainer width="100%" height={height}>
        <LineChart data={rows} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
          <CartesianGrid vertical={false} stroke={INK.grid} />
          <XAxis dataKey="label" {...axis} minTickGap={24} />
          <YAxis allowDecimals={false} {...axis} axisLine={false} />
          <Tooltip cursor={{ stroke: INK.axis, strokeWidth: 1 }} content={<TipBox />} />
          <Line type="monotone" dataKey={dataKey} name={name} stroke={SERIES_1} strokeWidth={2} dot={false}
            activeDot={{ r: 4, stroke: "#fff", strokeWidth: 2 }} isAnimationActive={false} />
        </LineChart>
      </ResponsiveContainer>
    </TableToggle>
  );
}

export function Histogram({ data, height = 180 }) {
  return (
    <TableToggle rows={data || []} columns={[{ key: "bucket", label: "Score" }, { key: "count", label: "Findings" }]}>
      <ResponsiveContainer width="100%" height={height}>
        <BarChart data={data} margin={{ top: 8, right: 8, left: -12, bottom: 0 }} barCategoryGap={2}>
          <CartesianGrid vertical={false} stroke={INK.grid} />
          <XAxis dataKey="bucket" {...axis} interval={0} tickFormatter={(b) => String(b).split("-")[0]} />
          <YAxis allowDecimals={false} {...axis} axisLine={false} />
          <Tooltip cursor={{ fill: "rgba(0,0,0,0.04)" }} content={({ label, ...p }) => <TipBox {...p} label={`Score ${label}`} />} />
          <Bar dataKey="count" name="Findings" fill={SERIES_1} radius={[4, 4, 0, 0]} isAnimationActive={false} />
        </BarChart>
      </ResponsiveContainer>
    </TableToggle>
  );
}

// Diverging horizontal bars (blue <-> red, gray zero line): SHAP contributions in log-odds.
const POS = "#b42318", NEG = "#1b64be";
const signed = (v, d = 2) => (v >= 0 ? "+" : "") + v.toFixed(d);

// Value label at the outer end of each bar: right of positive bars, left of negative bars (never under the axis labels).
function EndLabel({ x, y, width, height, value }) {
  if (value === undefined || value === null) return null;
  const left = Math.min(x, x + width), right = Math.max(x, x + width);
  const neg = value < 0;
  return (
    <text x={neg ? left - 4 : right + 4} y={y + height / 2} dy="0.35em" textAnchor={neg ? "end" : "start"}
      fill={INK.secondary} fontSize={10}>{signed(value)}</text>
  );
}

export function ShapBars({ factors, height }) {
  const rows = (factors || []).map((f) => ({ name: f.label, value: f.shap, raw: f.value, fill: f.shap >= 0 ? POS : NEG }));
  const h = height || Math.max(140, rows.length * 30 + 30);
  const lo = Math.min(0, ...rows.map((r) => r.value)), hi = Math.max(0, ...rows.map((r) => r.value));
  const pad = (hi - lo || 1) * 0.2;  // room for the end labels on both sides
  const span = hi - lo + 2 * pad;
  const step = span > 6 ? 2 : span > 3 ? 1 : span > 1.2 ? 0.5 : span > 0.5 ? 0.2 : 0.1;  // round ticks that include 0
  const domain = [lo < 0 ? -Math.ceil((pad - lo) / step) * step : 0, hi > 0 ? Math.ceil((hi + pad) / step) * step : 0];
  const ticks = [];
  for (let t = domain[0]; t <= domain[1] + 1e-9; t += step) ticks.push(Math.round(t * 100) / 100);
  return (
    <TableToggle rows={rows.map((r) => ({ ...r, value: r.value.toFixed(3), raw: r.raw ?? "–" }))}
      columns={[{ key: "name", label: "Feature" }, { key: "raw", label: "Value" }, { key: "value", label: "SHAP (log-odds)" }]}>
      <ResponsiveContainer width="100%" height={h}>
        <BarChart data={rows} layout="vertical" margin={{ top: 4, right: 16, left: 8, bottom: 0 }} barCategoryGap={6}>
          <CartesianGrid horizontal={false} stroke={INK.grid} />
          <XAxis type="number" {...axis} domain={domain} ticks={ticks} tickFormatter={(v) => v.toFixed(1)} />
          <YAxis type="category" dataKey="name" width={190} {...axis} axisLine={false} />
          <ReferenceLine x={0} stroke={INK.axis} />
          <Tooltip cursor={{ fill: "rgba(0,0,0,0.04)" }} content={<TipBox fmt={(v) => signed(v, 3)} />} />
          <Bar dataKey="value" name="SHAP" radius={4} isAnimationActive={false}>
            {rows.map((r, i) => <Cell key={i} fill={r.fill} />)}
            <LabelList dataKey="value" content={<EndLabel />} />
          </Bar>
        </BarChart>
      </ResponsiveContainer>
      <div className="mt-1 flex gap-4 text-xs text-ink-muted">
        <span className="flex items-center gap-1"><span className="inline-block h-2 w-3 rounded-sm" style={{ background: POS }} />raises likelihood</span>
        <span className="flex items-center gap-1"><span className="inline-block h-2 w-3 rounded-sm" style={{ background: NEG }} />lowers likelihood</span>
      </div>
    </TableToggle>
  );
}

// Risk contribution of each formula component (single series, magnitude only).
export function ContributionBars({ contributions }) {
  const names = { P: "P · exploit likelihood", S: "S · severity", A: "A · asset criticality", E: "E · exposure", T: "T · threat intel", C: "C · controls (−)" };
  const rows = Object.entries(contributions || {}).map(([k, v]) => ({ name: names[k] || k, value: Number(v) }));
  return (
    <TableToggle rows={rows} columns={[{ key: "name", label: "Component" }, { key: "value", label: "Points" }]}>
      <ResponsiveContainer width="100%" height={rows.length * 30 + 30}>
        <BarChart data={rows} layout="vertical" margin={{ top: 4, right: 40, left: 8, bottom: 0 }} barCategoryGap={6}>
          <CartesianGrid horizontal={false} stroke={INK.grid} />
          <XAxis type="number" {...axis} />
          <YAxis type="category" dataKey="name" width={160} {...axis} axisLine={false} />
          <ReferenceLine x={0} stroke={INK.axis} />
          <Tooltip cursor={{ fill: "rgba(0,0,0,0.04)" }} content={<TipBox fmt={(v) => v.toFixed(1)} />} />
          <Bar dataKey="value" name="Points" fill={SERIES_1} radius={4} isAnimationActive={false}>
            <LabelList dataKey="value" position="right" fill={INK.secondary} fontSize={10} formatter={(v) => v.toFixed(1)} />
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </TableToggle>
  );
}
