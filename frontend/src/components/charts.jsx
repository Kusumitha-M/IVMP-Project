// Themed charts (Recharts). Method: thin marks, 4px rounded data-ends, 2px lines, recessive hairline grid, hover tooltip
// on every chart, legend for >= 2 series, and a table view toggle on every chart so no value is colour- or hover-only.
// Colours come from the active Day/Night palette (lib/theme.jsx); every value plotted comes from the API.
import { useMemo, useState } from "react";
import {
  Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, LabelList, Line, LineChart, Pie, PieChart, ReferenceLine,
  ResponsiveContainer, Scatter, ScatterChart, Sector, Tooltip, XAxis, YAxis, ZAxis,
} from "recharts";
import { BANDS, fmtProb } from "../lib/format";
import { prefersReducedMotion, usePalette } from "../lib/theme";
import Icon from "./icons";
import { Empty } from "./ui";

const anim = () => ({ isAnimationActive: !prefersReducedMotion(), animationDuration: 700, animationEasing: "ease-out" });
const axisProps = (pal) => ({ stroke: pal.axis, tick: { fill: pal.faint, fontSize: 11 }, tickLine: false });
const shortDate = (d) => new Date(`${d}T00:00:00`).toLocaleDateString(undefined, { month: "short", day: "numeric" });

export function TipBox({ active, payload, label, fmt, title }) {
  if (!active || !payload?.length) return null;
  return (
    <div className="min-w-[140px] rounded-lg border border-line bg-surface px-3 py-2 text-xs shadow-pop">
      {(title || label !== undefined) && <div className="mb-1 font-semibold text-ink">{title || label}</div>}
      {payload.map((p) => (
        <div key={`${p.dataKey}-${p.name}`} className="flex items-center justify-between gap-4 py-0.5">
          <span className="flex items-center gap-1.5 text-ink-muted">
            <span className="inline-block h-2 w-2 rounded-sm" style={{ background: p.payload?.fill || p.color || p.stroke }} />{p.name}
          </span>
          <span className="num font-medium text-ink">{fmt ? fmt(p.value, p) : p.value}</span>
        </div>
      ))}
    </div>
  );
}

export function TableToggle({ rows, columns, children, caption }) {
  const [table, setTable] = useState(false);
  return (
    <div>
      <div className="-mt-1 mb-1 flex justify-end">
        <button className="inline-flex items-center gap-1 rounded-md px-1.5 py-0.5 text-[11px] font-medium text-ink-faint hover:bg-surface-3 hover:text-ink"
          onClick={() => setTable(!table)} aria-pressed={table}>
          <Icon name={table ? "activity" : "layers"} size={12} />{table ? "Show chart" : "Show table"}
        </button>
      </div>
      {table ? (
        <div className="table-wrap max-h-72 overflow-auto rounded-lg border border-line">
          <table aria-label={caption}><thead><tr>{columns.map((c) => <th key={c.key} className="th">{c.label}</th>)}</tr></thead>
            <tbody>{rows.map((r, i) => <tr key={i}>{columns.map((c) => <td key={c.key} className="td num">{r[c.key] ?? "–"}</td>)}</tr>)}</tbody></table>
        </div>
      ) : children}
    </div>
  );
}

export function Legend({ items, className = "" }) {
  return (
    <div className={`flex flex-wrap gap-x-4 gap-y-1 text-xs text-ink-muted ${className}`}>
      {items.map((it) => (
        <span key={it.label} className="inline-flex items-center gap-1.5">
          <span className={`inline-block ${it.line ? "h-0.5 w-3.5" : "h-2.5 w-2.5 rounded-sm"}`} style={{ background: it.color }} />
          {it.label}{it.value !== undefined && <span className="num font-medium text-ink">{it.value}</span>}
        </span>
      ))}
    </div>
  );
}

// ------------------------------------------------------------------------------------------------ A. severity donut
function ActiveSector(props) {
  const { cx, cy, innerRadius, outerRadius, startAngle, endAngle, fill } = props;
  return <Sector cx={cx} cy={cy} innerRadius={innerRadius - 2} outerRadius={outerRadius + 5} startAngle={startAngle} endAngle={endAngle} fill={fill} cornerRadius={4} />;
}

export function SeverityDonut({ counts, onSelect, height = 220, centerLabel = "Open" }) {
  const pal = usePalette();
  const [active, setActive] = useState(null);
  const data = BANDS.map((b) => ({ band: b, name: b, value: counts?.[b] || 0, fill: pal.severity[b] }));
  const total = data.reduce((s, d) => s + d.value, 0);
  if (!total) return <Empty icon="pie" title="No open findings" compact>Import a scan to see the severity mix.</Empty>;
  const shown = active !== null ? data[active] : null;
  return (
    <TableToggle caption="Open findings by severity" rows={data.map((d) => ({ ...d, pct: `${((100 * d.value) / total).toFixed(1)}%` }))}
      columns={[{ key: "band", label: "Severity" }, { key: "value", label: "Open findings" }, { key: "pct", label: "Share" }]}>
      <div className="flex flex-col items-center gap-4">
        <div className="relative shrink-0" style={{ width: height, height }}>
          <ResponsiveContainer width="100%" height="100%">
            <PieChart>
              <Pie data={data.filter((d) => d.value)} dataKey="value" nameKey="band" innerRadius="68%" outerRadius="92%" paddingAngle={2}
                cornerRadius={4} stroke={pal.surface} strokeWidth={2} startAngle={90} endAngle={-270}
                activeIndex={active === null ? undefined : data.filter((d) => d.value).findIndex((d) => d.band === data[active].band)}
                activeShape={ActiveSector} onMouseLeave={() => setActive(null)}
                onMouseEnter={(d) => setActive(BANDS.indexOf(d.band))} onClick={(d) => onSelect?.(d.band)}
                style={{ cursor: onSelect ? "pointer" : "default" }} {...anim()}>
                {data.filter((d) => d.value).map((d) => <Cell key={d.band} fill={d.fill} />)}
              </Pie>
            </PieChart>
          </ResponsiveContainer>
          <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
            <div className="text-3xl font-semibold tracking-tight text-ink">{(shown ? shown.value : total).toLocaleString()}</div>
            <div className="text-xs text-ink-faint">{shown ? `${shown.band} · ${((100 * shown.value) / total).toFixed(0)}%` : centerLabel}</div>
          </div>
        </div>
        <ul className="grid w-full min-w-0 grid-cols-2 gap-1">
          {data.map((d, i) => (
            <li key={d.band}>
              <button type="button" onClick={() => onSelect?.(d.band)} onMouseEnter={() => d.value && setActive(i)} onMouseLeave={() => setActive(null)}
                className={`flex w-full items-center gap-2 rounded-lg px-2.5 py-2 text-left text-sm transition ${active === i ? "bg-surface-3" : "hover:bg-surface-2"}`}>
                <span className="h-2.5 w-2.5 shrink-0 rounded-full" style={{ background: d.fill }} />
                <span className="min-w-0 flex-1 truncate text-ink-muted">{d.band}</span>
                <span className="num font-semibold text-ink">{d.value}</span>
                <span className="num text-[11px] text-ink-faint">{((100 * d.value) / total).toFixed(0)}%</span>
              </button>
            </li>
          ))}
        </ul>
      </div>
    </TableToggle>
  );
}

// ------------------------------------------------------------------------------------------------ B. risk trend area
export function RiskArea({ data, dataKey = "org_risk", name = "Organisation risk", height = 240, max = 100, threshold }) {
  const pal = usePalette();
  const rows = (data || []).map((d) => ({ ...d, label: shortDate(d.date) }));
  if (!rows.length) return <Empty icon="activity" title="No history yet" compact />;
  const gid = `ra-${dataKey}`;
  return (
    <TableToggle caption={name} rows={rows} columns={[{ key: "date", label: "Date" }, { key: dataKey, label: name }, { key: "open", label: "Open findings" }]}>
      <ResponsiveContainer width="100%" height={height}>
        <AreaChart data={rows} margin={{ top: 10, right: 12, left: -14, bottom: 0 }}>
          <defs>
            <linearGradient id={gid} x1="0" x2="0" y1="0" y2="1">
              <stop offset="0%" stopColor={pal.accent} stopOpacity={pal.mode === "dark" ? 0.45 : 0.3} />
              <stop offset="100%" stopColor={pal.accent} stopOpacity={0} />
            </linearGradient>
          </defs>
          <CartesianGrid vertical={false} stroke={pal.grid} />
          <XAxis dataKey="label" {...axisProps(pal)} minTickGap={28} />
          <YAxis {...axisProps(pal)} axisLine={false} domain={max ? [0, max] : ["auto", "auto"]} width={44} />
          {threshold && <ReferenceLine y={threshold.y} stroke={pal.severity.Critical} strokeOpacity={0.55}
            label={{ value: threshold.label, position: "insideTopRight", fill: pal.faint, fontSize: 10 }} />}
          <Tooltip cursor={{ stroke: pal.axis, strokeWidth: 1 }} content={<TipBox fmt={(v) => Number(v).toFixed(1)} />} />
          <Area type="monotone" dataKey={dataKey} name={name} stroke={pal.accent} strokeWidth={2} fill={`url(#${gid})`}
            activeDot={{ r: 4.5, stroke: pal.surface, strokeWidth: 2 }} {...anim()} />
        </AreaChart>
      </ResponsiveContainer>
    </TableToggle>
  );
}

// ------------------------------------------------------------------------------------------------ C. discovery timeline
export function DiscoveryChart({ data, height = 240 }) {
  const pal = usePalette();
  const rows = (data || []).map((d) => ({ ...d, label: shortDate(d.date) }));
  const sparse = rows.filter((r) => r.new || r.fixed).length <= 6;
  const series = [{ key: "new", name: "Discovered", color: pal.series[0] }, { key: "fixed", name: "Verified fixed", color: pal.series[1] }];
  return (
    <TableToggle caption="Discovered and fixed per day" rows={rows} columns={[{ key: "date", label: "Date" }, { key: "new", label: "Discovered" }, { key: "fixed", label: "Verified fixed" }]}>
      <Legend className="mb-2" items={series.map((s) => ({ label: s.name, color: s.color, line: true, value: rows.reduce((a, r) => a + (r[s.key] || 0), 0) }))} />
      <ResponsiveContainer width="100%" height={height}>
        <LineChart data={rows} margin={{ top: 8, right: 12, left: -14, bottom: 0 }}>
          <CartesianGrid vertical={false} stroke={pal.grid} />
          <XAxis dataKey="label" {...axisProps(pal)} minTickGap={28} />
          <YAxis allowDecimals={false} {...axisProps(pal)} axisLine={false} width={44} />
          <Tooltip cursor={{ stroke: pal.axis, strokeWidth: 1 }} content={<TipBox />} />
          {series.map((s) => (
            <Line key={s.key} type="monotone" dataKey={s.key} name={s.name} stroke={s.color} strokeWidth={2}
              dot={sparse ? { r: 3, fill: s.color, stroke: pal.surface, strokeWidth: 2 } : false}
              activeDot={{ r: 4.5, stroke: pal.surface, strokeWidth: 2 }} {...anim()} />
          ))}
        </LineChart>
      </ResponsiveContainer>
    </TableToggle>
  );
}

// ------------------------------------------------------------------------------------------------ D. CVSS distribution
export function CvssHistogram({ cvss, height = 230, onSelect }) {
  const pal = usePalette();
  if (!cvss || !cvss.scored) return <Empty icon="sliders" title="No CVSS scores" compact>None of the open findings carries a CVSS score yet.</Empty>;
  const color = (r) => (r === "None" ? pal.faint : pal.severity[r]);
  const rows = cvss.bins.map((b) => ({ ...b, fill: color(b.range) }));
  return (
    <TableToggle caption="CVSS distribution" rows={rows} columns={[{ key: "bucket", label: "CVSS" }, { key: "range", label: "Rating" }, { key: "count", label: "Open findings" }]}>
      <Legend className="mb-2" items={["Critical", "High", "Medium", "Low"].map((r) => ({ label: r, color: pal.severity[r], value: cvss.by_range[r] }))} />
      <ResponsiveContainer width="100%" height={height}>
        <BarChart data={rows} margin={{ top: 16, right: 8, left: -14, bottom: 0 }} barCategoryGap={3}>
          <CartesianGrid vertical={false} stroke={pal.grid} />
          <XAxis dataKey="from" {...axisProps(pal)} interval={0} />
          <YAxis allowDecimals={false} {...axisProps(pal)} axisLine={false} width={44} />
          <Tooltip cursor={{ fill: pal.cursor }} content={({ active, payload }) => (
            <TipBox active={active} payload={payload} title={payload?.[0] ? `CVSS ${payload[0].payload.bucket} · ${payload[0].payload.range}` : ""} />)} />
          <Bar dataKey="count" name="Open findings" radius={[4, 4, 0, 0]} onClick={(d) => onSelect?.(d)} style={{ cursor: onSelect ? "pointer" : "default" }} {...anim()}>
            {rows.map((r) => <Cell key={r.bucket} fill={r.fill} />)}
            <LabelList dataKey="count" position="top" fill={pal.muted} fontSize={10} formatter={(v) => (v ? v : "")} />
          </Bar>
        </BarChart>
      </ResponsiveContainer>
      <p className="mt-1 text-[11px] text-ink-faint">CVSS base score per open finding (NVD, else the scanner's score). {cvss.unscored ? `${cvss.unscored} finding(s) without a CVSS score are not shown.` : ""}</p>
    </TableToggle>
  );
}

// ------------------------------------------------------------------------------------------------ E. progress ring
export function ProgressRing({ value, total, size = 168, stroke = 14, label = "resolved", tone }) {
  const pal = usePalette();
  const pct = total ? value / total : 0;
  const r = (size - stroke) / 2, c = 2 * Math.PI * r;
  const color = tone || pal.success;
  return (
    <div className="relative" style={{ width: size, height: size }} role="img" aria-label={`${Math.round(pct * 100)}% ${label}`}>
      <svg width={size} height={size} className="-rotate-90">
        <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke={pal.track} strokeWidth={stroke} />
        <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke={color} strokeWidth={stroke} strokeLinecap="round"
          strokeDasharray={c} strokeDashoffset={c * (1 - pct)} style={{ transition: prefersReducedMotion() ? "none" : "stroke-dashoffset 1s cubic-bezier(.2,.7,.2,1)" }} />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <div className="text-3xl font-semibold tracking-tight">{total ? `${Math.round(pct * 100)}%` : "–"}</div>
        <div className="text-xs text-ink-faint">{label}</div>
      </div>
    </div>
  );
}

// ------------------------------------------------------------------------------------------------ F. top vulnerable assets
export function AssetStackedBars({ rows, onSelect }) {
  const pal = usePalette();
  if (!rows?.length) return <Empty icon="server" title="No vulnerable assets" compact />;
  const data = rows.map((r) => ({ ...r, label: r.name.length > 26 ? `${r.name.slice(0, 25)}…` : r.name }));
  const h = data.length * 38 + 34;
  return (
    <TableToggle caption="Top vulnerable assets" rows={data} columns={[{ key: "name", label: "Asset" }, ...BANDS.map((b) => ({ key: b, label: b })), { key: "open_findings", label: "Open" }]}>
      <Legend className="mb-2" items={BANDS.map((b) => ({ label: b, color: pal.severity[b] }))} />
      <ResponsiveContainer width="100%" height={h}>
        <BarChart data={data} layout="vertical" margin={{ top: 4, right: 36, left: 4, bottom: 0 }} barCategoryGap={9}>
          <CartesianGrid horizontal={false} stroke={pal.grid} />
          <XAxis type="number" allowDecimals={false} {...axisProps(pal)} />
          <YAxis type="category" dataKey="label" width={150} {...axisProps(pal)} axisLine={false} tick={{ fill: pal.muted, fontSize: 12 }} />
          <Tooltip cursor={{ fill: pal.cursor }} content={({ active, payload }) => (
            <TipBox active={active} payload={payload} title={payload?.[0]?.payload.name} />)} />
          {BANDS.map((b, i) => (
            <Bar key={b} dataKey={b} name={b} stackId="s" fill={pal.severity[b]} stroke={pal.surface} strokeWidth={1}
              radius={i === BANDS.length - 1 ? [0, 4, 4, 0] : 0} onClick={(d) => onSelect?.(d)} style={{ cursor: onSelect ? "pointer" : "default" }} {...anim()}>
              {i === BANDS.length - 1 && <LabelList dataKey="open_findings" content={({ x, y, width, height, value }) => (
                <text x={x + width + 8} y={y + height / 2} dy="0.35em" fill={pal.muted} fontSize={11} fontWeight={600}>{value}</text>)} />}
            </Bar>
          ))}
        </BarChart>
      </ResponsiveContainer>
    </TableToggle>
  );
}

// ------------------------------------------------------------------------------------------------ G. ML probability tiers
// Display tiers for the deployed probability P. The cut-offs are presentation bins, not model outputs.
export const P_TIERS = [
  { key: "kev", label: "Exploited (KEV)", test: (p) => p.source === "observed_kev", hint: "already in CISA KEV · P = 1.0" },
  { key: "t1", label: "≥ 10 %", test: (p) => p.p_final >= 0.1 },
  { key: "t2", label: "1 – 10 %", test: (p) => p.p_final >= 0.01 },
  { key: "t3", label: "0.1 – 1 %", test: (p) => p.p_final >= 0.001 },
  { key: "t4", label: "< 0.1 %", test: () => true },
];
export function tierOf(p) { return P_TIERS.find((t) => t.test(p)); }

export function TierBars({ preds, onSelect }) {
  const pal = usePalette();
  const rows = useMemo(() => {
    const counts = Object.fromEntries(P_TIERS.map((t) => [t.key, 0]));
    (preds || []).forEach((p) => { counts[tierOf(p).key] += 1; });
    const ramp = [...pal.ramp].reverse();
    return P_TIERS.map((t, i) => ({ ...t, count: counts[t.key], fill: t.key === "kev" ? pal.severity.Critical : ramp[i - 1] }));
  }, [preds, pal]);
  if (!preds?.length) return <Empty icon="brain" title="No predictions" compact>No CVEs in open findings to score.</Empty>;
  const max = Math.max(...rows.map((r) => r.count), 1);
  return (
    <TableToggle caption="CVEs per exploit-likelihood tier" rows={rows} columns={[{ key: "label", label: "Tier (P deployed)" }, { key: "count", label: "CVEs" }]}>
      <ul className="space-y-2.5">
        {rows.map((r) => (
          <li key={r.key}>
            <button type="button" className="group w-full text-left" onClick={() => onSelect?.(r)} title={r.hint || `P(KEV within 30 days) ${r.label}`}>
              <div className="mb-1 flex items-center justify-between text-xs">
                <span className="font-medium text-ink-muted group-hover:text-ink">{r.label}</span>
                <span className="num font-semibold text-ink">{r.count}</span>
              </div>
              <div className="h-2 overflow-hidden rounded-full bg-surface-3">
                <div className="h-full rounded-full transition-[width] duration-700" style={{ width: `${(100 * r.count) / max}%`, background: r.fill }} />
              </div>
            </button>
          </li>
        ))}
      </ul>
    </TableToggle>
  );
}

// ------------------------------------------------------------------------------------------------ H. EPSS vs CVSS scatter
const EPSS_FLOOR = 1e-4;
export function EpssCvssScatter({ preds, height = 300, onSelect }) {
  const pal = usePalette();
  const pts = (preds || []).filter((p) => p.cvss_score !== null && p.cvss_score !== undefined && p.epss_raw !== null && p.epss_raw !== undefined)
    .map((p) => ({ ...p, x: p.cvss_score, y: Math.max(EPSS_FLOOR, p.epss_raw), z: p.p_final }));
  const missing = (preds || []).length - pts.length;
  if (!pts.length) return <Empty icon="sparkles" title="Nothing to compare" compact>Needs CVEs with both a CVSS score and an EPSS score.</Empty>;
  const kev = pts.filter((p) => p.source === "observed_kev"), rest = pts.filter((p) => p.source !== "observed_kev");
  const tip = ({ active, payload }) => {
    if (!active || !payload?.length) return null;
    const p = payload[0].payload;
    return (
      <div className="rounded-lg border border-line bg-surface px-3 py-2 text-xs shadow-pop">
        <div className="mb-1 font-semibold">{p.cve_id}</div>
        <div className="grid grid-cols-[auto_auto] gap-x-4 gap-y-0.5 num">
          <span className="text-ink-muted">CVSS</span><span>{p.cvss_score}</span>
          <span className="text-ink-muted">EPSS</span><span>{p.epss_raw.toFixed(5)}</span>
          <span className="text-ink-muted">P (deployed)</span><span>{fmtProb(p.p_final)}</span>
          <span className="text-ink-muted">CISA KEV</span><span>{p.source === "observed_kev" ? "listed" : "no"}</span>
        </div>
      </div>
    );
  };
  return (
    <TableToggle caption="EPSS versus CVSS" rows={pts.map((p) => ({ cve: p.cve_id, cvss: p.cvss_score, epss: p.epss_raw.toFixed(5), p: fmtProb(p.p_final), kev: p.source === "observed_kev" ? "yes" : "no" }))}
      columns={[{ key: "cve", label: "CVE" }, { key: "cvss", label: "CVSS" }, { key: "epss", label: "EPSS" }, { key: "p", label: "P (deployed)" }, { key: "kev", label: "KEV" }]}>
      <Legend className="mb-2" items={[{ label: "In CISA KEV", color: pal.severity.Critical, value: kev.length }, { label: "Not in KEV", color: pal.series[0], value: rest.length }]} />
      <ResponsiveContainer width="100%" height={height}>
        <ScatterChart margin={{ top: 8, right: 16, left: 0, bottom: 14 }}>
          <CartesianGrid stroke={pal.grid} />
          <XAxis type="number" dataKey="x" name="CVSS" domain={[0, 10]} ticks={[0, 2, 4, 6, 8, 10]} {...axisProps(pal)}
            label={{ value: "CVSS base score (severity)", position: "insideBottom", offset: -8, fill: pal.faint, fontSize: 11 }} />
          <YAxis type="number" dataKey="y" name="EPSS" scale="log" domain={[EPSS_FLOOR, 1]} ticks={[0.0001, 0.001, 0.01, 0.1, 1]} allowDataOverflow
            tickFormatter={(v) => (v >= 0.01 ? `${v * 100}%` : `${+(v * 100).toPrecision(1)}%`)} {...axisProps(pal)} axisLine={false} width={52}
            label={{ value: "EPSS (log)", angle: -90, position: "insideLeft", offset: 12, fill: pal.faint, fontSize: 11 }} />
          <ZAxis type="number" dataKey="z" range={[40, 40]} />
          <ReferenceLine x={7} stroke={pal.axis} strokeDasharray="0" />
          <Tooltip cursor={{ stroke: pal.axis }} content={tip} />
          <Scatter name="Not in KEV" data={rest} fill={pal.series[0]} fillOpacity={0.75} stroke={pal.surface} strokeWidth={1.5} onClick={(d) => onSelect?.(d)} {...anim()} />
          <Scatter name="In CISA KEV" data={kev} fill={pal.severity.Critical} stroke={pal.surface} strokeWidth={1.5} onClick={(d) => onSelect?.(d)} {...anim()} />
        </ScatterChart>
      </ResponsiveContainer>
      <p className="text-[11px] text-ink-faint">Each dot is a CVE in your open findings. Vertical line: CVSS 7 (High). EPSS below 0.01 % is drawn on the bottom edge.{missing ? ` ${missing} CVE(s) lack a CVSS or EPSS score and are not shown.` : ""}</p>
    </TableToggle>
  );
}

// ------------------------------------------------------------------------------------------------ simple bars
export function BandBars({ counts, height = 200 }) {
  const pal = usePalette();
  const data = BANDS.map((b) => ({ band: b, count: counts?.[b] || 0, fill: pal.severity[b] }));
  return (
    <TableToggle caption="Open findings by band" rows={data} columns={[{ key: "band", label: "Band" }, { key: "count", label: "Open findings" }]}>
      <ResponsiveContainer width="100%" height={height}>
        <BarChart data={data} margin={{ top: 18, right: 8, left: -14, bottom: 0 }} barCategoryGap="28%">
          <CartesianGrid vertical={false} stroke={pal.grid} />
          <XAxis dataKey="band" {...axisProps(pal)} />
          <YAxis allowDecimals={false} {...axisProps(pal)} axisLine={false} width={44} />
          <Tooltip cursor={{ fill: pal.cursor }} content={<TipBox />} />
          <Bar dataKey="count" name="Open findings" radius={[4, 4, 0, 0]} {...anim()}>
            {data.map((d) => <Cell key={d.band} fill={d.fill} />)}
            <LabelList dataKey="count" position="top" fill={pal.muted} fontSize={11} />
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </TableToggle>
  );
}

export function TrendLine({ data, dataKey = "open", name = "Open findings", height = 220, fmt }) {
  const pal = usePalette();
  const rows = (data || []).map((d) => ({ ...d, label: shortDate(d.date) }));
  return (
    <TableToggle caption={name} rows={rows} columns={[{ key: "date", label: "Date" }, { key: dataKey, label: name }, ...(rows[0]?.fixed !== undefined ? [{ key: "fixed", label: "Fixed that day" }] : [])]}>
      <ResponsiveContainer width="100%" height={height}>
        <LineChart data={rows} margin={{ top: 8, right: 12, left: -14, bottom: 0 }}>
          <CartesianGrid vertical={false} stroke={pal.grid} />
          <XAxis dataKey="label" {...axisProps(pal)} minTickGap={28} />
          <YAxis allowDecimals={!!fmt} tickFormatter={fmt} {...axisProps(pal)} axisLine={false} width={fmt ? 56 : 44} />
          <Tooltip cursor={{ stroke: pal.axis, strokeWidth: 1 }} content={<TipBox fmt={fmt} />} />
          <Line type="monotone" dataKey={dataKey} name={name} stroke={pal.series[0]} strokeWidth={2} dot={false}
            activeDot={{ r: 4.5, stroke: pal.surface, strokeWidth: 2 }} {...anim()} />
        </LineChart>
      </ResponsiveContainer>
    </TableToggle>
  );
}

// Risk-score distribution (0-100). One series, one colour: 10-point bins straddle the band cut-offs (65, 85).
export function Histogram({ data, height = 190 }) {
  const pal = usePalette();
  const rows = (data || []).map((d) => ({ ...d, lo: Number(String(d.bucket).split("-")[0]), fill: pal.accent }));
  return (
    <TableToggle caption="Risk score distribution" rows={rows} columns={[{ key: "bucket", label: "Score" }, { key: "count", label: "Findings" }]}>
      <ResponsiveContainer width="100%" height={height}>
        <BarChart data={rows} margin={{ top: 8, right: 8, left: -14, bottom: 0 }} barCategoryGap={3}>
          <CartesianGrid vertical={false} stroke={pal.grid} />
          <XAxis dataKey="lo" {...axisProps(pal)} interval={0} />
          <YAxis allowDecimals={false} {...axisProps(pal)} axisLine={false} width={44} />
          <Tooltip cursor={{ fill: pal.cursor }} content={({ active, payload }) => <TipBox active={active} payload={payload} title={payload?.[0] ? `Risk ${payload[0].payload.bucket}` : ""} />} />
          <Bar dataKey="count" name="Findings" radius={[4, 4, 0, 0]} {...anim()}>{rows.map((r) => <Cell key={r.bucket} fill={r.fill} />)}</Bar>
        </BarChart>
      </ResponsiveContainer>
    </TableToggle>
  );
}

// Horizontal single-series bars, optionally emphasising one row (others recede to grey).
export function HBars({ rows, valueKey = "value", nameKey = "name", fmt = (v) => v, highlight, color, height, nameWidth = 170, caption, columns, domain }) {
  const pal = usePalette();
  const base = color || pal.accent;
  const h = height || rows.length * 32 + 30;
  return (
    <TableToggle caption={caption} rows={rows.map((r) => ({ ...r, [valueKey]: fmt(r[valueKey]) }))} columns={columns || [{ key: nameKey, label: "Item" }, { key: valueKey, label: "Value" }]}>
      <ResponsiveContainer width="100%" height={h}>
        <BarChart data={rows} layout="vertical" margin={{ top: 4, right: 56, left: 4, bottom: 0 }} barCategoryGap={7}>
          <CartesianGrid horizontal={false} stroke={pal.grid} />
          <XAxis type="number" {...axisProps(pal)} tickFormatter={fmt} domain={domain || [0, "auto"]} />
          <YAxis type="category" dataKey={nameKey} width={nameWidth} {...axisProps(pal)} axisLine={false} tick={{ fill: pal.muted, fontSize: 12 }} />
          <Tooltip cursor={{ fill: pal.cursor }} content={<TipBox fmt={(v) => fmt(v)} />} />
          <Bar dataKey={valueKey} name={caption || "Value"} radius={[0, 4, 4, 0]} {...anim()}>
            {rows.map((r, i) => <Cell key={i} fill={highlight && !highlight(r) ? pal.axis : base} />)}
            <LabelList dataKey={valueKey} position="right" fill={pal.muted} fontSize={11} formatter={fmt} />
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </TableToggle>
  );
}

// Diverging horizontal bars (blue <-> red, grey zero line): SHAP contributions in log-odds.
const signed = (v, d = 2) => (v >= 0 ? "+" : "") + v.toFixed(d);

function EndLabel({ x, y, width, height, value, fill }) {
  if (value === undefined || value === null) return null;
  const left = Math.min(x, x + width), right = Math.max(x, x + width);
  const neg = value < 0;
  return <text x={neg ? left - 4 : right + 4} y={y + height / 2} dy="0.35em" textAnchor={neg ? "end" : "start"} fill={fill} fontSize={10}>{signed(value)}</text>;
}

export function ShapBars({ factors, height }) {
  const pal = usePalette();
  const rows = (factors || []).map((f) => ({ name: f.label, value: f.shap, raw: f.value, fill: f.shap >= 0 ? pal.positive : pal.negative }));
  const h = height || Math.max(140, rows.length * 30 + 30);
  const lo = Math.min(0, ...rows.map((r) => r.value)), hi = Math.max(0, ...rows.map((r) => r.value));
  const pad = (hi - lo || 1) * 0.2;
  const span = hi - lo + 2 * pad;
  const step = span > 6 ? 2 : span > 3 ? 1 : span > 1.2 ? 0.5 : span > 0.5 ? 0.2 : 0.1;
  const domain = [lo < 0 ? -Math.ceil((pad - lo) / step) * step : 0, hi > 0 ? Math.ceil((hi + pad) / step) * step : 0];
  const ticks = [];
  for (let t = domain[0]; t <= domain[1] + 1e-9; t += step) ticks.push(Math.round(t * 100) / 100);
  return (
    <TableToggle caption="SHAP contributions" rows={rows.map((r) => ({ ...r, value: r.value.toFixed(3), raw: r.raw ?? "–" }))}
      columns={[{ key: "name", label: "Feature" }, { key: "raw", label: "Value" }, { key: "value", label: "SHAP (log-odds)" }]}>
      <ResponsiveContainer width="100%" height={h}>
        <BarChart data={rows} layout="vertical" margin={{ top: 4, right: 16, left: 8, bottom: 0 }} barCategoryGap={6}>
          <CartesianGrid horizontal={false} stroke={pal.grid} />
          <XAxis type="number" {...axisProps(pal)} domain={domain} ticks={ticks} tickFormatter={(v) => v.toFixed(1)} />
          <YAxis type="category" dataKey="name" width={190} {...axisProps(pal)} axisLine={false} tick={{ fill: pal.muted, fontSize: 11 }} />
          <ReferenceLine x={0} stroke={pal.axis} />
          <Tooltip cursor={{ fill: pal.cursor }} content={<TipBox fmt={(v) => signed(v, 3)} />} />
          <Bar dataKey="value" name="SHAP" radius={4} {...anim()}>
            {rows.map((r, i) => <Cell key={i} fill={r.fill} />)}
            <LabelList dataKey="value" content={<EndLabel fill={pal.muted} />} />
          </Bar>
        </BarChart>
      </ResponsiveContainer>
      <Legend className="mt-1" items={[{ label: "raises likelihood", color: pal.positive }, { label: "lowers likelihood", color: pal.negative }]} />
    </TableToggle>
  );
}

// Risk contribution of each formula component (single series, magnitude only).
export function ContributionBars({ contributions }) {
  const pal = usePalette();
  const names = { P: "P · exploit likelihood", S: "S · severity", A: "A · asset criticality", E: "E · exposure", T: "T · threat intel", C: "C · controls (−)" };
  const rows = Object.entries(contributions || {}).map(([k, v]) => ({ name: names[k] || k, value: Number(v) }));
  return (
    <TableToggle caption="Risk score contributions" rows={rows} columns={[{ key: "name", label: "Component" }, { key: "value", label: "Points" }]}>
      <ResponsiveContainer width="100%" height={rows.length * 30 + 30}>
        <BarChart data={rows} layout="vertical" margin={{ top: 4, right: 40, left: 8, bottom: 0 }} barCategoryGap={6}>
          <CartesianGrid horizontal={false} stroke={pal.grid} />
          <XAxis type="number" {...axisProps(pal)} />
          <YAxis type="category" dataKey="name" width={160} {...axisProps(pal)} axisLine={false} tick={{ fill: pal.muted, fontSize: 11 }} />
          <ReferenceLine x={0} stroke={pal.axis} />
          <Tooltip cursor={{ fill: pal.cursor }} content={<TipBox fmt={(v) => v.toFixed(1)} />} />
          <Bar dataKey="value" name="Points" fill={pal.accent} radius={4} {...anim()}>
            <LabelList dataKey="value" position="right" fill={pal.muted} fontSize={10} formatter={(v) => v.toFixed(1)} />
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </TableToggle>
  );
}

// Per-scan verification results (grouped bars, three series).
export function ScanOutcomeBars({ rows, height = 240 }) {
  const pal = usePalette();
  const series = [{ key: "new", name: "New", color: pal.series[0] }, { key: "verified_fixed", name: "Verified fixed", color: pal.series[1] }, { key: "reopened", name: "Re-opened", color: pal.series[2] }];
  return (
    <TableToggle caption="Results per scan" rows={rows} columns={[{ key: "label", label: "Scan" }, ...series.map((s) => ({ key: s.key, label: s.name }))]}>
      <Legend className="mb-2" items={series.map((s) => ({ label: s.name, color: s.color, value: rows.reduce((a, r) => a + (r[s.key] || 0), 0) }))} />
      <ResponsiveContainer width="100%" height={height}>
        <BarChart data={rows} margin={{ top: 8, right: 8, left: -14, bottom: 0 }} barGap={2} barCategoryGap="22%">
          <CartesianGrid vertical={false} stroke={pal.grid} />
          <XAxis dataKey="label" {...axisProps(pal)} />
          <YAxis allowDecimals={false} {...axisProps(pal)} axisLine={false} width={44} />
          <Tooltip cursor={{ fill: pal.cursor }} content={({ active, payload }) => <TipBox active={active} payload={payload} title={payload?.[0]?.payload.title} />} />
          {series.map((s) => <Bar key={s.key} dataKey={s.key} name={s.name} fill={s.color} radius={[4, 4, 0, 0]} {...anim()} />)}
        </BarChart>
      </ResponsiveContainer>
    </TableToggle>
  );
}
