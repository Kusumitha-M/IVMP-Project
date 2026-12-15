// ML Threat Analysis. Every metric shown here is read from the trained model's metadata / evaluation report
// (GET /ml/model) or computed live from predictions for CVEs in open findings (GET /ml/predictions). Nothing is typed in.
import { useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { EpssCvssScatter, HBars, TierBars } from "../components/charts";
import Icon from "../components/icons";
import { Callout, ErrorBox, IconTile, KV, Loading, PageHeader, PageSkeleton, Pill, Section } from "../components/ui";
import { blobUrl } from "../lib/api";
import { useApi } from "../lib/hooks";
import { fmtDateTime, fmtProb } from "../lib/format";

function Plot({ name, alt }) {
  const [src, setSrc] = useState(null);
  useEffect(() => { let u; blobUrl(`/ml/plots/${name}`).then((x) => { u = x; setSrc(x); }).catch(() => setSrc("")); return () => u && URL.revokeObjectURL(u); }, [name]);
  if (src === null) return <div className="skeleton h-56" />;
  return src ? <img src={src} alt={alt} className="invert-dark w-full rounded-lg border border-line" /> : <p className="text-sm text-ink-faint">Plot not available.</p>;
}
const f4 = (v) => (v === null || v === undefined ? "–" : Number(v).toFixed(4));
const pct = (v, d = 1) => (v === null || v === undefined ? "–" : `${(v * 100).toFixed(d)}%`);
const DEPLOYED = "blend_0.7_0.3 (deployed P)";
const VARIANT_LABEL = {
  cvss_score_calibrated: "CVSS score only", epss_raw: "EPSS (raw)", epss_calibrated: "EPSS (calibrated)", ml_only: "ML model only",
  [DEPLOYED]: "Deployed: 0.7 ML + 0.3 EPSS", "blend_learned_w=0.85": "Blend, learned weight 0.85", "ml_with_epss_feature (variant A)": "ML with EPSS as a feature",
};

function MetricCard({ label, value, ci, sub, icon, tone = "accent" }) {
  return (
    <div className="card p-5">
      <div className="flex items-center justify-between"><div className="text-[13px] font-medium text-ink-muted">{label}</div><IconTile icon={icon} tone={tone} size="sm" /></div>
      <div className="mt-2 text-3xl font-semibold tracking-tight">{value}</div>
      {ci && <div className="mt-1 text-xs text-ink-faint num">95 % CI {ci}</div>}
      {sub && <div className="mt-2 text-xs leading-snug text-ink-faint">{sub}</div>}
    </div>
  );
}

export default function MlModel() {
  const nav = useNavigate();
  const { data: m, error, loading, reload } = useApi("/ml/model");
  const preds = useApi("/ml/predictions?limit=500");
  if (loading && !m) return <PageSkeleton />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  const ds = m.dataset || {};
  const P = preds.data || [];
  const dep = m.variants_test?.[DEPLOYED] || {};
  const ci = m.confidence?.variants?.["blend_0.7_0.3"];
  const ciTxt = (k, f = f4) => (ci?.[k] ? `${f(ci[k].ci95[0])} – ${f(ci[k].ci95[1])}` : null);
  const epssPr = m.variants_test?.epss_raw?.pr_auc;
  const kevN = P.filter((p) => p.source === "observed_kev").length;
  const hiN = P.filter((p) => p.source !== "observed_kev" && p.p_final >= 0.1).length;
  const lift = Object.entries(m.variants_test || {}).filter(([, v]) => v.top_10pct !== undefined)
    .map(([k, v]) => ({ key: k, name: VARIANT_LABEL[k] || k, value: v.top_10pct })).sort((a, b) => b.value - a.value);
  const shap = (m.shap_global || []).slice(0, 12).map((s) => ({ name: s.label, value: s.mean_abs_shap }));

  return (
    <div className="space-y-4">
      <PageHeader title="ML Threat Analysis" eyebrow="Threat intelligence" icon="brain"
        subtitle={m.target || "No trained model loaded – fallback in use"}
        actions={<Pill tone={m.available ? "success" : "warn"} icon={m.available ? "checkCircle" : "alert"}>{m.available ? `${m.version}` : "Fallback mode"}</Pill>} />
      {!m.available && <Callout tone="warn" icon="alert" title="No trained model is loaded">{m.load_error || "Registry missing"}. Scores use raw EPSS or the documented heuristic.</Callout>}

      {/* live prediction cards */}
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <MetricCard icon="layers" label="CVEs scored" value={preds.data ? P.length : "…"} sub="Distinct CVEs in open findings, scored by the deployed model" />
        <MetricCard icon="flame" tone="danger" label="Already exploited" value={preds.data ? kevN : "…"} sub="Listed in CISA KEV – probability fixed at 1.0" />
        <MetricCard icon="zap" tone="warn" label="High predicted likelihood" value={preds.data ? hiN : "…"} sub="Not yet in KEV, predicted P ≥ 10 % within 30 days" />
        <MetricCard icon="gauge" tone="violet" label="Deployed model ROC-AUC" value={f4(dep.roc_auc)} ci={ciTxt("roc_auc")} sub="Test period, held out from training" />
      </div>

      <div className="grid gap-4 xl:grid-cols-3">
        <Section title="Prioritisation tiers" icon="target" subtitle="CVEs by predicted probability of CISA KEV listing within 30 days">
          {preds.loading && !preds.data ? <Loading /> : <TierBars preds={P} />}
          <p className="mt-3 text-[11px] text-ink-faint">Tier cut-offs are display bins. The model output is a calibrated probability; base rate ≈ 6×10⁻⁵ per CVE-month.</p>
        </Section>
        <Section className="xl:col-span-2" title="CVSS vs. EPSS" icon="sparkles" subtitle="Severity against exploit probability – high CVSS does not imply likely exploitation">
          {preds.loading && !preds.data ? <Loading /> : <EpssCvssScatter preds={P} onSelect={(d) => nav(`/cves?id=${d.cve_id}`)} />}
        </Section>
      </div>

      <Section flush title="Top predicted high-risk CVEs" icon="flame" subtitle="Highest deployed probability first, with the features that drove each prediction (SHAP)" actions={<Link to="/cves" className="btn btn-sm">CVE Explorer</Link>}>
        {preds.loading && !preds.data ? <div className="p-5"><Loading /></div> : (
          <div className="table-wrap">
            <table>
              <thead><tr>{["#", "CVE", "P (deployed)", "Model", "Cal. EPSS", "CVSS", "Drivers"].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
              <tbody>{P.slice(0, 15).map((p, i) => (
                <tr key={p.cve_id} className="row cursor-pointer" onClick={() => nav(`/cves?id=${p.cve_id}`)}>
                  <td className="td num text-ink-faint">{i + 1}</td>
                  <td className="td whitespace-nowrap"><span className="font-mono text-[13px] font-medium">{p.cve_id}</span>{p.source === "observed_kev" && <Pill tone="danger" icon="flame" className="ml-2">KEV</Pill>}</td>
                  <td className="td"><div className="flex items-center gap-2"><div className="h-1.5 w-24 overflow-hidden rounded-full bg-surface-3"><div className="h-full rounded-full" style={{ width: `${Math.max(2, p.p_final * 100)}%`, background: p.source === "observed_kev" ? "rgb(var(--sev-critical))" : "rgb(var(--accent))" }} /></div><span className="num text-xs font-semibold">{fmtProb(p.p_final)}</span></div></td>
                  <td className="td num text-xs text-ink-muted">{fmtProb(p.p_ml)}</td>
                  <td className="td num text-xs text-ink-muted">{fmtProb(p.p_epss_cal)}</td>
                  <td className="td num text-xs">{p.cvss_score ?? "–"}</td>
                  <td className="td"><div className="flex flex-wrap gap-1">{p.top_factors.length ? p.top_factors.map((t) => (
                    <Pill key={t.feature || t.label} tone={t.shap > 0 ? "danger" : "accent"}>{t.shap > 0 ? "▲" : "▼"} {t.label}</Pill>)) : <span className="text-xs text-ink-faint">{p.source === "observed_kev" ? "observed exploitation" : "–"}</span>}</div></td>
                </tr>))}
              </tbody>
            </table>
          </div>)}
      </Section>

      <div>
        <div className="mb-3 mt-2 flex items-center gap-2"><Icon name="activity" size={16} className="text-ink-faint" /><h2 className="text-[15px] font-semibold">Model performance – test period</h2>
          <span className="text-xs text-ink-faint">computed by the training pipeline · {m.confidence ? `${m.confidence.resamples} bootstrap resamples of ${m.confidence.test_cves.toLocaleString()} CVEs, ${m.confidence.test_positives} positives` : "no confidence report"}</span></div>
        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
          <MetricCard icon="target" label="Top-10 % coverage" value={pct(dep.top_10pct)} ci={ciTxt("top_10pct", (v) => pct(v))} sub="Share of next-30-day KEV additions found in the 10 % highest-scored CVEs" tone="success" />
          <MetricCard icon="activity" label="PR-AUC" value={f4(dep.pr_auc)} ci={ciTxt("pr_auc")} sub={epssPr ? `${(dep.pr_auc / epssPr).toFixed(1)}× raw EPSS (${f4(epssPr)}) – small in absolute terms because positives are rare` : "Precision–recall area"} />
          <MetricCard icon="gauge" label="ROC-AUC" value={f4(dep.roc_auc)} ci={ciTxt("roc_auc")} sub="Probability a random positive outranks a random negative" tone="violet" />
          <MetricCard icon="sliders" label="Brier score" value={dep.brier !== undefined ? dep.brier.toExponential(2) : "–"} sub="Mean squared error of the calibrated probability (lower is better)" tone="info" />
        </div>
      </div>

      <div className="grid gap-4 xl:grid-cols-2">
        <Section title="Lift over baselines" icon="trendUp" subtitle="Top-10 % coverage on the test period – deployed blend highlighted">
          {lift.length ? <HBars rows={lift} fmt={(v) => pct(v, 0)} highlight={(r) => r.key === DEPLOYED} nameWidth={190} domain={[0, 1]}
            caption="Top-10 % coverage" columns={[{ key: "name", label: "Variant" }, { key: "value", label: "Top-10 % coverage" }]} /> : <p className="text-sm text-ink-faint">Not available.</p>}
        </Section>
        <Section title="Feature importance" icon="layers" subtitle="Mean |SHAP| over the training data – what the model relies on globally">
          {shap.length ? <HBars rows={shap} fmt={(v) => v.toFixed(2)} nameWidth={210} caption="Mean |SHAP|" columns={[{ key: "name", label: "Feature" }, { key: "value", label: "Mean |SHAP| (log-odds)" }]} /> : <p className="text-sm text-ink-faint">Not available.</p>}
        </Section>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Section title="Active model" icon="cpu">
          <KV items={[["Version", m.version], ["Algorithm", m.algorithm], ["Trained", fmtDateTime(m.trained_at)], ["Features", m.features?.length],
            ["EPSS used as feature", m.epss_in_features ? "yes" : "no (blended after calibration – ADR-002)"],
            ["Deployed P", "0.7 × calibrated model + 0.3 × calibrated EPSS; 1.0 if in KEV"], ["Learned blend weight (validation)", m.learned_blend_weight],
            ["F1-optimal threshold (val.)", f4(m.threshold_f1_validation)]]} />
        </Section>
        <Section title="Dataset (real public data)" icon="database">
          <KV items={[["Snapshot rows", ds.rows?.toLocaleString()], ["Positives (KEV within 30 d)", ds.positives], ["Negative sampling rate", ds.neg_rate],
            ["KEV catalogue", ds.kev_catalog?.catalog_version], ["Dataset SHA-256", <span className="break-all font-mono text-xs">{ds.sha256}</span>]]} />
          {ds.per_split && <div className="table-wrap mt-4 rounded-lg border border-line"><table><thead><tr><th className="th">Split</th><th className="th">Rows</th><th className="th">Positives</th><th className="th">Weighted population</th></tr></thead>
            <tbody>{Object.entries(ds.per_split).map(([k, v]) => <tr key={k} className="row"><td className="td font-medium">{k}</td><td className="td num">{v.rows?.toLocaleString()}</td><td className="td num">{v.positives}</td><td className="td num">{v.population?.toLocaleString()}</td></tr>)}</tbody></table></div>}
        </Section>
      </div>

      {m.models && <Section flush title="Model comparison – test period" icon="layers" subtitle="All metrics computed by the pipeline; nothing hand-entered">
        <div className="table-wrap"><table><thead><tr>{["Model", "Val PR-AUC", "Test PR-AUC", "ROC-AUC", "Brier", "Precision*", "Recall*", "F1*", "Top-5 %", "Top-10 %"].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
          <tbody>{Object.entries(m.models).map(([k, v]) => { const t = v.test || {}; const sel = k === m.algorithm; return (
            <tr key={k} className={`row ${sel ? "bg-accent/5" : ""}`}><td className="td font-medium">{k}{sel && <Pill tone="accent" className="ml-2">selected</Pill>}</td><td className="td num">{f4(v.validation?.pr_auc)}</td>
              <td className="td num">{f4(t.pr_auc)}</td><td className="td num">{f4(t.roc_auc)}</td><td className="td num">{t.brier?.toExponential(2) ?? "–"}</td><td className="td num">{f4(t.at_threshold_precision)}</td>
              <td className="td num">{f4(t.at_threshold_recall)}</td><td className="td num">{f4(t.at_threshold_f1)}</td><td className="td num">{f4(t.top_5pct)}</td><td className="td num">{f4(t.top_10pct)}</td></tr>); })}</tbody></table></div>
        <p className="border-t border-line px-5 py-3 text-xs text-ink-faint">* at the F1-optimal threshold chosen on validation. Top-N % = share of next-30-day KEV additions found in the N % highest-scored CVEs. Base rate ≈ 6×10⁻⁵, so absolute PR-AUC values are small; compare against the EPSS and CVSS baselines.</p>
      </Section>}

      {m.variants_test && <Section flush title="EPSS handling and baselines (test period)" icon="sliders">
        <div className="table-wrap"><table><thead><tr>{["Variant", "PR-AUC", "ROC-AUC", "Brier", "Top-10 % coverage"].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
          <tbody>{Object.entries(m.variants_test).filter(([, v]) => v.pr_auc !== undefined).map(([k, v]) => <tr key={k} className={`row ${k === DEPLOYED ? "bg-accent/5" : ""}`}><td className="td">{VARIANT_LABEL[k] || k}</td><td className="td num">{f4(v.pr_auc)}</td><td className="td num">{f4(v.roc_auc)}</td><td className="td num">{v.brier?.toExponential(2) ?? "–"}</td><td className="td num">{f4(v.top_10pct)}</td></tr>)}</tbody></table></div>
        {Object.entries(m.variants_test).filter(([, v]) => v.pr_auc === undefined && v.precision !== undefined).map(([k, v]) => (
          <p key={k} className="border-t border-line px-5 py-3 text-xs text-ink-faint"><span className="font-medium text-ink">{k}</span> ({v.note || "binary policy"}): precision {v.precision.toExponential(2)}, recall {f4(v.recall)}, flags {(100 * v.flagged_share).toFixed(1)} % of CVE-months – a yes/no rule has no ranking, so PR-AUC/ROC-AUC do not apply.</p>))}
      </Section>}

      {m.confidence && <Section flush title="Uncertainty – bootstrap 95 % confidence intervals (test period)" icon="info">
        <div className="table-wrap"><table><thead><tr>{["Variant", "PR-AUC", "ROC-AUC", "Top-10 % coverage"].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
          <tbody>{Object.entries(m.confidence.variants).map(([k, v]) => <tr key={k} className="row"><td className="td">{k}</td>
            {["pr_auc", "roc_auc", "top_10pct"].map((x) => <td key={x} className="td num">{f4(v[x].point)} <span className="text-ink-faint">[{f4(v[x].ci95[0])} – {f4(v[x].ci95[1])}]</span></td>)}</tr>)}</tbody></table></div>
        <p className="border-t border-line px-5 py-3 text-xs text-ink-faint">{m.confidence.method}; {m.confidence.resamples} resamples of {m.confidence.test_cves.toLocaleString()} CVEs with {m.confidence.test_positives} positives.
          {Object.entries(m.confidence.paired || {}).map(([k, v]) => ` ${k.replaceAll("_", " ")}: [${f4(v.ci95[0])}, ${f4(v.ci95[1])}], blend better in ${(100 * v.share_positive).toFixed(0)} % of resamples.`)}</p>
      </Section>}

      <div className="grid gap-4 lg:grid-cols-3">
        <Section title="Precision–recall curves" icon="activity"><Plot name="pr_curves.png" alt="Precision-recall curves of all models on the test period" /></Section>
        <Section title="Calibration" icon="target"><Plot name="calibration.png" alt="Reliability diagram of calibrated probabilities" /></Section>
        <Section title="Global SHAP importance" icon="layers"><Plot name="shap_global.png" alt="Mean absolute SHAP value per feature" /></Section>
      </div>
      <Section title="Known limitations" icon="alertCircle"><ul className="space-y-2 text-sm text-ink-muted">{(m.limitations || []).map((l) => <li key={l} className="flex gap-2"><Icon name="info" size={16} className="mt-0.5 text-warn-ink" />{l}</li>)}</ul></Section>
    </div>
  );
}
