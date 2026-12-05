import { useEffect, useState } from "react";
import { ErrorBox, KV, Loading, PageHeader, Section } from "../components/ui";
import { blobUrl } from "../lib/api";
import { useApi } from "../lib/hooks";
import { fmtDateTime, fmtPct } from "../lib/format";

function Plot({ name, alt }) {
  const [src, setSrc] = useState(null);
  useEffect(() => { let u; blobUrl(`/ml/plots/${name}`).then((x) => { u = x; setSrc(x); }).catch(() => setSrc("")); return () => u && URL.revokeObjectURL(u); }, [name]);
  if (src === null) return <Loading />;
  return src ? <img src={src} alt={alt} className="w-full rounded border border-black/10" /> : <p className="text-sm text-ink-muted">Plot not available.</p>;
}
const f4 = (v) => (v === null || v === undefined ? "–" : Number(v).toFixed(4));

export default function MlModel() {
  const { data: m, error, loading, reload } = useApi("/ml/model");
  const preds = useApi("/ml/predictions?limit=25");
  if (loading && !m) return <Loading />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  const ds = m.dataset || {};
  return (
    <div className="space-y-4">
      <PageHeader title="ML exploit-likelihood model" subtitle={m.target || "No trained model loaded – fallback in use"} />
      {!m.available && <div className="rounded-md border border-amber-300 bg-amber-50 p-3 text-sm" role="status">⚠ No trained model is loaded ({m.load_error || "registry missing"}). Scores use raw EPSS or the documented heuristic.</div>}
      <div className="grid gap-4 lg:grid-cols-3">
        <Section title="Active model">
          <KV items={[["Version", m.version], ["Algorithm", m.algorithm], ["Trained", fmtDateTime(m.trained_at)], ["Features", m.features?.length],
            ["EPSS used as feature", m.epss_in_features ? "yes" : "no (blended after calibration – ADR-002)"],
            ["Deployed P", "0.7 × calibrated model + 0.3 × calibrated EPSS; 1.0 if in KEV"], ["Learned blend weight (validation)", m.learned_blend_weight],
            ["F1-optimal threshold (val.)", f4(m.threshold_f1_validation)]]} />
        </Section>
        <Section title="Dataset (real public data)" className="lg:col-span-2">
          <KV items={[["Snapshot rows", ds.rows], ["Positives (KEV within 30 d)", ds.positives], ["Negative sampling rate", ds.neg_rate],
            ["KEV catalogue", ds.kev_catalog?.catalog_version], ["Dataset SHA-256", <span className="text-xs break-all">{ds.sha256}</span>]]} />
          {ds.per_split && <table className="mt-3 w-full"><thead><tr><th className="th">Split</th><th className="th">Rows</th><th className="th">Positives</th><th className="th">Weighted population</th></tr></thead>
            <tbody>{Object.entries(ds.per_split).map(([k, v]) => <tr key={k}><td className="td">{k}</td><td className="td num">{v.rows}</td><td className="td num">{v.positives}</td><td className="td num">{v.population}</td></tr>)}</tbody></table>}
        </Section>
      </div>
      {m.models && <Section title="Model comparison – test period (all metrics computed by the pipeline; nothing hand-entered)">
        <div className="overflow-x-auto"><table className="w-full"><thead><tr>{["Model", "Val PR-AUC", "Test PR-AUC", "ROC-AUC", "Brier", "Precision*", "Recall*", "F1*", "Top-5 % coverage", "Top-10 % coverage"].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
          <tbody>{Object.entries(m.models).map(([k, v]) => { const t = v.test || {}; return (
            <tr key={k} className={k === m.algorithm ? "font-medium" : ""}><td className="td">{k}{k === m.algorithm ? " (selected)" : ""}</td><td className="td num">{f4(v.validation?.pr_auc)}</td>
              <td className="td num">{f4(t.pr_auc)}</td><td className="td num">{f4(t.roc_auc)}</td><td className="td num">{t.brier?.toExponential(2) ?? "–"}</td><td className="td num">{f4(t.at_threshold_precision)}</td>
              <td className="td num">{f4(t.at_threshold_recall)}</td><td className="td num">{f4(t.at_threshold_f1)}</td><td className="td num">{f4(t.top_5pct)}</td><td className="td num">{f4(t.top_10pct)}</td></tr>); })}</tbody></table></div>
        <p className="mt-2 text-xs text-ink-muted">* at the F1-optimal threshold chosen on validation. Top-N % coverage = share of next-30-day KEV additions found in the N % highest-scored CVEs. Base rate ≈ 6×10⁻⁵, so absolute PR-AUC values are small; compare against the EPSS and CVSS baselines below.</p>
      </Section>}
      {m.variants_test && <Section title="EPSS handling and baselines (test period)">
        <table className="w-full"><thead><tr>{["Variant", "PR-AUC", "ROC-AUC", "Brier", "Top-10 % coverage"].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
          <tbody>{Object.entries(m.variants_test).filter(([, v]) => v.pr_auc !== undefined).map(([k, v]) => <tr key={k}><td className="td">{k}</td><td className="td num">{f4(v.pr_auc)}</td><td className="td num">{f4(v.roc_auc)}</td><td className="td num">{v.brier?.toExponential(2) ?? "–"}</td><td className="td num">{f4(v.top_10pct)}</td></tr>)}</tbody></table>
        {Object.entries(m.variants_test).filter(([, v]) => v.pr_auc === undefined && v.precision !== undefined).map(([k, v]) => (
          <p key={k} className="mt-2 text-xs text-ink-muted"><span className="font-medium text-ink">{k}</span> ({v.note || "binary policy"}): precision {v.precision.toExponential(2)}, recall {f4(v.recall)}, flags {(100 * v.flagged_share).toFixed(1)} % of CVE-months – a yes/no rule has no ranking, so PR-AUC/ROC-AUC do not apply.</p>))}
      </Section>}
      {m.confidence && <Section title="Uncertainty – bootstrap 95 % confidence intervals (test period)">
        <table className="w-full"><thead><tr>{["Variant", "PR-AUC", "ROC-AUC", "Top-10 % coverage"].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
          <tbody>{Object.entries(m.confidence.variants).map(([k, v]) => <tr key={k}><td className="td">{k}</td>
            {["pr_auc", "roc_auc", "top_10pct"].map((x) => <td key={x} className="td num">{f4(v[x].point)} <span className="text-ink-muted">[{f4(v[x].ci95[0])} – {f4(v[x].ci95[1])}]</span></td>)}</tr>)}</tbody></table>
        <p className="mt-2 text-xs text-ink-muted">{m.confidence.method}; {m.confidence.resamples} resamples of {m.confidence.test_cves.toLocaleString()} CVEs with {m.confidence.test_positives} positives.
          {Object.entries(m.confidence.paired || {}).map(([k, v]) => ` ${k.replaceAll("_", " ")}: [${f4(v.ci95[0])}, ${f4(v.ci95[1])}], blend better in ${(100 * v.share_positive).toFixed(0)} % of resamples.`)}</p>
      </Section>}
      <div className="grid gap-4 lg:grid-cols-3">
        <Section title="Precision–recall curves"><Plot name="pr_curves.png" alt="Precision-recall curves of all models on the test period" /></Section>
        <Section title="Calibration"><Plot name="calibration.png" alt="Reliability diagram of calibrated probabilities" /></Section>
        <Section title="Global SHAP importance"><Plot name="shap_global.png" alt="Mean absolute SHAP value per feature" /></Section>
      </div>
      <Section title="Predictions for CVEs in your environment">
        {preds.data && <table className="w-full"><thead><tr>{["CVE", "P (deployed)", "Model", "Calibrated EPSS", "Raw EPSS", "Source", "Top factors"].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
          <tbody>{preds.data.map((p) => <tr key={p.cve_id}><td className="td">{p.cve_id}</td><td className="td num">{fmtPct(p.p_final, 3)}</td><td className="td num">{fmtPct(p.p_ml, 3)}</td>
            <td className="td num">{fmtPct(p.p_epss_cal, 3)}</td><td className="td num">{p.epss_raw?.toFixed(4) ?? "–"}</td><td className="td text-xs">{p.source}</td>
            <td className="td text-xs">{p.top_factors.map((t) => `${t.label} (${t.shap > 0 ? "+" : ""}${t.shap.toFixed(2)})`).join(" · ") || "–"}</td></tr>)}</tbody></table>}
      </Section>
      <Section title="Known limitations"><ul className="list-disc pl-5 text-sm">{(m.limitations || []).map((l) => <li key={l}>{l}</li>)}</ul></Section>
    </div>
  );
}
