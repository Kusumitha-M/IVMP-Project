import { Link } from "react-router-dom";
import { BandBadge, Empty, ErrorBox, Loading, PageHeader, Status } from "../components/ui";
import { useApi } from "../lib/hooks";
import { daysUntil } from "../lib/format";

export default function FixFirst() {
  const { data, error, loading, reload } = useApi("/findings/fix-first?limit=50");
  return (
    <div>
      <PageHeader title="Fix first" subtitle="Highest risk first; earlier SLA deadline breaks ties. Each item shows why it ranks here." />
      <ErrorBox error={error} onRetry={reload} />
      {loading && !data ? <Loading /> : data && !data.length ? <Empty>No open findings – import a scan to begin.</Empty> : data && (
        <div className="card p-0 overflow-x-auto">
          <table className="w-full">
            <thead><tr><th className="th">#</th><th className="th">Risk</th><th className="th">Vulnerability</th><th className="th">Asset</th><th className="th">Why</th><th className="th">Status</th><th className="th">SLA</th></tr></thead>
            <tbody>
              {data.map((f) => {
                const d = daysUntil(f.due_date);
                return (
                  <tr key={f.id} className="hover:bg-slate-50">
                    <td className="td num text-ink-muted">{f.rank}</td>
                    <td className="td"><BandBadge band={f.risk_band} score={f.risk_score} /></td>
                    <td className="td"><Link to={`/findings/${f.id}`} className="font-medium hover:underline">{f.cve_id || f.title}</Link>
                      <div className="text-xs text-ink-muted">{f.package_name ? `${f.package_name} ${f.installed_version || ""}` : f.title}</div></td>
                    <td className="td">{f.asset_name}<div className="text-xs text-ink-muted">{f.asset_exposure}</div></td>
                    <td className="td text-xs"><ul className="list-disc pl-4">{f.reasons.map((r) => <li key={r}>{r}</li>)}</ul></td>
                    <td className="td"><Status value={f.status} /></td>
                    <td className={`td num whitespace-nowrap ${d !== null && d < 0 ? "text-red-800 font-medium" : ""}`}>
                      {d === null ? "–" : d < 0 ? `⚠ ${-d} d overdue` : `${d} d left`}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
