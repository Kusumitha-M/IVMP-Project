import { useState } from "react";
import Icon from "../components/icons";
import { Empty, ErrorBox, Loading, PageHeader, Pagination, Section, Status } from "../components/ui";
import { useAuth } from "../lib/auth";
import { api } from "../lib/api";
import { useApi } from "../lib/hooks";
import { fmtAgo, fmtDateTime } from "../lib/format";
import { useToast } from "../lib/toast";

function Deliveries() {
  const [page, setPage] = useState(1);
  const { data, error, loading, reload } = useApi(`/notifications/deliveries?page=${page}&size=25`);
  return (
    <Section flush title="External deliveries (e-mail, Slack)" icon="external">
      <ErrorBox error={error} onRetry={reload} />
      {loading && !data ? <div className="p-5"><Loading /></div> : data && (data.items.length ? (
        <>
          <div className="table-wrap"><table><thead><tr>{["When", "Channel", "Recipient", "Event", "Status", "Detail"].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
            <tbody>{data.items.map((d) => <tr key={d.id} className="row"><td className="td whitespace-nowrap text-xs num text-ink-muted">{fmtDateTime(d.at)}</td><td className="td font-medium">{d.channel}</td>
              <td className="td text-xs">{d.recipient || "–"}</td><td className="td text-xs">{d.event}</td><td className="td"><Status value={d.status} /></td>
              <td className="td text-xs text-ink-muted">{d.error || d.subject}</td></tr>)}</tbody></table></div>
          <Pagination page={data.page} size={data.size} total={data.total} onPage={setPage} />
        </>) : <div className="p-5"><Empty compact icon="external" title="No external deliveries yet">Channels that are not configured are recorded as “skipped”.</Empty></div>)}
    </Section>
  );
}

export default function Notifications() {
  const { can } = useAuth();
  const toast = useToast();
  const [page, setPage] = useState(1);
  const { data, error, loading, reload } = useApi(`/notifications?page=${page}&size=25`);
  return (
    <div className="space-y-4">
      <PageHeader title="Notifications" icon="bell" subtitle="New Critical findings, escalations and daily SLA digests"
        actions={<button className="btn" onClick={async () => { await api("/notifications/read", { method: "POST" }); toast.success("All notifications marked as read."); reload(); }}><Icon name="check" size={15} />Mark all read</button>} />
      <ErrorBox error={error} onRetry={reload} />
      {loading && !data ? <div className="card"><Loading rows={6} /></div> : data && (
        <div className="card overflow-hidden p-0">
          {data.items.length ? <ul className="divide-y divide-line">{data.items.map((n) => (
            <li key={n.id} className={`flex gap-4 px-5 py-4 ${n.is_read ? "" : "bg-accent/[.04]"}`}>
              <span className={`mt-1 flex h-8 w-8 shrink-0 items-center justify-center rounded-full ${n.is_read ? "bg-surface-3 text-ink-faint" : "bg-accent/15 text-accent-ink"}`}><Icon name="bell" size={15} /></span>
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-baseline justify-between gap-2"><span className="text-sm font-semibold">{n.subject}{!n.is_read && <span className="pill tone-accent ml-2">new</span>}</span>
                  <span className="text-xs text-ink-faint" title={fmtDateTime(n.at)}>{fmtAgo(n.at)}</span></div>
                <pre className="mt-1.5 whitespace-pre-wrap font-sans text-xs leading-relaxed text-ink-muted">{n.body}</pre>
              </div>
            </li>))}</ul> : <div className="p-6"><Empty icon="bell" title="No notifications">You're all caught up.</Empty></div>}
          <Pagination page={data.page} size={data.size} total={data.total} onPage={setPage} />
        </div>
      )}
      {can("config:read") && <Deliveries />}
    </div>
  );
}
