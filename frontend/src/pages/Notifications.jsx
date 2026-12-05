import { useState } from "react";
import { ErrorBox, Loading, PageHeader, Pagination } from "../components/ui";
import { api } from "../lib/api";
import { useApi } from "../lib/hooks";
import { fmtDateTime } from "../lib/format";

export default function Notifications() {
  const [page, setPage] = useState(1);
  const { data, error, loading, reload } = useApi(`/notifications?page=${page}&size=25`);
  return (
    <div>
      <PageHeader title="Notifications" subtitle="New Critical findings and daily SLA digests"
        actions={<button className="btn" onClick={async () => { await api("/notifications/read", { method: "POST" }); reload(); }}>Mark all read</button>} />
      <ErrorBox error={error} onRetry={reload} />
      {loading && !data ? <Loading /> : data && (
        <div className="card p-0">
          {data.items.length ? data.items.map((n) => (
            <div key={n.id} className={`border-b border-black/5 p-3 ${n.is_read ? "" : "bg-sky-50/50"}`}>
              <div className="flex justify-between gap-2"><span className="text-sm font-medium">{!n.is_read && "● "}{n.subject}</span><span className="text-xs text-ink-muted num">{fmtDateTime(n.at)}</span></div>
              <pre className="mt-1 whitespace-pre-wrap font-sans text-xs text-ink-muted">{n.body}</pre>
            </div>)) : <p className="p-4 text-sm text-ink-muted">No notifications.</p>}
          <Pagination page={data.page} size={data.size} total={data.total} onPage={setPage} />
        </div>
      )}
    </div>
  );
}
