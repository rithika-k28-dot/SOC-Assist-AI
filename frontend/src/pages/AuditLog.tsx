import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { EmptyState, ErrorState, LoadingBlock, PageHeader } from "@/components/common";
import { Card, CardContent, Input, Table, TBody, TD, TH, THead, TR } from "@/components/ui";
import { fmtDate } from "@/lib/utils";
import { api, errorMessage } from "@/services/api";

export default function AuditLog() {
  const [action, setAction] = useState("");
  const [actor, setActor] = useState("");
  const q = useQuery({ queryKey: ["audit", action, actor], queryFn: () => api.auditLogs({ action, actor, limit: 300 }) });
  return (
    <div>
      <PageHeader title="Audit Log" description="Immutable record of logins, case actions, investigations, exports and configuration changes." />
      <Card>
        <CardContent className="pt-4">
          <div className="mb-3 flex flex-wrap gap-2">
            <Input className="max-w-xs" placeholder="Filter by action (e.g. case.closed)" value={action} onChange={(e) => setAction(e.target.value)} />
            <Input className="max-w-xs" placeholder="Filter by actor email" value={actor} onChange={(e) => setActor(e.target.value)} />
          </div>
          {q.isLoading ? (
            <LoadingBlock />
          ) : q.isError ? (
            <ErrorState message={errorMessage(q.error)} />
          ) : !q.data!.length ? (
            <EmptyState title="No audit entries" />
          ) : (
            <Table>
              <THead>
                <TR>
                  <TH>Time</TH>
                  <TH>Actor</TH>
                  <TH>Action</TH>
                  <TH>Entity</TH>
                  <TH>Details</TH>
                </TR>
              </THead>
              <TBody>
                {q.data!.map((a) => (
                  <TR key={a.id}>
                    <TD className="whitespace-nowrap text-xs">{fmtDate(a.created_at, { seconds: true })}</TD>
                    <TD className="font-mono text-xs">{a.actor_email}</TD>
                    <TD className="font-mono text-xs text-primary">{a.action}</TD>
                    <TD className="text-xs">
                      {a.entity_type}
                      {a.entity_id && <span className="block font-mono text-[10px] text-muted-foreground">{a.entity_id.slice(0, 18)}</span>}
                    </TD>
                    <TD className="max-w-[460px] truncate font-mono text-[11px] text-muted-foreground" title={JSON.stringify(a.details)}>
                      {JSON.stringify(a.details)}
                    </TD>
                  </TR>
                ))}
              </TBody>
            </Table>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
