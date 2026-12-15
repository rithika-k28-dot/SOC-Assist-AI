import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus, Search } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router-dom";
import { toast } from "sonner";
import {
  EmptyState,
  ErrorState,
  LoadingBlock,
  PageHeader,
  Pagination,
  SeverityBadge,
  SimulatedBadge,
  Spinner,
  StatusBadge,
} from "@/components/common";
import {
  Button,
  Card,
  CardContent,
  Dialog,
  DialogContent,
  Input,
  Label,
  Select,
  Table,
  TBody,
  TD,
  TH,
  THead,
  TR,
  Textarea,
} from "@/components/ui";
import { cn, fmtRelative, humanize } from "@/lib/utils";
import { api, errorMessage } from "@/services/api";

const STATUSES = ["open", "in_progress", "pending_review", "awaiting_info", "escalated", "closed"];

function NewCaseDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const qc = useQueryClient();
  const navigate = useNavigate();
  const users = useQuery({ queryKey: ["users"], queryFn: api.users });
  const [form, setForm] = useState({ title: "", description: "", severity: "medium", assignee_id: "" });
  const create = useMutation({
    mutationFn: () => api.createCase({ ...form, assignee_id: form.assignee_id || null }),
    onSuccess: (c) => {
      toast.success(`Created ${c.case_number}`);
      qc.invalidateQueries({ queryKey: ["cases"] });
      onOpenChange(false);
      navigate(`/cases/${c.id}`);
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent title="New case" description="Create a case manually. Link alerts to it later by investigating them.">
        <form
          className="space-y-3"
          onSubmit={(e: FormEvent) => {
            e.preventDefault();
            create.mutate();
          }}
        >
          <div className="space-y-1">
            <Label htmlFor="title">Title</Label>
            <Input id="title" required minLength={3} value={form.title} onChange={(e) => setForm({ ...form, title: e.target.value })} />
          </div>
          <div className="space-y-1">
            <Label htmlFor="desc">Description</Label>
            <Textarea id="desc" value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} />
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-1">
              <Label>Severity</Label>
              <Select value={form.severity} onChange={(e) => setForm({ ...form, severity: e.target.value })}>
                {["low", "medium", "high", "critical"].map((s) => (
                  <option key={s} value={s}>
                    {humanize(s)}
                  </option>
                ))}
              </Select>
            </div>
            <div className="space-y-1">
              <Label>Assignee</Label>
              <Select value={form.assignee_id} onChange={(e) => setForm({ ...form, assignee_id: e.target.value })}>
                <option value="">Unassigned</option>
                {users.data?.map((u) => (
                  <option key={u.id} value={u.id}>
                    {u.full_name}
                  </option>
                ))}
              </Select>
            </div>
          </div>
          <div className="flex justify-end">
            <Button type="submit" disabled={create.isPending}>
              {create.isPending && <Spinner />} Create case
            </Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  );
}

export default function Cases() {
  const [q, setQ] = useState("");
  const [search, setSearch] = useState("");
  const [status, setStatus] = useState<string[]>([]);
  const [severity, setSeverity] = useState("");
  const [assignee, setAssignee] = useState("");
  const [page, setPage] = useState(1);
  const [creating, setCreating] = useState(false);
  const users = useQuery({ queryKey: ["users"], queryFn: api.users });
  const params = {
    q: search,
    status,
    severity: severity ? [severity] : [],
    assignee_id: assignee && assignee !== "__none" ? assignee : undefined,
    unassigned: assignee === "__none",
    page,
    page_size: 25,
  };
  const cases = useQuery({ queryKey: ["cases", params], queryFn: () => api.cases(params), refetchInterval: 15_000 });

  return (
    <div className="space-y-4">
      <PageHeader
        title="Case Management"
        description="Track investigations from creation through escalation and closure."
        actions={
          <Button onClick={() => setCreating(true)}>
            <Plus /> New case
          </Button>
        }
      />
      <Card>
        <CardContent className="pt-4">
          <form
            className="flex flex-wrap items-center gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              setSearch(q);
              setPage(1);
            }}
          >
            <div className="relative min-w-[220px] flex-1">
              <Search className="absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
              <Input className="pl-8" placeholder="Search case number, title, description…" value={q} onChange={(e) => setQ(e.target.value)} />
            </div>
            <Select className="w-36" value={severity} onChange={(e) => (setSeverity(e.target.value), setPage(1))} aria-label="Severity">
              <option value="">Any severity</option>
              {["low", "medium", "high", "critical"].map((s) => (
                <option key={s} value={s}>
                  {humanize(s)}
                </option>
              ))}
            </Select>
            <Select className="w-48" value={assignee} onChange={(e) => (setAssignee(e.target.value), setPage(1))} aria-label="Assignee">
              <option value="">Any assignee</option>
              <option value="__none">Unassigned</option>
              {users.data?.map((u) => (
                <option key={u.id} value={u.id}>
                  {u.full_name}
                </option>
              ))}
            </Select>
            <Button type="submit" size="sm">
              Search
            </Button>
          </form>
          <div className="mt-2 flex flex-wrap gap-1">
            {STATUSES.map((s) => (
              <button
                key={s}
                onClick={() => {
                  setStatus(status.includes(s) ? status.filter((x) => x !== s) : [...status, s]);
                  setPage(1);
                }}
                className={cn("rounded-md border px-2 py-1 text-[11px]", status.includes(s) ? "border-primary bg-primary/10" : "opacity-60")}
              >
                {humanize(s)}
              </button>
            ))}
          </div>
          <div className="mt-3">
            {cases.isLoading ? (
              <LoadingBlock />
            ) : cases.isError ? (
              <ErrorState message={errorMessage(cases.error)} onRetry={() => cases.refetch()} />
            ) : cases.data!.items.length === 0 ? (
              <EmptyState title="No cases found" description="Cases are created when you investigate an alert, or manually with “New case”." />
            ) : (
              <>
                <Table>
                  <THead>
                    <TR>
                      <TH>Case</TH>
                      <TH>Title</TH>
                      <TH>Severity</TH>
                      <TH>Risk</TH>
                      <TH>Status</TH>
                      <TH>Tier</TH>
                      <TH>Assignee</TH>
                      <TH>Alerts</TH>
                      <TH>Updated</TH>
                    </TR>
                  </THead>
                  <TBody>
                    {cases.data!.items.map((c) => (
                      <TR key={c.id}>
                        <TD>
                          <Link to={`/cases/${c.id}`} className="font-mono text-xs text-primary hover:underline">
                            {c.case_number}
                          </Link>
                        </TD>
                        <TD className="max-w-[380px]">
                          <Link to={`/cases/${c.id}`} className="line-clamp-2 text-xs hover:underline">
                            {c.title}
                          </Link>
                          {c.is_simulated && (
                            <div className="mt-1">
                              <SimulatedBadge />
                            </div>
                          )}
                        </TD>
                        <TD>
                          <SeverityBadge severity={c.severity} />
                        </TD>
                        <TD className="tabular-nums">{c.risk_score ?? "—"}</TD>
                        <TD>
                          <StatusBadge status={c.status} />
                          {c.disposition && <p className="mt-1 text-[10px] text-muted-foreground">{humanize(c.disposition)}</p>}
                        </TD>
                        <TD className="text-xs">{humanize(c.escalation_tier)}</TD>
                        <TD className="text-xs">{c.assignee?.full_name ?? <span className="text-muted-foreground">Unassigned</span>}</TD>
                        <TD className="tabular-nums">{c.alert_count}</TD>
                        <TD className="whitespace-nowrap text-xs text-muted-foreground">{fmtRelative(c.updated_at)}</TD>
                      </TR>
                    ))}
                  </TBody>
                </Table>
                <Pagination page={page} pageSize={25} total={cases.data!.total} onPage={setPage} />
              </>
            )}
          </div>
        </CardContent>
      </Card>
      <NewCaseDialog open={creating} onOpenChange={setCreating} />
    </div>
  );
}
