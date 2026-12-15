import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { FlaskConical, Play, RefreshCw, Search, ShieldQuestion, Upload, Wifi } from "lucide-react";
import { useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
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
  Badge,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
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
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
} from "@/components/ui";
import { cn, fmtDate, humanize } from "@/lib/utils";
import { api, errorMessage } from "@/services/api";
import type { AuthAnalysis } from "@/types";

const SEVS = ["low", "medium", "high", "critical"] as const;

function SiemPanel() {
  const qc = useQueryClient();
  const status = useQuery({ queryKey: ["siem-status"], queryFn: api.siemStatus });
  const [hours, setHours] = useState(24);
  const [authOnly, setAuthOnly] = useState(true);
  const test = useMutation({
    mutationFn: api.siemTest,
    onSuccess: (r) => {
      qc.invalidateQueries({ queryKey: ["siem-status"] });
      qc.invalidateQueries({ queryKey: ["health"] });
      if (r.connected) toast.success("Wazuh connection verified");
      else toast.error("Wazuh not connected", { description: String(r.message ?? JSON.stringify(r).slice(0, 200)) });
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  const sync = useMutation({
    mutationFn: () => api.siemSync({ hours, auth_only: authOnly }),
    onSuccess: (r) => {
      toast.success(`Wazuh sync: ${r.created} new alerts (${r.duplicates} already present)`);
      qc.invalidateQueries();
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  const s = status.data;
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Wifi className="h-4 w-4 text-primary" /> Wazuh SIEM integration
        </CardTitle>
        <CardDescription>
          {!s
            ? "Checking…"
            : !s.configured
              ? "Not configured. Add the Wazuh indexer and API in Settings. Syslog and log upload remain available."
              : s.connected
                ? "Connection verified."
                : "Configured but not verified. Run a connection test."}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-wrap items-end gap-3">
        <div className="flex gap-2 text-xs text-muted-foreground">
          {s &&
            Object.entries(s.counts).map(([k, v]) => (
              <Badge key={k} variant="outline">
                {k}: {v}
              </Badge>
            ))}
        </div>
        <div className="ml-auto flex flex-wrap items-end gap-2">
          <Button variant="outline" size="sm" onClick={() => test.mutate()} disabled={test.isPending}>
            {test.isPending ? <Spinner /> : <ShieldQuestion />} Test connection
          </Button>
          <div className="space-y-1">
            <Label>Window</Label>
            <Select className="h-8 w-28" value={hours} onChange={(e) => setHours(Number(e.target.value))}>
              <option value={1}>1 hour</option>
              <option value={24}>24 hours</option>
              <option value={168}>7 days</option>
              <option value={720}>30 days</option>
            </Select>
          </div>
          <label className="flex h-8 items-center gap-1.5 text-xs">
            <input type="checkbox" checked={authOnly} onChange={(e) => setAuthOnly(e.target.checked)} /> Auth alerts only
          </label>
          <Button size="sm" onClick={() => sync.mutate()} disabled={!s?.indexer_configured || sync.isPending}>
            {sync.isPending ? <Spinner /> : <RefreshCw />} Sync from Wazuh
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}

function AuthAnalysisPanel() {
  const [hours, setHours] = useState(168);
  const [result, setResult] = useState<AuthAnalysis | null>(null);
  const run = useMutation({
    mutationFn: () => api.runAuthAnalysis({ hours }),
    onSuccess: setResult,
    onError: (e) => toast.error(errorMessage(e)),
  });
  return (
    <Card>
      <CardHeader>
        <CardTitle>Authentication event analysis</CardTitle>
        <CardDescription>
          Run the failed-login detection engine over all stored authentication events (thresholds configurable in Settings).
        </CardDescription>
      </CardHeader>
      <CardContent>
        <div className="flex flex-wrap items-end gap-2">
          <Select className="h-8 w-36" value={hours} onChange={(e) => setHours(Number(e.target.value))}>
            <option value={24}>Last 24 hours</option>
            <option value={168}>Last 7 days</option>
            <option value={720}>Last 30 days</option>
          </Select>
          <Button size="sm" onClick={() => run.mutate()} disabled={run.isPending}>
            {run.isPending ? <Spinner /> : <Play />} Analyse
          </Button>
          {result && (
            <span className="text-xs text-muted-foreground">
              {result.stats.total_events} events · {result.stats.failed_logins} failed · {result.stats.invalid_user_attempts} invalid user ·{" "}
              {result.stats.successful_logins} success · overall: <b className="text-foreground">{humanize(result.classification)}</b>
            </span>
          )}
        </div>
        {result && (
          <Table className="mt-3">
            <THead>
              <TR>
                <TH>Classification</TH>
                <TH>Source IP</TH>
                <TH>Accounts</TH>
                <TH>Systems</TH>
                <TH>Count</TH>
                <TH>Confidence</TH>
              </TR>
            </THead>
            <TBody>
              {result.detections.map((d, i) => (
                <TR key={i}>
                  <TD>
                    <div className="flex items-center gap-2">
                      <SeverityBadge severity={d.severity} />
                      <span className="text-xs">{humanize(d.classification)}</span>
                    </div>
                    <p className="mt-1 max-w-md text-[11px] text-muted-foreground">{d.description}</p>
                  </TD>
                  <TD className="mono">{d.src_ip}</TD>
                  <TD className="max-w-[200px] truncate text-xs" title={d.usernames.join(", ")}>
                    {d.usernames.join(", ")}
                  </TD>
                  <TD className="text-xs">{d.target_systems.join(", ")}</TD>
                  <TD className="tabular-nums">{d.count}</TD>
                  <TD className="text-xs">{d.confidence}</TD>
                </TR>
              ))}
              {result.detections.length === 0 && (
                <TR>
                  <TD colSpan={6} className="text-center text-xs text-muted-foreground">
                    No authentication events in this window.
                  </TD>
                </TR>
              )}
            </TBody>
          </Table>
        )}
      </CardContent>
    </Card>
  );
}

function AlertDetail({ id, onClose }: { id: string; onClose: () => void }) {
  const navigate = useNavigate();
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["alert", id], queryFn: () => api.alert(id) });
  const investigate = useMutation({
    mutationFn: () => api.investigateAlert(id),
    onSuccess: (r) => {
      toast.success(`Investigation started in ${r.case.case_number}`);
      qc.invalidateQueries();
      navigate(`/cases/${r.case.id}`);
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  const a = q.data;
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent title="Alert details" description={a?.rule_description} className="max-w-3xl">
        {q.isLoading && <LoadingBlock />}
        {a && (
          <>
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={a.severity} />
              <Badge variant="outline">Rule {a.rule_id} · level {a.rule_level}</Badge>
              <Badge variant="secondary">{a.source}</Badge>
              <StatusBadge status={a.status} />
              <SimulatedBadge show={a.is_simulated} />
              {a.mitre_ids.map((m) => (
                <Badge key={m}>{m}</Badge>
              ))}
            </div>
            <Tabs defaultValue="summary">
              <TabsList>
                <TabsTrigger value="summary">Summary</TabsTrigger>
                <TabsTrigger value="auth">Auth event</TabsTrigger>
                <TabsTrigger value="raw">Raw log</TabsTrigger>
              </TabsList>
              <TabsContent value="summary">
                <dl className="grid grid-cols-2 gap-x-4 gap-y-2 text-sm md:grid-cols-3">
                  {[
                    ["Event time", fmtDate(a.event_time, { seconds: true })],
                    ["Source IP", a.src_ip],
                    ["Target account", a.dst_user ?? a.src_user],
                    ["Agent", a.agent_name],
                    ["Agent IP", a.agent_ip],
                    ["Groups", a.rule_groups.join(", ")],
                  ].map(([k, v]) => (
                    <div key={k}>
                      <dt className="text-[11px] text-muted-foreground">{k}</dt>
                      <dd className="break-all font-mono text-xs">{v || "—"}</dd>
                    </div>
                  ))}
                </dl>
                <pre className="mt-3 whitespace-pre-wrap break-all rounded-md bg-muted p-3 font-mono text-xs">{a.full_log || "—"}</pre>
              </TabsContent>
              <TabsContent value="auth">
                {a.auth_events?.length ? (
                  a.auth_events.map((e) => (
                    <dl key={e.id} className="grid grid-cols-2 gap-2 text-sm md:grid-cols-3">
                      {Object.entries({
                        Outcome: e.outcome,
                        "Source IP": e.src_ip,
                        Port: e.src_port,
                        Username: e.username,
                        "Target system": e.target_system,
                        Service: e.service,
                        Method: e.auth_method,
                      }).map(([k, v]) => (
                        <div key={k}>
                          <dt className="text-[11px] text-muted-foreground">{k}</dt>
                          <dd className="font-mono text-xs">{v ?? "—"}</dd>
                        </div>
                      ))}
                    </dl>
                  ))
                ) : (
                  <p className="text-sm text-muted-foreground">No authentication event was extracted from this alert.</p>
                )}
              </TabsContent>
              <TabsContent value="raw">
                <pre className="max-h-80 overflow-auto rounded-md bg-muted p-3 font-mono text-[11px]">{JSON.stringify(a.raw, null, 2)}</pre>
              </TabsContent>
            </Tabs>
            <div className="flex justify-end gap-2">
              {a.case_id && (
                <Button variant="outline" onClick={() => navigate(`/cases/${a.case_id}`)}>
                  Open case
                </Button>
              )}
              <Button onClick={() => investigate.mutate()} disabled={investigate.isPending}>
                {investigate.isPending ? <Spinner /> : <Play />} Start investigation
              </Button>
            </div>
          </>
        )}
      </DialogContent>
    </Dialog>
  );
}

export default function Alerts() {
  const qc = useQueryClient();
  const fileRef = useRef<HTMLInputElement>(null);
  const health = useQuery({ queryKey: ["health"], queryFn: api.health });
  const [q, setQ] = useState("");
  const [search, setSearch] = useState("");
  const [sev, setSev] = useState<string[]>([]);
  const [source, setSource] = useState("");
  const [status, setStatus] = useState("");
  const [authOnly, setAuthOnly] = useState(false);
  const [page, setPage] = useState(1);
  const [selected, setSelected] = useState<string | null>(null);
  const params = { q: search, severity: sev, source, status, auth_only: authOnly, page, page_size: 25 };
  const alerts = useQuery({ queryKey: ["alerts", params], queryFn: () => api.alerts(params), refetchInterval: 20_000 });

  const upload = useMutation({
    mutationFn: api.uploadLogs,
    onSuccess: (r) => {
      toast.success(`Uploaded: ${r.created} new alerts, ${r.auth_events} auth events (${r.duplicates} duplicates)`);
      qc.invalidateQueries();
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  const demo = useMutation({
    mutationFn: () => api.loadDemo(true),
    onSuccess: (r) => {
      toast.success(`Loaded ${r.created} simulated alerts`, { description: r.notice });
      qc.invalidateQueries();
    },
    onError: (e) => toast.error(errorMessage(e)),
  });

  return (
    <div className="space-y-4">
      <PageHeader
        title="SIEM Alerts"
        description="Alerts from Wazuh, syslog and uploaded logs. Select an alert to view the raw log and start an investigation."
        actions={
          <>
            <input
              ref={fileRef}
              type="file"
              accept=".json,.ndjson,.log,.txt"
              className="hidden"
              onChange={(e) => {
                const f = e.target.files?.[0];
                if (f) upload.mutate(f);
                e.target.value = "";
              }}
            />
            <Button variant="outline" onClick={() => fileRef.current?.click()} disabled={upload.isPending}>
              {upload.isPending ? <Spinner /> : <Upload />} Upload logs
            </Button>
            {health.data?.demo_mode && (
              <Button variant="secondary" onClick={() => demo.mutate()} disabled={demo.isPending}>
                {demo.isPending ? <Spinner /> : <FlaskConical />} Load demo data
              </Button>
            )}
          </>
        }
      />
      <SiemPanel />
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
              <Input className="pl-8" placeholder="Search description, log, IP, user, host, rule…" value={q} onChange={(e) => setQ(e.target.value)} />
            </div>
            <div className="flex gap-1">
              {SEVS.map((s) => (
                <button
                  key={s}
                  type="button"
                  onClick={() => {
                    setSev(sev.includes(s) ? sev.filter((x) => x !== s) : [...sev, s]);
                    setPage(1);
                  }}
                  className={cn("rounded-md border px-2 py-1 text-[11px] uppercase", sev.includes(s) ? "border-primary bg-primary/10" : "opacity-60")}
                >
                  {s}
                </button>
              ))}
            </div>
            <Select className="w-32" value={source} onChange={(e) => (setSource(e.target.value), setPage(1))} aria-label="Source">
              <option value="">All sources</option>
              <option value="wazuh">Wazuh</option>
              <option value="syslog">Syslog</option>
              <option value="upload">Upload</option>
              <option value="demo">Demo</option>
            </Select>
            <Select className="w-36" value={status} onChange={(e) => (setStatus(e.target.value), setPage(1))} aria-label="Status">
              <option value="">Any status</option>
              <option value="new">New</option>
              <option value="investigating">Investigating</option>
              <option value="triaged">Triaged</option>
              <option value="closed">Closed</option>
            </Select>
            <label className="flex items-center gap-1.5 text-xs">
              <input type="checkbox" checked={authOnly} onChange={(e) => (setAuthOnly(e.target.checked), setPage(1))} /> Authentication only
            </label>
            <Button type="submit" size="sm">
              Search
            </Button>
          </form>
          <div className="mt-3">
            {alerts.isLoading ? (
              <LoadingBlock />
            ) : alerts.isError ? (
              <ErrorState message={errorMessage(alerts.error)} onRetry={() => alerts.refetch()} />
            ) : alerts.data!.items.length === 0 ? (
              <EmptyState title="No alerts match" description="Adjust filters, sync from Wazuh, upload logs or load demo data." />
            ) : (
              <>
                <Table>
                  <THead>
                    <TR>
                      <TH>Time</TH>
                      <TH>Severity</TH>
                      <TH>Rule</TH>
                      <TH>Description</TH>
                      <TH>Source IP</TH>
                      <TH>Account</TH>
                      <TH>Agent</TH>
                      <TH>Status</TH>
                    </TR>
                  </THead>
                  <TBody>
                    {alerts.data!.items.map((a) => (
                      <TR key={a.id} className="cursor-pointer" onClick={() => setSelected(a.id)}>
                        <TD className="whitespace-nowrap text-xs text-muted-foreground">{fmtDate(a.event_time, { seconds: true })}</TD>
                        <TD>
                          <SeverityBadge severity={a.severity} />
                        </TD>
                        <TD className="mono">{a.rule_id}</TD>
                        <TD className="max-w-[360px]">
                          <div className="flex items-center gap-1.5">
                            <span className="truncate text-xs">{a.rule_description}</span>
                            {a.is_simulated && <FlaskConical className="h-3 w-3 shrink-0 text-amber-400" aria-label="Simulated" />}
                          </div>
                        </TD>
                        <TD className="mono">{a.src_ip ?? "—"}</TD>
                        <TD className="mono">{a.dst_user ?? a.src_user ?? "—"}</TD>
                        <TD className="text-xs">{a.agent_name ?? "—"}</TD>
                        <TD>
                          <StatusBadge status={a.status} />
                        </TD>
                      </TR>
                    ))}
                  </TBody>
                </Table>
                <Pagination page={page} pageSize={25} total={alerts.data!.total} onPage={setPage} />
              </>
            )}
          </div>
        </CardContent>
      </Card>
      <AuthAnalysisPanel />
      {selected && <AlertDetail id={selected} onClose={() => setSelected(null)} />}
    </div>
  );
}
