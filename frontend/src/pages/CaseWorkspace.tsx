import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Activity,
  Bot,
  BookOpen,
  ExternalLink,
  FileText,
  Fingerprint,
  GitBranch,
  History,
  KeyRound,
  ListChecks,
  Play,
  Radar,
  ShieldAlert,
} from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { toast } from "sonner";
import { AuthTimeline } from "@/components/case/AuthTimeline";
import { CaseActions } from "@/components/case/CaseActions";
import { EvidenceGraph } from "@/components/case/EvidenceGraph";
import { Pipeline } from "@/components/case/Pipeline";
import {
  EmptyState,
  ErrorState,
  LoadingBlock,
  ModeBadge,
  RiskGauge,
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
  Textarea,
} from "@/components/ui";
import { cn, fmtDate, fmtRelative, humanize } from "@/lib/utils";
import { api, errorMessage } from "@/services/api";
import type { CaseDetail, Investigation } from "@/types";

const VERDICT_CLASS: Record<string, string> = {
  malicious: "text-sev-critical",
  suspicious: "text-sev-high",
  benign: "text-sev-low",
  unknown: "text-muted-foreground",
};

function KeyFacts({ inv }: { inv: Investigation }) {
  const a = inv.auth_analysis;
  if (!a) return null;
  const topIp = a.groups.by_source_ip[0];
  const topUser = a.groups.by_account[0];
  const topSys = a.groups.by_target_system[0];
  const facts = [
    { label: "Source IP", value: topIp?.src_ip, sub: topIp ? `${topIp.failures} failures · ${topIp.successes} success` : "" },
    { label: "Target account", value: topUser?.username, sub: topUser ? `${topUser.failures} failures · ${topUser.successes} success` : "" },
    { label: "Target system", value: topSys?.target_system, sub: topSys ? `${topSys.total} events` : "" },
    {
      label: "Failed login count",
      value: String(a.stats.failed_logins + a.stats.invalid_user_attempts),
      sub: `${a.stats.invalid_user_attempts} invalid-user · ${a.stats.successful_logins} successful`,
    },
  ];
  return (
    <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
      {facts.map((f) => (
        <Card key={f.label} className="p-3">
          <p className="text-[11px] text-muted-foreground">{f.label}</p>
          <p className="mt-0.5 truncate font-mono text-sm font-semibold">{f.value ?? "—"}</p>
          <p className="text-[11px] text-muted-foreground">{f.sub}</p>
        </Card>
      ))}
    </div>
  );
}

function Overview({ c, inv }: { c: CaseDetail; inv: Investigation }) {
  const f = inv.findings;
  const ev = Object.fromEntries((inv.correlation?.evidence ?? []).map((e) => [e.id, e]));
  return (
    <div className="space-y-4">
      <KeyFacts inv={inv} />
      <div className="grid gap-4 lg:grid-cols-3">
        <Card>
          <CardHeader>
            <CardTitle>Risk score</CardTitle>
            <CardDescription>Deterministic and explainable – the LLM cannot change it</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="flex items-center gap-4">
              <RiskGauge score={inv.risk_score} level={inv.risk_level} />
              <div className="text-xs text-muted-foreground">
                Engine classification
                <p className="text-sm font-medium text-foreground">{humanize(inv.auth_analysis?.classification)}</p>
                {f && (
                  <>
                    <span className="mt-2 block">Assessment</span>
                    <p className="text-sm font-medium text-foreground">{humanize(f.assessment)}</p>
                  </>
                )}
              </div>
            </div>
            <ul className="mt-3 space-y-1.5">
              {inv.risk_factors?.map((r) => (
                <li key={r.factor} className="flex gap-2 text-xs">
                  <span className="w-8 shrink-0 text-right font-mono text-primary">+{r.points}</span>
                  <span>
                    <span className="font-medium">{r.factor}</span>
                    {r.simulated && <SimulatedBadge />}
                    <span className="block text-muted-foreground">{r.detail}</span>
                  </span>
                </li>
              ))}
            </ul>
          </CardContent>
        </Card>
        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              AI findings <ModeBadge mode={inv.analysis_mode} model={inv.llm_model} />
            </CardTitle>
            {inv.analysis_mode === "rule_based_fallback" && (
              <CardDescription className="text-amber-400">LLM unavailable: {inv.llm_error}. Showing rule-based output.</CardDescription>
            )}
          </CardHeader>
          <CardContent className="space-y-3">
            {f ? (
              <>
                <p className="text-sm leading-relaxed">{f.executive_summary}</p>
                <div className="space-y-2">
                  {f.findings.map((x, i) => (
                    <div key={i} className="rounded-md border p-3">
                      <div className="flex items-center gap-2">
                        <SeverityBadge severity={x.severity} />
                        <span className="text-sm font-medium">{x.title}</span>
                      </div>
                      <p className="mt-1 text-xs text-muted-foreground">{x.detail}</p>
                      <div className="mt-1.5 flex flex-wrap gap-1">
                        {x.evidence_ids.map((id) =>
                          ev[id] ? (
                            <Badge key={id} variant="outline" title={ev[id].description}>
                              {id}
                            </Badge>
                          ) : (
                            <Badge key={id} variant="destructive" title="Cited evidence ID does not exist – ignored">
                              {id}?
                            </Badge>
                          ),
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              </>
            ) : (
              <p className="text-sm text-muted-foreground">No findings yet.</p>
            )}
          </CardContent>
        </Card>
      </div>
      {f && (
        <div className="grid gap-4 lg:grid-cols-3">
          {[
            { title: "Recommended investigation steps", items: f.recommended_investigation_steps, icon: <ListChecks className="h-4 w-4" /> },
            { title: "Recommended remediation actions", items: f.recommended_remediation_actions, icon: <ShieldAlert className="h-4 w-4" /> },
            { title: "Missing information", items: f.missing_information, icon: <Radar className="h-4 w-4" /> },
          ].map((s) => (
            <Card key={s.title}>
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-primary">
                  {s.icon}
                  <span className="text-foreground">{s.title}</span>
                </CardTitle>
              </CardHeader>
              <CardContent>
                <ol className="list-decimal space-y-1.5 pl-4 text-xs">
                  {s.items.length ? s.items.map((x, i) => <li key={i}>{x}</li>) : <li className="list-none text-muted-foreground">None</li>}
                </ol>
              </CardContent>
            </Card>
          ))}
        </div>
      )}
      {c.reports[0] && (
        <Card className="flex flex-wrap items-center justify-between gap-2 p-4">
          <div className="text-sm">
            Latest report <b>v{c.reports[0].version}</b> · {c.reports[0].generated_by === "llm" ? "LLM" : "Rule-based fallback"} · <StatusBadge status={c.reports[0].review_status} />
          </div>
          <Button asChild size="sm">
            <Link to={`/reports/${c.reports[0].id}`}>
              <FileText /> Open report
            </Link>
          </Button>
        </Card>
      )}
    </div>
  );
}

function AuthTab({ inv }: { inv: Investigation }) {
  const a = inv.auth_analysis!;
  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <CardTitle>Detections</CardTitle>
          <CardDescription>
            Thresholds: {a.thresholds.brute_force_threshold} failures / {a.thresholds.window_minutes} min (brute force) ·{" "}
            {a.thresholds.spray_distinct_users} accounts (spraying) · {a.thresholds.success_after_failures} failures before success
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-2">
          {a.detections.map((d, i) => (
            <div key={i} className="rounded-md border p-3">
              <div className="flex flex-wrap items-center gap-2">
                <SeverityBadge severity={d.severity} />
                <span className="text-sm font-medium">{humanize(d.classification)}</span>
                <Badge variant="outline">confidence: {d.confidence}</Badge>
              </div>
              <p className="mt-1 text-xs text-muted-foreground">{d.description}</p>
              <p className="mt-1 text-[11px] text-muted-foreground">
                {fmtDate(d.window_start, { seconds: true })} → {fmtDate(d.window_end, { seconds: true })} · accounts:{" "}
                <span className="font-mono">{d.usernames.slice(0, 12).join(", ")}</span>
              </p>
            </div>
          ))}
          {a.detections.length === 0 && <p className="text-sm text-muted-foreground">No detections.</p>}
        </CardContent>
      </Card>
      <LoginContextCard inv={inv} />
      <Card>
        <CardHeader>
          <CardTitle>Authentication timeline</CardTitle>
        </CardHeader>
        <CardContent>
          <AuthTimeline events={a.timeline} />
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>Grouped activity</CardTitle>
          <CardDescription>By source IP, target account and target system</CardDescription>
        </CardHeader>
        <CardContent>
          <Tabs defaultValue="ip">
            <TabsList>
              <TabsTrigger value="ip">Source IP</TabsTrigger>
              <TabsTrigger value="user">Account</TabsTrigger>
              <TabsTrigger value="sys">System</TabsTrigger>
            </TabsList>
            {(
              [
                ["ip", a.groups.by_source_ip, "src_ip"],
                ["user", a.groups.by_account, "username"],
                ["sys", a.groups.by_target_system, "target_system"],
              ] as const
            ).map(([k, rows, field]) => (
              <TabsContent key={k} value={k}>
                <Table>
                  <THead>
                    <TR>
                      <TH>{humanize(field)}</TH>
                      <TH>Failures</TH>
                      <TH>Invalid user</TH>
                      <TH>Success</TH>
                      <TH>Max / window</TH>
                      <TH>First seen</TH>
                      <TH>Last seen</TH>
                    </TR>
                  </THead>
                  <TBody>
                    {rows.map((g) => (
                      <TR key={String(g[field])}>
                        <TD className="mono">{String(g[field])}</TD>
                        <TD className="tabular-nums">{g.failures}</TD>
                        <TD className="tabular-nums">{g.invalid_user}</TD>
                        <TD className="tabular-nums">{g.successes}</TD>
                        <TD className="tabular-nums">{g.max_failures_in_window}</TD>
                        <TD className="text-xs">{fmtDate(g.first_seen, { seconds: true })}</TD>
                        <TD className="text-xs">{fmtDate(g.last_seen, { seconds: true })}</TD>
                      </TR>
                    ))}
                  </TBody>
                </Table>
              </TabsContent>
            ))}
          </Tabs>
        </CardContent>
      </Card>
    </div>
  );
}

function LoginContextCard({ inv }: { inv: Investigation }) {
  const ctx = inv.auth_analysis?.context;
  if (!ctx) return null;
  const locations = Object.entries(ctx.locations);
  return (
    <Card>
      <CardHeader>
        <CardTitle>Login context</CardTitle>
        <CardDescription>
          Impossible travel and unfamiliar sources, compared with the last {ctx.baseline_days} days of successful logins
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        {ctx.detections.map((d, i) => (
          <div key={i} className="rounded-md border border-red-500/40 bg-red-500/5 p-3">
            <div className="flex items-center gap-2">
              <SeverityBadge severity={d.severity} />
              <span className="text-sm font-medium">Impossible travel</span>
            </div>
            <p className="mt-1 text-xs text-muted-foreground">{d.description}</p>
          </div>
        ))}
        {ctx.findings.map((f, i) => (
          <div key={i} className="flex gap-2 text-xs">
            <Badge variant={f.type === "unfamiliar_source" ? "warning" : "outline"}>
              {f.type === "unfamiliar_source" ? "Unfamiliar source" : "No baseline"}
            </Badge>
            <span className="text-muted-foreground">{f.description}</span>
          </div>
        ))}
        {!ctx.detections.length && !ctx.findings.length && (
          <p className="text-sm text-muted-foreground">No successful logins in this activity, so there is nothing to compare.</p>
        )}
        {locations.length > 0 && (
          <div className="flex flex-wrap gap-2 border-t pt-3">
            {locations.map(([ip, g]) => (
              <Badge key={ip} variant="secondary" title={g.org}>
                <span className="font-mono">{ip}</span> · {[g.city, g.country].filter(Boolean).join(", ")}
              </Badge>
            ))}
          </div>
        )}
        {locations.length === 0 && (
          <p className="text-[11px] text-muted-foreground">Private and lab addresses are never geolocated.</p>
        )}
      </CardContent>
    </Card>
  );
}

function MitreTab({ inv }: { inv: Investigation }) {
  const maps = inv.mitre_mappings ?? [];
  if (!maps.length) return <EmptyState title="No ATT&CK techniques mapped" description="No evidence supported a technique mapping." />;
  return (
    <div className="grid gap-3 lg:grid-cols-2">
      {maps.map((m) => (
        <Card key={m.technique_id}>
          <CardHeader>
            <div className="flex items-center justify-between gap-2">
              <CardTitle className="flex items-center gap-2">
                <span className="font-mono text-primary">{m.technique_id}</span> {m.name}
              </CardTitle>
              <Badge variant={m.confidence === "high" ? "destructive" : m.confidence === "medium" ? "warning" : "secondary"}>
                {m.confidence} confidence
              </Badge>
            </div>
            <div className="flex flex-wrap gap-1">
              {m.tactics.map((t) => (
                <Badge key={t} variant="outline">
                  {t}
                </Badge>
              ))}
            </div>
          </CardHeader>
          <CardContent className="space-y-2 text-xs">
            <p className="line-clamp-4 text-muted-foreground">{m.description}</p>
            <div>
              <p className="font-medium">Supporting evidence</p>
              <ul className="mt-1 list-disc space-y-1 pl-4 text-muted-foreground">
                {m.evidence.map((e, i) => (
                  <li key={i}>{e}</li>
                ))}
              </ul>
            </div>
            <p className="text-muted-foreground">
              <span className="font-medium text-foreground">Basis:</span> {m.basis.join("; ")}
            </p>
            <a href={m.url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-primary hover:underline">
              attack.mitre.org <ExternalLink className="h-3 w-3" />
            </a>
          </CardContent>
        </Card>
      ))}
    </div>
  );
}

function IntelTab({ inv }: { inv: Investigation }) {
  const ent = inv.enrichment ?? [];
  if (!ent.length) return <EmptyState title="No enrichable indicators" />;
  return (
    <div className="space-y-3">
      <p className="text-xs text-muted-foreground">
        Only public IPs are looked up; private addresses never leave your network. The Tor list, Spamhaus, blocklist.de, CINS Army, Emerging Threats, Feodo Tracker and IPinfo work without
        keys; VirusTotal, AbuseIPDB, GreyNoise, Shodan and OTX need a key (all have free tiers). Demo results are labelled simulated.
      </p>
      {ent.map((e) => (
        <Card key={e.value}>
          <CardHeader>
            <CardTitle className="font-mono">
              {e.value} <span className="font-sans text-xs font-normal text-muted-foreground">({e.type})</span>
            </CardTitle>
          </CardHeader>
          <CardContent>
            <Table>
              <THead>
                <TR>
                  <TH>Provider</TH>
                  <TH>Status</TH>
                  <TH>Verdict</TH>
                  <TH>Score</TH>
                  <TH>Summary</TH>
                </TR>
              </THead>
              <TBody>
                {e.results.map((r) => (
                  <TR key={r.provider}>
                    <TD className="text-xs font-medium">{r.provider}</TD>
                    <TD>
                      {r.is_simulated ? <SimulatedBadge /> : <Badge variant={r.status === "success" ? "success" : "outline"}>{humanize(r.status)}</Badge>}
                    </TD>
                    <TD className={cn("text-xs font-medium", VERDICT_CLASS[r.verdict])}>{r.verdict}</TD>
                    <TD className="tabular-nums text-xs">{r.score ?? "—"}</TD>
                    <TD className="max-w-[460px] text-xs text-muted-foreground">{r.summary}</TD>
                  </TR>
                ))}
              </TBody>
            </Table>
          </CardContent>
        </Card>
      ))}
    </div>
  );
}

function KnowledgeTab({ inv }: { inv: Investigation }) {
  const refs = inv.rag_references ?? [];
  if (!refs.length) return <EmptyState title="No knowledge retrieved" description="Upload playbooks and guides in the Knowledge Base." />;
  return (
    <div className="space-y-2">
      {refs.map((r, i) => (
        <Card key={r.chunk_id} className="p-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-sm font-medium">
              <Badge variant="outline">KB{i + 1}</Badge>
              {r.title}
              {r.section && <span className="text-xs text-muted-foreground">› {r.section}</span>}
              {r.page ? <span className="text-xs text-muted-foreground">p.{r.page}</span> : null}
            </div>
            <div className="flex items-center gap-2 text-[11px] text-muted-foreground">
              <Badge variant="secondary">{humanize(r.category)}</Badge>
              relevance {(r.score * 100).toFixed(0)}%
            </div>
          </div>
          <p className="mt-2 line-clamp-4 whitespace-pre-line text-xs text-muted-foreground">{r.text}</p>
          {r.query && <p className="mt-1 text-[10px] text-muted-foreground/70">retrieved for: “{r.query}”</p>}
        </Card>
      ))}
    </div>
  );
}

function EvidenceTab({ inv }: { inv: Investigation }) {
  const corr = inv.correlation;
  if (!corr) return null;
  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <CardTitle>Evidence graph</CardTitle>
          <CardDescription>Relationships between sources, detections, accounts, hosts, techniques and intel</CardDescription>
        </CardHeader>
        <CardContent>
          <EvidenceGraph nodes={corr.graph.nodes} edges={corr.graph.edges} />
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>Correlated evidence</CardTitle>
          <CardDescription>Every AI finding must cite these IDs</CardDescription>
        </CardHeader>
        <CardContent>
          <Table>
            <THead>
              <TR>
                <TH>ID</TH>
                <TH>Type</TH>
                <TH>Description</TH>
                <TH>Source</TH>
              </TR>
            </THead>
            <TBody>
              {corr.evidence.map((e) => (
                <TR key={e.id}>
                  <TD className="font-mono text-xs text-primary">{e.id}</TD>
                  <TD className="text-xs">
                    {humanize(e.type)} {e.simulated && <SimulatedBadge />}
                  </TD>
                  <TD className="max-w-[560px] text-xs">{e.description}</TD>
                  <TD className="text-xs text-muted-foreground">{e.source}</TD>
                </TR>
              ))}
            </TBody>
          </Table>
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>Related past cases</CardTitle>
        </CardHeader>
        <CardContent>
          {corr.related_cases.length ? (
            <ul className="space-y-1 text-sm">
              {corr.related_cases.map((r) => (
                <li key={r.case_id}>
                  <Link className="font-mono text-primary hover:underline" to={`/cases/${r.case_id}`}>
                    {r.case_number}
                  </Link>{" "}
                  {r.title} <StatusBadge status={r.status} />{" "}
                  <span className="text-xs text-muted-foreground">shares {r.shared_indicators.join(", ")}</span>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-sm text-muted-foreground">No previous cases share these indicators.</p>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

function HistoryTab({ c }: { c: CaseDetail }) {
  const qc = useQueryClient();
  const [note, setNote] = useState("");
  const audit = useQuery({ queryKey: ["case-audit", c.id], queryFn: () => api.caseAudit(c.id) });
  const add = useMutation({
    mutationFn: () => api.addNote(c.id, note),
    onSuccess: () => {
      setNote("");
      toast.success("Note added");
      qc.invalidateQueries({ queryKey: ["case", c.id] });
      qc.invalidateQueries({ queryKey: ["case-audit", c.id] });
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <Card>
        <CardHeader>
          <CardTitle>Analyst notes & activity</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <form
            className="space-y-2"
            onSubmit={(e) => {
              e.preventDefault();
              if (note.trim()) add.mutate();
            }}
          >
            <Textarea placeholder="Add an analyst note…" value={note} onChange={(e) => setNote(e.target.value)} />
            <div className="flex justify-end">
              <Button size="sm" type="submit" disabled={!note.trim() || add.isPending}>
                {add.isPending && <Spinner />} Add note
              </Button>
            </div>
          </form>
          <ul className="max-h-[460px] space-y-2 overflow-y-auto">
            {[...c.notes].reverse().map((n) => (
              <li key={n.id} className="rounded-md border p-2.5">
                <div className="flex items-center justify-between text-[11px] text-muted-foreground">
                  <span>
                    <Badge variant={n.note_type === "note" ? "default" : "secondary"}>{humanize(n.note_type)}</Badge>{" "}
                    {n.author?.full_name ?? "System"}
                  </span>
                  <span>{fmtDate(n.created_at)}</span>
                </div>
                <p className="mt-1 whitespace-pre-wrap text-xs">{n.content}</p>
              </li>
            ))}
          </ul>
        </CardContent>
      </Card>
      <div className="space-y-4">
        <Card>
          <CardHeader>
            <CardTitle>Investigation history</CardTitle>
          </CardHeader>
          <CardContent>
            <ul className="space-y-1.5 text-xs">
              {c.investigations.map((i) => (
                <li key={i.id} className="flex items-center justify-between gap-2 rounded-md border px-2.5 py-1.5">
                  <span className="flex items-center gap-2">
                    <StatusBadge status={i.status} /> {fmtDate(i.started_at)}
                  </span>
                  <span className="flex items-center gap-2">
                    <ModeBadge mode={i.analysis_mode} model={i.llm_model} />
                    {i.risk_score !== null && <span className="tabular-nums">risk {i.risk_score}</span>}
                  </span>
                </li>
              ))}
              {!c.investigations.length && <li className="text-muted-foreground">No investigations yet.</li>}
            </ul>
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle>Audit log</CardTitle>
          </CardHeader>
          <CardContent>
            <ul className="max-h-[360px] space-y-1 overflow-y-auto text-xs">
              {audit.data?.map((a) => (
                <li key={a.id} className="flex justify-between gap-2 border-b py-1.5 last:border-0">
                  <span>
                    <span className="font-mono text-primary">{a.action}</span> <span className="text-muted-foreground">by {a.actor_email}</span>
                  </span>
                  <span className="whitespace-nowrap text-muted-foreground">{fmtRelative(a.created_at)}</span>
                </li>
              ))}
            </ul>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}

export default function CaseWorkspace() {
  const { caseId = "" } = useParams();
  const qc = useQueryClient();
  const q = useQuery({
    queryKey: ["case", caseId],
    queryFn: () => api.case(caseId),
    refetchInterval: (query) => {
      const s = query.state.data?.latest_investigation?.status;
      return s === "running" || s === "queued" ? 2500 : false;
    },
  });
  const prevStatus = q.data?.latest_investigation?.status;
  const [lastStatus, setLastStatus] = useState<string | undefined>();
  useEffect(() => {
    if (lastStatus && (lastStatus === "running" || lastStatus === "queued") && prevStatus === "completed") {
      toast.success("Investigation completed – report ready for review");
      qc.invalidateQueries({ queryKey: ["case-audit", caseId] });
    }
    if (lastStatus && lastStatus !== "failed" && prevStatus === "failed") toast.error("Investigation failed");
    setLastStatus(prevStatus);
  }, [prevStatus]); // eslint-disable-line react-hooks/exhaustive-deps

  const run = useMutation({
    mutationFn: () => api.investigateCase(caseId),
    onSuccess: () => {
      toast.success("Investigation started");
      qc.invalidateQueries({ queryKey: ["case", caseId] });
    },
    onError: (e) => toast.error(errorMessage(e)),
  });

  if (q.isLoading) return <LoadingBlock />;
  if (q.isError) return <ErrorState message={errorMessage(q.error)} onRetry={() => q.refetch()} />;
  const c = q.data!;
  const inv = c.latest_investigation;
  const running = inv && (inv.status === "running" || inv.status === "queued");
  const done = inv?.status === "completed";

  return (
    <div className="space-y-4">
      <div className="flex flex-col gap-3 xl:flex-row xl:items-start xl:justify-between">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-sm text-primary">{c.case_number}</span>
            <StatusBadge status={c.status} />
            <SeverityBadge severity={c.severity} />
            <Badge variant="outline">{humanize(c.escalation_tier)}</Badge>
            {c.disposition && <Badge variant="success">{humanize(c.disposition)}</Badge>}
            <SimulatedBadge show={c.is_simulated} label="Contains simulated data" />
          </div>
          <h1 className="mt-1 text-lg font-semibold">{c.title}</h1>
          <p className="text-xs text-muted-foreground">
            Assignee: {c.assignee?.full_name ?? "Unassigned"} · created {fmtDate(c.created_at)} by {c.created_by?.full_name ?? "system"} ·{" "}
            {c.alert_count} linked alert(s)
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button size="sm" onClick={() => run.mutate()} disabled={!!running || run.isPending || c.status === "closed" || !c.alert_count}>
            {running || run.isPending ? <Spinner /> : <Play />} {inv ? "Re-run investigation" : "Run investigation"}
          </Button>
          <Button size="sm" variant="outline" asChild>
            <Link to={`/assistant/${c.id}`}>
              <Bot /> Ask AI
            </Link>
          </Button>
          <CaseActions key={c.updated_at} c={c} />
        </div>
      </div>

      {inv && (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Activity className="h-4 w-4 text-primary" /> LangGraph investigation pipeline <StatusBadge status={inv.status} />
            </CardTitle>
            {inv.error && <CardDescription className="text-destructive">{inv.error}</CardDescription>}
          </CardHeader>
          <CardContent>
            <Pipeline inv={inv} />
          </CardContent>
        </Card>
      )}

      {!inv && (
        <Card>
          <EmptyState
            title="No investigation yet"
            description={c.alert_count ? "Run the AI investigation pipeline for the linked alerts." : "Link alerts by investigating them from the SIEM Alerts page."}
          />
        </Card>
      )}

      {done && inv.auth_analysis && (
        <Tabs defaultValue="overview">
          <TabsList>
            <TabsTrigger value="overview">
              <ShieldAlert /> Overview
            </TabsTrigger>
            <TabsTrigger value="auth">
              <KeyRound /> Authentication
            </TabsTrigger>
            <TabsTrigger value="mitre">
              <Fingerprint /> MITRE ATT&CK
            </TabsTrigger>
            <TabsTrigger value="intel">
              <Radar /> Threat intel
            </TabsTrigger>
            <TabsTrigger value="kb">
              <BookOpen /> Knowledge
            </TabsTrigger>
            <TabsTrigger value="evidence">
              <GitBranch /> Evidence
            </TabsTrigger>
            <TabsTrigger value="alerts">Alerts ({c.alert_count})</TabsTrigger>
            <TabsTrigger value="history">
              <History /> Notes & history
            </TabsTrigger>
          </TabsList>
          <TabsContent value="overview">
            <Overview c={c} inv={inv} />
          </TabsContent>
          <TabsContent value="auth">
            <AuthTab inv={inv} />
          </TabsContent>
          <TabsContent value="mitre">
            <MitreTab inv={inv} />
          </TabsContent>
          <TabsContent value="intel">
            <IntelTab inv={inv} />
          </TabsContent>
          <TabsContent value="kb">
            <KnowledgeTab inv={inv} />
          </TabsContent>
          <TabsContent value="evidence">
            <EvidenceTab inv={inv} />
          </TabsContent>
          <TabsContent value="alerts">
            <Card>
              <CardContent className="pt-4">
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
                    </TR>
                  </THead>
                  <TBody>
                    {c.alerts.map((a) => (
                      <TR key={a.id}>
                        <TD className="whitespace-nowrap text-xs">{fmtDate(a.event_time, { seconds: true })}</TD>
                        <TD>
                          <SeverityBadge severity={a.severity} />
                        </TD>
                        <TD className="mono">{a.rule_id}</TD>
                        <TD className="text-xs">{a.rule_description}</TD>
                        <TD className="mono">{a.src_ip}</TD>
                        <TD className="mono">{a.dst_user ?? a.src_user}</TD>
                        <TD className="text-xs">{a.agent_name}</TD>
                      </TR>
                    ))}
                  </TBody>
                </Table>
              </CardContent>
            </Card>
          </TabsContent>
          <TabsContent value="history">
            <HistoryTab c={c} />
          </TabsContent>
        </Tabs>
      )}
      {!done && <HistoryTab c={c} />}
    </div>
  );
}
