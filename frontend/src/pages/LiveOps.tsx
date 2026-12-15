import { useQuery } from "@tanstack/react-query";
import { Activity, Bot, Cable, Gauge, Network, Radio, Webhook } from "lucide-react";
import type { ReactNode } from "react";
import { Link } from "react-router-dom";
import { EmptyState, ErrorState, LoadingBlock, ModeBadge, PageHeader, SeverityBadge, StatCard, StatusBadge } from "@/components/common";
import { Badge, Button, Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui";
import { useLive } from "@/hooks/useLiveEvents";
import { cn, fmtDate, fmtRelative, humanize, STAGE_LABELS } from "@/lib/utils";
import { api, errorMessage } from "@/services/api";
import type { LiveEvent } from "@/types";

type Tone = "ok" | "warn" | "bad" | "off";
const TONE: Record<Tone, string> = {
  ok: "bg-emerald-400 shadow-[0_0_6px] shadow-emerald-400/60",
  warn: "bg-amber-400",
  bad: "bg-red-500",
  off: "bg-slate-500",
};

function Source({ icon, title, tone, state, detail }: { icon: ReactNode; title: string; tone: Tone; state: string; detail: string }) {
  return (
    <Card className="p-4">
      <div className="flex items-center justify-between">
        <span className="flex items-center gap-2 text-sm font-medium text-foreground [&_svg]:h-4 [&_svg]:w-4 [&_svg]:text-primary">
          {icon} {title}
        </span>
        <span className={cn("h-2.5 w-2.5 rounded-full", TONE[tone])} />
      </div>
      <p className="mt-2 text-sm">{state}</p>
      <p className="mt-0.5 text-[11px] text-muted-foreground">{detail}</p>
    </Card>
  );
}

function describe(e: LiveEvent): string {
  const d = e.data;
  switch (e.type) {
    case "alert.new":
      return `Alert ${d.rule_id ?? ""}: ${d.rule_description} (${d.src_ip ?? "no source"})`;
    case "alert.batch":
      return `Batch of ${d.count} alerts received`;
    case "triage.started":
      return `Auto-triage ${d.new_case ? "opened" : "re-investigating"} ${d.case_number}: ${humanize(String(d.classification))} from ${d.src_ip}`;
    case "triage.capped":
      return `${d.case_number} waits for an analyst: hourly limit of ${d.cap} automatic investigations reached`;
    case "investigation.progress":
      return `${STAGE_LABELS[String(d.stage)] ?? d.stage}: ${d.summary}`;
    case "investigation.completed":
      return `${d.case_number} investigated: risk ${d.risk_score}/100 (${d.risk_level})`;
    case "siem.degraded":
      return `Wazuh unreachable: ${d.error}`;
    case "siem.recovered":
      return "Wazuh connection restored";
    default:
      return `${d.action} by ${d.actor}`;
  }
}

export default function LiveOps() {
  const live = useLive();
  const status = useQuery({ queryKey: ["live-status"], queryFn: api.liveStatus, refetchInterval: 10_000 });
  const alerts = useQuery({ queryKey: ["alerts", "live-feed"], queryFn: () => api.alerts({ page_size: 15 }) });
  const invs = useQuery({ queryKey: ["investigations"], queryFn: () => api.investigations(6) });

  if (status.isLoading) return <LoadingBlock />;
  if (status.isError) return <ErrorState message={errorMessage(status.error)} onRetry={() => status.refetch()} />;
  const s = status.data!;
  const w = s.worker;
  const wazuh = s.sources.wazuh_poll;
  const syslog = s.sources.syslog;
  const wazuhTone: Tone = !wazuh.configured ? "off" : w.consecutive_failures ? "bad" : w.last_success ? "ok" : "warn";
  const anySource = wazuh.configured || s.sources.wazuh_webhook.configured || syslog.listening;

  return (
    <div className="space-y-4">
      <PageHeader
        title="Live Operations"
        description="Real-time view of what is arriving from your SIEM and what the AI is doing about it."
        actions={
          <Badge variant={live.connected ? "success" : "destructive"}>
            <span className={cn("h-2 w-2 rounded-full", live.connected ? "animate-pulse bg-emerald-400" : "bg-red-500")} />
            {live.connected ? "Stream connected" : "Stream reconnecting"}
          </Badge>
        }
      />

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <Source
          icon={<Network />}
          title="Wazuh polling"
          tone={wazuhTone}
          state={!wazuh.configured ? "Not configured" : w.consecutive_failures ? "Unreachable" : w.last_success ? "Connected" : "Waiting for first poll"}
          detail={w.last_error ?? (wazuh.configured ? `Every ${wazuh.poll_seconds}s, last success ${fmtRelative(w.last_success)}` : "Add the indexer in Settings → Wazuh")}
        />
        <Source
          icon={<Webhook />}
          title="Wazuh push"
          tone={s.sources.wazuh_webhook.configured ? "ok" : "off"}
          state={s.sources.wazuh_webhook.configured ? "Ingest key set" : "Not configured"}
          detail="Real-time alerts from the Wazuh manager"
        />
        <Source
          icon={<Cable />}
          title="Syslog receiver"
          tone={syslog.listening ? (syslog.last_received ? "ok" : "warn") : "bad"}
          state={syslog.listening ? `Listening on port ${syslog.port}` : "Not listening"}
          detail={`${syslog.received} messages, ${syslog.auth_lines} auth events, last ${fmtRelative(syslog.last_received)}`}
        />
        <Source
          icon={<Bot />}
          title="Auto-triage"
          tone={s.auto_triage ? "ok" : "off"}
          state={s.auto_triage ? "Enabled" : "Disabled"}
          detail={`Last run ${fmtRelative(w.last_triage)}. Cases always wait for analyst review.`}
        />
      </div>

      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <StatCard label="Alerts, last 5 min" value={s.rates.alerts_last_5m} icon={<Radio />} hint={`last received ${fmtRelative(s.rates.last_alert_at)}`} />
        <StatCard label="Alerts, last hour" value={s.rates.alerts_last_hour} icon={<Gauge />} />
        <StatCard label="Investigating now" value={s.queue.investigations_running} icon={<Activity />} tone="medium" />
        <StatCard label="Queued" value={s.queue.investigations_queued} icon={<Activity />} tone="low" hint="One at a time on the GPU" />
      </div>

      <div className="grid gap-4 xl:grid-cols-3">
        <Card className="xl:col-span-2">
          <CardHeader>
            <CardTitle>Incoming alerts</CardTitle>
            <CardDescription>Updates the moment an alert arrives</CardDescription>
          </CardHeader>
          <CardContent>
            {alerts.data?.items.length ? (
              <ul className="divide-y">
                {alerts.data.items.map((a) => (
                  <li key={a.id} className="flex items-center gap-3 py-2 animate-in fade-in-0 slide-in-from-top-1">
                    <SeverityBadge severity={a.severity} className="w-20 justify-center" />
                    <div className="min-w-0 flex-1">
                      <p className="truncate text-xs">{a.rule_description}</p>
                      <p className="truncate font-mono text-[11px] text-muted-foreground">
                        {a.src_ip ?? "no source IP"} → {a.dst_user ?? a.src_user ?? "unknown account"} @ {a.agent_name ?? "unknown host"}
                      </p>
                    </div>
                    <Badge variant="outline">{a.source}</Badge>
                    <span className="w-16 text-right text-[11px] text-muted-foreground">{fmtRelative(a.event_time)}</span>
                    {a.case_id && (
                      <Button size="sm" variant="ghost" asChild>
                        <Link to={`/cases/${a.case_id}`}>Case</Link>
                      </Button>
                    )}
                  </li>
                ))}
              </ul>
            ) : (
              <EmptyState
                title="Waiting for real events"
                description={anySource ? "Sources are ready. Alerts appear here the moment they arrive." : "Connect a source in Settings → Wazuh."}
              />
            )}
          </CardContent>
        </Card>

        <div className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>Investigations</CardTitle>
            </CardHeader>
            <CardContent className="space-y-2">
              {invs.data?.map((i) => (
                <Link key={i.id} to={`/cases/${i.case_id}`} className="block rounded-md border p-2 hover:bg-accent/40">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-xs text-primary">{i.case_number}</span>
                    <StatusBadge status={i.status} />
                  </div>
                  <p className="mt-1 truncate text-xs">{i.case_title}</p>
                  <div className="mt-1 flex items-center justify-between text-[11px] text-muted-foreground">
                    <span>{i.status === "running" ? (STAGE_LABELS[i.current_stage] ?? i.current_stage) : fmtDate(i.started_at)}</span>
                    {i.status === "completed" ? <span>risk {i.risk_score}</span> : <ModeBadge mode={i.analysis_mode} model={i.llm_model} />}
                  </div>
                </Link>
              ))}
              {invs.data?.length === 0 && <p className="text-xs text-muted-foreground">None yet.</p>}
            </CardContent>
          </Card>
          <Card>
            <CardHeader>
              <CardTitle>Event stream</CardTitle>
              <CardDescription>Since you opened this session</CardDescription>
            </CardHeader>
            <CardContent>
              <ul className="max-h-72 space-y-1 overflow-y-auto font-mono text-[11px]">
                {live.events.map((e, i) => (
                  <li key={`${e.ts}-${i}`} className="flex gap-2">
                    <span className="shrink-0 text-muted-foreground">{new Date(e.ts).toLocaleTimeString()}</span>
                    <span className="break-words">{describe(e)}</span>
                  </li>
                ))}
                {!live.events.length && <li className="text-muted-foreground">Listening…</li>}
              </ul>
            </CardContent>
          </Card>
        </div>
      </div>
    </div>
  );
}
