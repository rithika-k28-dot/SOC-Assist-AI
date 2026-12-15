import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertOctagon, Bell, BriefcaseBusiness, Bot, KeyRound, ShieldAlert, Timer } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { toast } from "sonner";
import {
  EmptyState,
  ErrorState,
  LoadingBlock,
  ModeBadge,
  PageHeader,
  SeverityBadge,
  SimulatedBadge,
  StatCard,
  StatusBadge,
} from "@/components/common";
import { Button, Card, CardContent, CardDescription, CardHeader, CardTitle, Select } from "@/components/ui";
import { fmtRelative, humanize } from "@/lib/utils";
import { api, errorMessage } from "@/services/api";

const SEV_COLORS: Record<string, string> = {
  low: "hsl(152 60% 45%)",
  medium: "hsl(43 96% 56%)",
  high: "hsl(25 95% 58%)",
  critical: "hsl(0 84% 62%)",
};
function fmtDuration(seconds: number | null) {
  if (seconds === null) return "—";
  if (seconds < 90) return `${seconds}s`;
  if (seconds < 5400) return `${Math.round(seconds / 60)}m`;
  return `${(seconds / 3600).toFixed(1)}h`;
}

const TOOLTIP = {
  contentStyle: { background: "hsl(222 40% 10%)", border: "1px solid hsl(217 30% 18%)", borderRadius: 8, fontSize: 12 },
  labelStyle: { color: "hsl(215 20% 75%)" },
};

export default function Dashboard() {
  const [hours, setHours] = useState(168);
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["dashboard", hours], queryFn: () => api.dashboard(hours), refetchInterval: 30_000 });
  const health = useQuery({ queryKey: ["health"], queryFn: api.health });
  const demoMode = !!health.data?.demo_mode;
  const demo = useMutation({
    mutationFn: () => api.loadDemo(true),
    onSuccess: (r) => {
      toast.success(`Loaded ${r.created} simulated alerts`, { description: r.notice });
      qc.invalidateQueries();
    },
    onError: (e) => toast.error(errorMessage(e)),
  });

  if (q.isLoading) return <LoadingBlock />;
  if (q.isError) return <ErrorState message={errorMessage(q.error)} onRetry={() => q.refetch()} />;
  const d = q.data!;
  const fmtTick = (t: string) =>
    new Date(t).toLocaleString(undefined, d.trend_bucket === "hour" ? { hour: "2-digit", day: "2-digit" } : { month: "short", day: "2-digit" });

  return (
    <div>
      <PageHeader
        title="Security Operations Dashboard"
        description={
          <span className="flex flex-wrap items-center gap-2">
            {demoMode ? "Demo mode: simulated data is included." : "Live metrics from real events. Updates automatically."}
            {d.data_provenance.simulated_alerts > 0 && (
              <SimulatedBadge label={`${d.data_provenance.simulated_alerts} simulated / ${d.data_provenance.real_alerts} real alerts`} />
            )}
          </span>
        }
        actions={
          <Select value={hours} onChange={(e) => setHours(Number(e.target.value))} className="w-36" aria-label="Time window">
            <option value={24}>Last 24 hours</option>
            <option value={72}>Last 3 days</option>
            <option value={168}>Last 7 days</option>
            <option value={720}>Last 30 days</option>
          </Select>
        }
      />

      {d.total_alerts === 0 ? (
        <Card>
          <EmptyState
            title="No real alerts in this window"
            description="Connect Wazuh in Settings, or send syslog to port 5514. Alerts appear here as soon as they arrive."
            action={
              <div className="flex gap-2">
                {demoMode && (
                  <Button onClick={() => demo.mutate()} disabled={demo.isPending}>
                    Load demo data
                  </Button>
                )}
                <Button variant="outline" asChild>
                  <Link to="/live">Open Live Operations</Link>
                </Button>
              </div>
            }
          />
        </Card>
      ) : null}

      <div className="mt-4 grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        <StatCard label="Total alerts" value={d.total_alerts} icon={<Bell />} />
        <StatCard label="Critical alerts" value={d.critical_alerts} icon={<AlertOctagon />} tone="critical" hint={`${d.high_alerts} high`} />
        <StatCard label="Failed logins" value={d.failed_logins} icon={<KeyRound />} tone="high" hint={`${d.successful_logins} successful`} />
        <StatCard
          label="Suspicious auth events"
          value={d.suspicious_auth_events}
          icon={<ShieldAlert />}
          tone="medium"
          hint="flagged by investigations"
        />
        <StatCard label="Open cases" value={d.open_cases} icon={<BriefcaseBusiness />} hint={`${d.case_status.escalated ?? 0} escalated`} />
        <StatCard label="Auto-triaged cases" value={d.sla.auto_cases} icon={<Bot />} tone="low" hint="opened without analyst action" />
      </div>

      <div className="mt-3 grid grid-cols-2 gap-3 md:grid-cols-3">
        <StatCard label="Mean time to triage" value={fmtDuration(d.sla.mean_triage_seconds)} icon={<Timer />} hint="case opened to AI report ready" />
        <StatCard label="Mean time to close" value={fmtDuration(d.sla.mean_close_seconds)} icon={<Timer />} hint={`${d.sla.closed_cases} closed in this window`} />
        <StatCard label="Case backlog" value={(d.case_status.pending_review ?? 0) + (d.case_status.escalated ?? 0)} icon={<BriefcaseBusiness />} tone="medium" hint="pending review or escalated" />
      </div>

      <div className="mt-4 grid gap-4 xl:grid-cols-3">
        <Card className="xl:col-span-2">
          <CardHeader>
            <CardTitle>Authentication trends</CardTitle>
            <CardDescription>Failed, invalid-user and successful logins per {d.trend_bucket}</CardDescription>
          </CardHeader>
          <CardContent className="h-72">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={d.auth_trend}>
                <CartesianGrid stroke="hsl(217 30% 16%)" vertical={false} />
                <XAxis dataKey="time" tickFormatter={fmtTick} tick={{ fontSize: 11, fill: "hsl(215 20% 60%)" }} minTickGap={30} />
                <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: "hsl(215 20% 60%)" }} width={32} />
                <Tooltip {...TOOLTIP} labelFormatter={(t) => new Date(t as string).toLocaleString()} />
                <Legend wrapperStyle={{ fontSize: 12 }} />
                <Area type="monotone" dataKey="failure" name="Failed" stackId="1" stroke={SEV_COLORS.high} fill={SEV_COLORS.high} fillOpacity={0.35} />
                <Area type="monotone" dataKey="invalid_user" name="Invalid user" stackId="1" stroke={SEV_COLORS.critical} fill={SEV_COLORS.critical} fillOpacity={0.35} />
                <Area type="monotone" dataKey="success" name="Successful" stackId="1" stroke={SEV_COLORS.low} fill={SEV_COLORS.low} fillOpacity={0.35} />
              </AreaChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Alert severity distribution</CardTitle>
            <CardDescription>Based on Wazuh rule level</CardDescription>
          </CardHeader>
          <CardContent className="h-72">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie data={d.severity_distribution} dataKey="count" nameKey="severity" innerRadius={55} outerRadius={90} paddingAngle={2}>
                  {d.severity_distribution.map((s) => (
                    <Cell key={s.severity} fill={SEV_COLORS[s.severity]} stroke="transparent" />
                  ))}
                </Pie>
                <Tooltip {...TOOLTIP} />
                <Legend wrapperStyle={{ fontSize: 12 }} formatter={(v) => humanize(String(v))} />
              </PieChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>
      </div>

      <div className="mt-4 grid gap-4 xl:grid-cols-3">
        <Card>
          <CardHeader>
            <CardTitle>Top failing source IPs</CardTitle>
            <CardDescription>Failed + invalid-user attempts</CardDescription>
          </CardHeader>
          <CardContent className="h-64">
            {d.top_source_ips.length ? (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={d.top_source_ips} layout="vertical" margin={{ left: 10 }}>
                  <XAxis type="number" allowDecimals={false} tick={{ fontSize: 11, fill: "hsl(215 20% 60%)" }} />
                  <YAxis type="category" dataKey="src_ip" width={110} tick={{ fontSize: 11, fill: "hsl(215 20% 75%)" }} />
                  <Tooltip {...TOOLTIP} cursor={{ fill: "hsl(217 33% 14%)" }} />
                  <Bar dataKey="failures" fill="hsl(199 89% 56%)" radius={[0, 4, 4, 0]} />
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <EmptyState title="No failed logins" />
            )}
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle>Most targeted accounts</CardTitle>
            <CardDescription>Failed + invalid-user attempts</CardDescription>
          </CardHeader>
          <CardContent className="h-64">
            {d.top_accounts.length ? (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={d.top_accounts} layout="vertical" margin={{ left: 10 }}>
                  <XAxis type="number" allowDecimals={false} tick={{ fontSize: 11, fill: "hsl(215 20% 60%)" }} />
                  <YAxis type="category" dataKey="username" width={90} tick={{ fontSize: 11, fill: "hsl(215 20% 75%)" }} />
                  <Tooltip {...TOOLTIP} cursor={{ fill: "hsl(217 33% 14%)" }} />
                  <Bar dataKey="failures" fill="hsl(25 95% 58%)" radius={[0, 4, 4, 0]} />
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <EmptyState title="No failed logins" />
            )}
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle>Recent investigations</CardTitle>
            <CardDescription>LangGraph pipeline runs</CardDescription>
          </CardHeader>
          <CardContent className="space-y-2">
            {d.recent_investigations.length === 0 && (
              <EmptyState title="No investigations yet" description="Start one from an alert on the SIEM Alerts page." />
            )}
            {d.recent_investigations.map((i) => (
              <Link
                key={i.id}
                to={`/cases/${i.case_id}`}
                className="block rounded-md border p-2.5 transition-colors hover:border-primary/40 hover:bg-accent/40"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-xs text-primary">{i.case_number}</span>
                  <div className="flex items-center gap-1.5">
                    <StatusBadge status={i.status} />
                    {i.risk_level && <SeverityBadge severity={i.risk_level} />}
                  </div>
                </div>
                <p className="mt-1 line-clamp-1 text-xs">{i.case_title}</p>
                <div className="mt-1 flex items-center justify-between text-[11px] text-muted-foreground">
                  <span>{humanize(i.classification)}</span>
                  <span className="flex items-center gap-1.5">
                    <ModeBadge mode={i.analysis_mode} />
                    {fmtRelative(i.started_at)}
                  </span>
                </div>
              </Link>
            ))}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
