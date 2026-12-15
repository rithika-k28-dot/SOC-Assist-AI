import { useMemo, useState } from "react";
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Select, Table, TBody, TD, TH, THead, TR } from "@/components/ui";
import { cn, fmtDate } from "@/lib/utils";
import type { TimelineEvent } from "@/types";

const OUTCOME_CLASS: Record<string, string> = {
  failure: "text-sev-high",
  invalid_user: "text-sev-critical",
  success: "text-sev-low",
  unknown: "text-muted-foreground",
};

export function AuthTimeline({ events }: { events: TimelineEvent[] }) {
  const [filter, setFilter] = useState("");
  const buckets = useMemo(() => {
    if (!events.length) return [];
    const times = events.map((e) => new Date(e.time).getTime());
    const span = Math.max(...times) - Math.min(...times);
    const size = span <= 2 * 3600e3 ? 60e3 : span <= 48 * 3600e3 ? 15 * 60e3 : 3600e3;
    const map = new Map<number, { t: number; failure: number; invalid_user: number; success: number }>();
    events.forEach((e) => {
      const k = Math.floor(new Date(e.time).getTime() / size) * size;
      const b = map.get(k) ?? { t: k, failure: 0, invalid_user: 0, success: 0 };
      if (e.outcome in b) (b as Record<string, number>)[e.outcome] += 1;
      map.set(k, b);
    });
    return [...map.values()].sort((a, b) => a.t - b.t);
  }, [events]);

  const shown = events.filter((e) => !filter || e.outcome === filter);
  return (
    <div className="space-y-3">
      <div className="h-52">
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={buckets}>
            <CartesianGrid stroke="hsl(217 30% 16%)" vertical={false} />
            <XAxis
              dataKey="t"
              tickFormatter={(t) => new Date(t).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" })}
              tick={{ fontSize: 11, fill: "hsl(215 20% 60%)" }}
            />
            <YAxis allowDecimals={false} width={28} tick={{ fontSize: 11, fill: "hsl(215 20% 60%)" }} />
            <Tooltip
              contentStyle={{ background: "hsl(222 40% 10%)", border: "1px solid hsl(217 30% 18%)", fontSize: 12 }}
              labelFormatter={(t) => new Date(t as number).toLocaleString()}
            />
            <Legend wrapperStyle={{ fontSize: 12 }} />
            <Bar dataKey="failure" name="Failed" stackId="a" fill="hsl(25 95% 58%)" />
            <Bar dataKey="invalid_user" name="Invalid user" stackId="a" fill="hsl(0 84% 62%)" />
            <Bar dataKey="success" name="Success" stackId="a" fill="hsl(152 60% 45%)" />
          </BarChart>
        </ResponsiveContainer>
      </div>
      <div className="flex items-center justify-between">
        <p className="text-xs text-muted-foreground">{shown.length} events</p>
        <Select className="h-8 w-40" value={filter} onChange={(e) => setFilter(e.target.value)} aria-label="Outcome filter">
          <option value="">All outcomes</option>
          <option value="failure">Failed</option>
          <option value="invalid_user">Invalid user</option>
          <option value="success">Success</option>
        </Select>
      </div>
      <div className="max-h-96 overflow-y-auto rounded-md border">
        <Table>
          <THead>
            <TR>
              <TH>Time</TH>
              <TH>Outcome</TH>
              <TH>Source IP</TH>
              <TH>Account</TH>
              <TH>System</TH>
              <TH>Log</TH>
            </TR>
          </THead>
          <TBody>
            {shown.map((e) => (
              <TR key={e.id}>
                <TD className="whitespace-nowrap text-xs">{fmtDate(e.time, { seconds: true })}</TD>
                <TD className={cn("text-xs font-medium", OUTCOME_CLASS[e.outcome])}>{e.outcome.replace("_", " ")}</TD>
                <TD className="mono">{e.src_ip}</TD>
                <TD className="mono">{e.username}</TD>
                <TD className="text-xs">{e.target_system}</TD>
                <TD className="max-w-[380px] truncate font-mono text-[11px] text-muted-foreground" title={e.message}>
                  {e.message}
                </TD>
              </TR>
            ))}
          </TBody>
        </Table>
      </div>
    </div>
  );
}
