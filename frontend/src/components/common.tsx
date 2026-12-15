import { AlertTriangle, ChevronLeft, ChevronRight, FlaskConical, Inbox, Loader2 } from "lucide-react";
import type { ReactNode } from "react";
import { Badge, Button, Card } from "@/components/ui";
import { cn, humanize } from "@/lib/utils";
import type { Severity } from "@/types";

const SEV_CLASS: Record<string, string> = {
  low: "bg-sev-low/15 text-sev-low",
  medium: "bg-sev-medium/15 text-sev-medium",
  high: "bg-sev-high/15 text-sev-high",
  critical: "bg-sev-critical/15 text-sev-critical",
};

export function SeverityBadge({ severity, className }: { severity?: Severity | string | null; className?: string }) {
  if (!severity) return <span className="text-muted-foreground">—</span>;
  return (
    <span
      className={cn(
        "inline-flex items-center rounded-md px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide",
        SEV_CLASS[severity] ?? "bg-muted text-muted-foreground",
        className,
      )}
    >
      {severity}
    </span>
  );
}

const STATUS_CLASS: Record<string, string> = {
  open: "bg-sky-500/15 text-sky-400",
  in_progress: "bg-indigo-500/15 text-indigo-300",
  pending_review: "bg-amber-500/15 text-amber-400",
  awaiting_info: "bg-violet-500/15 text-violet-300",
  escalated: "bg-red-500/15 text-red-400",
  closed: "bg-emerald-500/15 text-emerald-400",
  new: "bg-sky-500/15 text-sky-400",
  investigating: "bg-indigo-500/15 text-indigo-300",
  triaged: "bg-amber-500/15 text-amber-400",
  queued: "bg-slate-500/20 text-slate-300",
  running: "bg-indigo-500/15 text-indigo-300",
  completed: "bg-emerald-500/15 text-emerald-400",
  failed: "bg-red-500/15 text-red-400",
  indexed: "bg-emerald-500/15 text-emerald-400",
  indexing: "bg-indigo-500/15 text-indigo-300",
  pending: "bg-slate-500/20 text-slate-300",
  pending_review_report: "bg-amber-500/15 text-amber-400",
  approved: "bg-emerald-500/15 text-emerald-400",
  changes_requested: "bg-red-500/15 text-red-400",
  reviewed: "bg-emerald-500/15 text-emerald-400",
};

export function StatusBadge({ status, className }: { status?: string | null; className?: string }) {
  if (!status) return null;
  return (
    <span
      className={cn(
        "inline-flex items-center rounded-md px-2 py-0.5 text-[11px] font-medium",
        STATUS_CLASS[status] ?? "bg-muted text-muted-foreground",
        className,
      )}
    >
      {humanize(status)}
    </span>
  );
}

export function SimulatedBadge({ show = true, label = "Simulated" }: { show?: boolean; label?: string }) {
  if (!show) return null;
  return (
    <Badge variant="warning" title="Demo data – not from a real system or live lookup">
      <FlaskConical className="h-3 w-3" />
      {label}
    </Badge>
  );
}

export function ModeBadge({ mode, model }: { mode?: string | null; model?: string | null }) {
  if (!mode || mode === "pending") return null;
  return mode === "llm" ? (
    <Badge>AI · {model ?? "LLM"}</Badge>
  ) : (
    <Badge variant="warning" title="The LLM was unavailable; deterministic rules generated this output">
      Rule-based fallback
    </Badge>
  );
}

export function PageHeader({ title, description, actions }: { title: string; description?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="mb-5 flex flex-col gap-3 md:flex-row md:items-end md:justify-between">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">{title}</h1>
        {description && <p className="mt-1 text-sm text-muted-foreground">{description}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

export function EmptyState({ title, description, action }: { title: string; description?: string; action?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-2 py-12 text-center">
      <Inbox className="h-8 w-8 text-muted-foreground/60" />
      <p className="text-sm font-medium">{title}</p>
      {description && <p className="max-w-md text-xs text-muted-foreground">{description}</p>}
      {action && <div className="mt-2">{action}</div>}
    </div>
  );
}

export function ErrorState({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div className="flex flex-col items-center gap-2 py-10 text-center">
      <AlertTriangle className="h-7 w-7 text-destructive" />
      <p className="text-sm">{message}</p>
      {onRetry && (
        <Button size="sm" variant="outline" onClick={onRetry}>
          Retry
        </Button>
      )}
    </div>
  );
}

export function Spinner({ className }: { className?: string }) {
  return <Loader2 className={cn("h-4 w-4 animate-spin", className)} />;
}

export function LoadingBlock({ label = "Loading…" }: { label?: string }) {
  return (
    <div className="flex items-center justify-center gap-2 py-12 text-sm text-muted-foreground">
      <Spinner /> {label}
    </div>
  );
}

export function StatCard({
  label,
  value,
  icon,
  tone = "default",
  hint,
}: {
  label: string;
  value: ReactNode;
  icon: ReactNode;
  tone?: "default" | "critical" | "high" | "medium" | "low";
  hint?: string;
}) {
  const toneClass = {
    default: "text-primary bg-primary/10",
    critical: "text-sev-critical bg-sev-critical/10",
    high: "text-sev-high bg-sev-high/10",
    medium: "text-sev-medium bg-sev-medium/10",
    low: "text-sev-low bg-sev-low/10",
  }[tone];
  return (
    <Card className="p-4">
      <div className="flex items-start justify-between gap-2">
        <div>
          <p className="text-xs font-medium text-muted-foreground">{label}</p>
          <p className="mt-1 text-2xl font-semibold tabular-nums">{value}</p>
          {hint && <p className="mt-0.5 text-[11px] text-muted-foreground">{hint}</p>}
        </div>
        <div className={cn("rounded-md p-2 [&_svg]:h-4 [&_svg]:w-4", toneClass)}>{icon}</div>
      </div>
    </Card>
  );
}

export function Pagination({
  page,
  pageSize,
  total,
  onPage,
}: {
  page: number;
  pageSize: number;
  total: number;
  onPage: (p: number) => void;
}) {
  const pages = Math.max(1, Math.ceil(total / pageSize));
  return (
    <div className="flex items-center justify-between px-1 pt-3 text-xs text-muted-foreground">
      <span>
        {total === 0 ? "0" : `${(page - 1) * pageSize + 1}–${Math.min(page * pageSize, total)}`} of {total}
      </span>
      <div className="flex items-center gap-1">
        <Button size="icon" variant="ghost" disabled={page <= 1} onClick={() => onPage(page - 1)} aria-label="Previous page">
          <ChevronLeft />
        </Button>
        <span className="tabular-nums">
          {page} / {pages}
        </span>
        <Button size="icon" variant="ghost" disabled={page >= pages} onClick={() => onPage(page + 1)} aria-label="Next page">
          <ChevronRight />
        </Button>
      </div>
    </div>
  );
}

export function RiskGauge({ score, level }: { score: number | null | undefined; level?: string | null }) {
  const s = score ?? 0;
  const color =
    level === "critical" ? "hsl(var(--sev-critical))" : level === "high" ? "hsl(var(--sev-high))" : level === "medium" ? "hsl(var(--sev-medium))" : "hsl(var(--sev-low))";
  const r = 42;
  const c = 2 * Math.PI * r;
  return (
    <div className="relative h-28 w-28">
      <svg viewBox="0 0 100 100" className="h-full w-full -rotate-90">
        <circle cx="50" cy="50" r={r} stroke="hsl(var(--muted))" strokeWidth="9" fill="none" />
        <circle
          cx="50"
          cy="50"
          r={r}
          stroke={color}
          strokeWidth="9"
          fill="none"
          strokeDasharray={c}
          strokeDashoffset={c - (c * s) / 100}
          strokeLinecap="round"
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="text-2xl font-semibold tabular-nums">{score ?? "—"}</span>
        <span className="text-[10px] uppercase tracking-wide text-muted-foreground">{level ?? "risk"}</span>
      </div>
    </div>
  );
}
