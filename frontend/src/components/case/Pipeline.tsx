import { CheckCircle2, Circle, Loader2, XCircle } from "lucide-react";
import { cn, STAGE_LABELS } from "@/lib/utils";
import type { Investigation } from "@/types";

export function Pipeline({ inv }: { inv: Investigation }) {
  const byStage = Object.fromEntries(inv.stages.map((s) => [s.stage, s]));
  return (
    <ol className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4 xl:grid-cols-6">
      {Object.entries(STAGE_LABELS).map(([key, label], idx) => {
        const s = byStage[key];
        const state: string = s?.status ?? (inv.status === "failed" ? "skipped" : "pending");
        return (
          <li
            key={key}
            className={cn(
              "rounded-md border p-2.5 text-xs",
              state === "completed" && "border-emerald-500/30 bg-emerald-500/5",
              state === "running" && "border-primary/50 bg-primary/5",
              state === "failed" && "border-red-500/40 bg-red-500/5",
            )}
            title={s?.summary}
          >
            <div className="flex items-center gap-1.5 font-medium">
              {state === "completed" ? (
                <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
              ) : state === "running" ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin text-primary" />
              ) : state === "failed" ? (
                <XCircle className="h-3.5 w-3.5 text-red-400" />
              ) : (
                <Circle className="h-3.5 w-3.5 text-muted-foreground" />
              )}
              <span className="text-muted-foreground">{idx + 1}.</span> {label}
            </div>
            <p className="mt-1 line-clamp-2 text-[11px] text-muted-foreground">
              {s?.summary ?? (state === "running" ? "Running…" : state === "pending" ? "Pending" : "Not run")}
            </p>
            {s?.duration_ms !== undefined && <p className="mt-0.5 text-[10px] text-muted-foreground/70">{(s.duration_ms / 1000).toFixed(1)}s</p>}
          </li>
        );
      })}
    </ol>
  );
}
