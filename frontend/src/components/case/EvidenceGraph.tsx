import { useMemo } from "react";
import type { GraphNode } from "@/types";

const COLUMNS: Record<string, number> = { ip: 0, detection: 1, user: 2, host: 2, technique: 3, intel: 3, case: 3 };
const COLORS: Record<string, string> = {
  ip: "#38bdf8",
  detection: "#f97316",
  user: "#a78bfa",
  host: "#22c55e",
  technique: "#f43f5e",
  intel: "#eab308",
  case: "#94a3b8",
};
const TYPE_LABEL: Record<string, string> = {
  ip: "Source IP",
  detection: "Detection",
  user: "Account",
  host: "Host",
  technique: "ATT&CK technique",
  intel: "Threat intel",
  case: "Related case",
};

export function EvidenceGraph({
  nodes,
  edges,
}: {
  nodes: GraphNode[];
  edges: { source: string; target: string; label: string }[];
}) {
  const layout = useMemo(() => {
    const cols: GraphNode[][] = [[], [], [], []];
    nodes.forEach((n) => cols[COLUMNS[n.type] ?? 3].push(n));
    const rowH = 34;
    const height = Math.max(160, Math.max(...cols.map((c) => c.length)) * rowH + 40);
    const pos: Record<string, { x: number; y: number }> = {};
    cols.forEach((col, ci) => {
      const offset = (height - col.length * rowH) / 2;
      col.forEach((n, ri) => (pos[n.id] = { x: 90 + ci * 230, y: offset + ri * rowH + rowH / 2 }));
    });
    return { pos, height };
  }, [nodes]);

  if (!nodes.length) return <p className="text-sm text-muted-foreground">No graph – no detections were produced.</p>;
  return (
    <div className="overflow-x-auto">
      <svg width={920} height={layout.height} className="min-w-[920px]" role="img" aria-label="Evidence graph">
        {edges.map((e, i) => {
          const a = layout.pos[e.source];
          const b = layout.pos[e.target];
          if (!a || !b) return null;
          const mx = (a.x + b.x) / 2;
          return (
            <path
              key={i}
              d={`M${a.x},${a.y} C${mx},${a.y} ${mx},${b.y} ${b.x},${b.y}`}
              stroke="hsl(217 30% 30%)"
              strokeWidth={1.2}
              fill="none"
            >
              <title>{e.label}</title>
            </path>
          );
        })}
        {nodes.map((n) => {
          const p = layout.pos[n.id];
          const color = COLORS[n.type] ?? "#94a3b8";
          const label = n.label.length > 30 ? `${n.label.slice(0, 29)}…` : n.label;
          return (
            <g key={n.id} transform={`translate(${p.x},${p.y})`}>
              <title>{`${TYPE_LABEL[n.type] ?? n.type}: ${n.label}${n.simulated ? " (simulated)" : ""}`}</title>
              <rect x={-80} y={-12} width={160} height={24} rx={6} fill="hsl(222 40% 11%)" stroke={color} strokeWidth={1.2} />
              <circle cx={-68} cy={0} r={4} fill={color} />
              <text x={-58} y={4} fontSize={10.5} fill="hsl(210 40% 92%)" fontFamily="JetBrains Mono, monospace">
                {label.length > 24 ? `${label.slice(0, 23)}…` : label}
              </text>
            </g>
          );
        })}
      </svg>
      <div className="mt-2 flex flex-wrap gap-3 text-[11px] text-muted-foreground">
        {Object.entries(TYPE_LABEL).map(([k, v]) => (
          <span key={k} className="flex items-center gap-1">
            <span className="h-2 w-2 rounded-full" style={{ background: COLORS[k] }} /> {v}
          </span>
        ))}
      </div>
    </div>
  );
}
