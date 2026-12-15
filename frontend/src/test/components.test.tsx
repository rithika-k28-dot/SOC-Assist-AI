import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";
import { Pipeline } from "@/components/case/Pipeline";
import { EvidenceGraph } from "@/components/case/EvidenceGraph";
import { ModeBadge, Pagination, RiskGauge, SeverityBadge, SimulatedBadge } from "@/components/common";
import { AuthProvider } from "@/hooks/useAuth";
import { keysFor, parseSse } from "@/hooks/useLiveEvents";
import { fmtBytes, humanize } from "@/lib/utils";
import Login from "@/pages/Login";
import type { Investigation } from "@/types";

describe("utils", () => {
  it("humanizes snake_case", () => {
    expect(humanize("suspected_password_spraying")).toBe("Suspected Password Spraying");
    expect(humanize(null)).toBe("—");
  });
  it("formats bytes", () => {
    expect(fmtBytes(512)).toBe("512 B");
    expect(fmtBytes(2048)).toBe("2.0 KB");
  });
});

describe("badges", () => {
  it("renders severity and simulated labels", () => {
    render(
      <>
        <SeverityBadge severity="critical" />
        <SimulatedBadge />
        <ModeBadge mode="rule_based_fallback" />
        <ModeBadge mode="llm" model="llama3.1" />
      </>,
    );
    expect(screen.getByText("critical")).toBeInTheDocument();
    expect(screen.getByText("Simulated")).toBeInTheDocument();
    expect(screen.getByText("Rule-based fallback")).toBeInTheDocument();
    expect(screen.getByText(/llama3\.1/)).toBeInTheDocument();
  });
  it("shows risk score", () => {
    render(<RiskGauge score={88} level="critical" />);
    expect(screen.getByText("88")).toBeInTheDocument();
  });
});

describe("live events", () => {
  it("parses complete SSE frames and keeps the partial remainder", () => {
    const seen: string[] = [];
    const frame = 'data: {"type":"alert.new","ts":"t","data":{}}\n\n: heartbeat\n\ndata: {"type":"par';
    const rest = parseSse(frame, (e) => seen.push(e.type));
    expect(seen).toEqual(["alert.new"]);
    expect(rest).toBe('data: {"type":"par');
  });
  it("refreshes the right views per event", () => {
    expect(keysFor({ type: "alert.new", ts: "", data: {} })).toContain("alerts");
    expect(keysFor({ type: "investigation.completed", ts: "", data: {} })).toContain("reports");
    expect(keysFor({ type: "unknown", ts: "", data: {} })).toEqual([]);
  });
});

describe("Pagination", () => {
  it("navigates pages", () => {
    const onPage = vi.fn();
    render(<Pagination page={1} pageSize={25} total={60} onPage={onPage} />);
    expect(screen.getByText("1–25 of 60")).toBeInTheDocument();
    fireEvent.click(screen.getByLabelText("Next page"));
    expect(onPage).toHaveBeenCalledWith(2);
    expect(screen.getByLabelText("Previous page")).toBeDisabled();
  });
});

describe("Pipeline", () => {
  it("shows all 12 LangGraph stages with progress", () => {
    const inv = {
      id: "1",
      case_id: "c",
      status: "running",
      current_stage: "ioc_extraction",
      stages: [
        { stage: "alert_ingestion", status: "completed", started_at: "", summary: "13 alert(s) loaded", duration_ms: 50 },
        { stage: "authentication_analysis", status: "completed", started_at: "", summary: "suspected compromise" },
        { stage: "ioc_extraction", status: "running", started_at: "" },
      ],
    } as unknown as Investigation;
    render(<Pipeline inv={inv} />);
    expect(screen.getAllByRole("listitem")).toHaveLength(12);
    expect(screen.getByText("13 alert(s) loaded")).toBeInTheDocument();
    expect(screen.getByText("Running…")).toBeInTheDocument();
  });
});

describe("EvidenceGraph", () => {
  it("renders nodes and legend", () => {
    render(
      <EvidenceGraph
        nodes={[
          { id: "ip:1", label: "192.0.2.150", type: "ip" },
          { id: "det:a", label: "suspected brute force", type: "detection" },
        ]}
        edges={[{ source: "ip:1", target: "det:a", label: "source of" }]}
      />,
    );
    expect(screen.getByText("192.0.2.150")).toBeInTheDocument();
    expect(screen.getByText("ATT&CK technique")).toBeInTheDocument();
  });
});

describe("Login page", () => {
  it("fills demo credentials when a demo account is clicked", () => {
    render(
      <QueryClientProvider client={new QueryClient()}>
        <MemoryRouter>
          <AuthProvider>
            <Login />
          </AuthProvider>
        </MemoryRouter>
      </QueryClientProvider>,
    );
    fireEvent.click(screen.getByText("SOC Manager"));
    expect(screen.getByLabelText("Email")).toHaveValue("manager@socassist.local");
    expect(screen.getByLabelText("Password")).toHaveValue("Manager@12345");
  });
});
