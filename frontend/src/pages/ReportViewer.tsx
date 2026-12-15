import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeft, CheckCircle2, ExternalLink, FileDown, MessageSquareWarning } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Link, useParams } from "react-router-dom";
import { toast } from "sonner";
import { ErrorState, LoadingBlock, ModeBadge, RiskGauge, SeverityBadge, SimulatedBadge, Spinner, StatusBadge } from "@/components/common";
import { Badge, Button, Card, CardContent, CardHeader, CardTitle, Input, Table, TBody, TD, TH, THead, TR } from "@/components/ui";
import { cn, fmtDate, humanize } from "@/lib/utils";
import { api, errorMessage } from "@/services/api";

function Section({ title, children, n }: { title: string; children: ReactNode; n: number }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <span className="font-mono text-xs text-primary">{String(n).padStart(2, "0")}</span> {title}
        </CardTitle>
      </CardHeader>
      <CardContent className="text-sm">{children}</CardContent>
    </Card>
  );
}

export default function ReportViewer() {
  const { reportId = "" } = useParams();
  const qc = useQueryClient();
  const [comment, setComment] = useState("");
  const q = useQuery({ queryKey: ["report", reportId], queryFn: () => api.report(reportId) });
  const review = useMutation({
    mutationFn: (status: string) => api.reviewReport(reportId, status, comment),
    onSuccess: () => {
      toast.success("Review recorded");
      setComment("");
      qc.invalidateQueries({ queryKey: ["report", reportId] });
      qc.invalidateQueries({ queryKey: ["reports"] });
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  const [exporting, setExporting] = useState<string | null>(null);

  if (q.isLoading) return <LoadingBlock />;
  if (q.isError) return <ErrorState message={errorMessage(q.error)} onRetry={() => q.refetch()} />;
  const r = q.data!;
  const c = r.content;
  const act = c.observed_authentication_activity;
  const prov = c.data_provenance as { simulated_alerts?: number; simulated_threat_intel?: number };
  const exp = async (f: "pdf" | "docx") => {
    setExporting(f);
    try {
      await api.exportReport(r, f);
    } catch (e) {
      toast.error(errorMessage(e));
    } finally {
      setExporting(null);
    }
  };
  let n = 0;

  return (
    <div className="mx-auto max-w-5xl space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <Button variant="ghost" size="sm" asChild>
          <Link to="/reports">
            <ArrowLeft /> Reports
          </Link>
        </Button>
        <div className="flex gap-2">
          <Button variant="outline" size="sm" asChild>
            <Link to={`/cases/${r.case_id}`}>Open case</Link>
          </Button>
          <Button size="sm" onClick={() => exp("pdf")} disabled={!!exporting}>
            {exporting === "pdf" ? <Spinner /> : <FileDown />} Download PDF
          </Button>
          <Button size="sm" variant="secondary" onClick={() => exp("docx")} disabled={!!exporting}>
            {exporting === "docx" ? <Spinner /> : <FileDown />} Download DOCX
          </Button>
        </div>
      </div>

      <Card className="p-5">
        <div className="flex flex-col gap-4 md:flex-row md:items-center md:justify-between">
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-sm text-primary">{c.case_number}</span>
              <Badge variant="outline">v{r.version}</Badge>
              <ModeBadge mode={c.generated_by === "llm" ? "llm" : "rule_based_fallback"} model={c.llm_model} />
              <StatusBadge status={r.review_status} />
              <SimulatedBadge show={!!(prov.simulated_alerts || prov.simulated_threat_intel)} label="Contains simulated data" />
            </div>
            <h1 className="mt-2 text-lg font-semibold">{c.title}</h1>
            <p className="text-xs text-muted-foreground">Generated {fmtDate(c.generated_at)}</p>
          </div>
          <RiskGauge score={c.risk_assessment.score} level={c.risk_assessment.level} />
        </div>
        <p
          className={cn(
            "mt-4 rounded-md p-3 text-xs",
            c.generated_by === "llm" ? "bg-primary/10 text-sky-200" : "bg-amber-500/10 text-amber-300",
          )}
        >
          {c.generation_note}
        </p>
      </Card>

      <Section n={++n} title="Executive summary">
        <p className="leading-relaxed">{c.executive_summary}</p>
      </Section>

      <Section n={++n} title="Observed authentication activity">
        <p className="mb-3 text-muted-foreground">{act.narrative}</p>
        <div className="mb-3 grid grid-cols-2 gap-2 md:grid-cols-4">
          {[
            ["Events", act.stats.total_events],
            ["Failed", act.stats.failed_logins],
            ["Invalid user", act.stats.invalid_user_attempts],
            ["Successful", act.stats.successful_logins],
          ].map(([k, v]) => (
            <div key={k as string} className="rounded-md border p-2">
              <p className="text-[11px] text-muted-foreground">{k}</p>
              <p className="text-lg font-semibold tabular-nums">{v}</p>
            </div>
          ))}
        </div>
        <ul className="space-y-1.5">
          {act.detections.map((d, i) => (
            <li key={i} className="flex gap-2 text-xs">
              <SeverityBadge severity={d.severity} />
              <span>
                <b>{humanize(d.classification)}</b> – {d.description}
              </span>
            </li>
          ))}
        </ul>
      </Section>

      <Section n={++n} title="Investigation findings">
        <div className="space-y-2">
          {c.findings.map((f, i) => (
            <div key={i} className="rounded-md border p-3">
              <div className="flex flex-wrap items-center gap-2">
                <SeverityBadge severity={f.severity} />
                <b className="text-sm">{f.title}</b>
                {!f.supported && <Badge variant="destructive">Not linked to evidence</Badge>}
              </div>
              <p className="mt-1 text-xs text-muted-foreground">{f.detail}</p>
              <p className="mt-1 text-[11px]">Evidence: {f.evidence_ids.join(", ") || "none"}</p>
            </div>
          ))}
        </div>
      </Section>

      <Section n={++n} title="MITRE ATT&CK mapping">
        <Table>
          <THead>
            <TR>
              <TH>Technique</TH>
              <TH>Tactic</TH>
              <TH>Confidence</TH>
              <TH>Supporting evidence</TH>
            </TR>
          </THead>
          <TBody>
            {c.mitre_mapping
              .filter((m) => m.technique_id)
              .map((m) => (
                <TR key={m.technique_id}>
                  <TD className="text-xs">
                    <a href={m.url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 font-mono text-primary hover:underline">
                      {m.technique_id} <ExternalLink className="h-3 w-3" />
                    </a>
                    <div>{m.name}</div>
                  </TD>
                  <TD className="text-xs">{m.tactics.join(", ")}</TD>
                  <TD className="text-xs">{m.confidence}</TD>
                  <TD className="max-w-[420px] text-xs text-muted-foreground">{m.evidence.slice(0, 2).join(" · ")}</TD>
                </TR>
              ))}
          </TBody>
        </Table>
        {c.mitre_mapping
          .filter((m) => m.note)
          .map((m, i) => (
            <p key={i} className="mt-2 text-xs text-muted-foreground">
              {m.note}
            </p>
          ))}
      </Section>

      <Section n={++n} title="Threat intelligence findings">
        <div className="space-y-2">
          {c.threat_intelligence.map((t, i) =>
            t.indicator ? (
              <div key={i}>
                <p className="font-mono text-xs font-semibold">{t.indicator}</p>
                <ul className="mt-1 space-y-0.5 text-xs">
                  {t.results?.map((r) => (
                    <li key={r.provider} className="text-muted-foreground">
                      <b className="text-foreground">{r.provider}</b> [{r.is_simulated ? "SIMULATED" : r.status}] {r.verdict} – {r.summary}
                    </li>
                  ))}
                </ul>
              </div>
            ) : (
              <p key={i} className="text-xs text-muted-foreground">
                {t.note}
              </p>
            ),
          )}
        </div>
      </Section>

      <Section n={++n} title="Risk assessment">
        <p className="mb-2">
          <b>
            {c.risk_assessment.score}/100 ({c.risk_assessment.level})
          </b>{" "}
          · assessment: {humanize(c.risk_assessment.assessment)}
        </p>
        <p className="mb-2 text-xs text-muted-foreground">{c.risk_assessment.rationale}</p>
        <ul className="space-y-1 text-xs">
          {c.risk_assessment.factors.map((f) => (
            <li key={f.factor}>
              <span className="font-mono text-primary">+{f.points}</span> {f.factor}: <span className="text-muted-foreground">{f.detail}</span>
            </li>
          ))}
        </ul>
      </Section>

      <Section n={++n} title="Evidence references">
        <ul className="space-y-1 text-xs">
          {c.evidence.map((e) => (
            <li key={e.id}>
              <span className="font-mono text-primary">{e.id}</span> <Badge variant="outline">{humanize(e.type)}</Badge>{" "}
              {e.simulated && <SimulatedBadge />} {e.description}
            </li>
          ))}
        </ul>
        {c.knowledge_references.length > 0 && (
          <>
            <p className="mb-1 mt-3 text-xs font-semibold">Knowledge base sources</p>
            <ul className="space-y-1 text-xs text-muted-foreground">
              {c.knowledge_references.map((k) => (
                <li key={k.id}>
                  <span className="font-mono text-primary">{k.id}</span> {k.title}
                  {k.section ? ` › ${k.section}` : ""} (relevance {(k.score * 100).toFixed(0)}%)
                </li>
              ))}
            </ul>
          </>
        )}
      </Section>

      <div className="grid gap-4 md:grid-cols-3">
        {(
          [
            ["Recommended investigation steps", c.recommended_investigation_steps],
            ["Recommended remediation actions", c.recommended_remediation_actions],
            ["Missing information", c.missing_information],
          ] as const
        ).map(([t, items]) => (
          <Section key={t} n={++n} title={t}>
            <ol className="list-decimal space-y-1 pl-4 text-xs">
              {items.length ? items.map((s, i) => <li key={i}>{s}</li>) : <li className="list-none text-muted-foreground">None</li>}
            </ol>
          </Section>
        ))}
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Analyst review</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <p className="text-xs text-muted-foreground">
            Status: <StatusBadge status={r.review_status} />
            {c.analyst_review.reviewer && ` by ${c.analyst_review.reviewer}`}
            {c.analyst_review.comment && ` – “${c.analyst_review.comment}”`}
          </p>
          <div className="flex flex-wrap gap-2">
            <Input className="max-w-md flex-1" placeholder="Review comment (optional)" value={comment} onChange={(e) => setComment(e.target.value)} />
            <Button size="sm" onClick={() => review.mutate("approved")} disabled={review.isPending}>
              <CheckCircle2 /> Approve report
            </Button>
            <Button size="sm" variant="outline" onClick={() => review.mutate("changes_requested")} disabled={review.isPending}>
              <MessageSquareWarning /> Request changes
            </Button>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
