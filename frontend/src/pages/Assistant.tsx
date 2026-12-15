import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Bot, Send, Trash2, User as UserIcon } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import ReactMarkdown from "react-markdown";
import { Link, useNavigate, useParams } from "react-router-dom";
import { toast } from "sonner";
import { EmptyState, LoadingBlock, PageHeader, SeverityBadge, Spinner, StatusBadge } from "@/components/common";
import { Badge, Button, Card, CardContent, CardHeader, CardTitle, Input, Textarea } from "@/components/ui";
import { cn, fmtRelative } from "@/lib/utils";
import { api, errorMessage } from "@/services/api";
import type { ChatMsg } from "@/types";

const SUGGESTIONS = [
  "Summarise this case in three sentences.",
  "Which accounts were targeted and was any login successful?",
  "Why was this mapped to these MITRE ATT&CK techniques?",
  "What should I verify before escalating?",
  "What information is still missing?",
];

function Message({ m }: { m: ChatMsg }) {
  const user = m.role === "user";
  return (
    <div className={cn("flex gap-3", user && "flex-row-reverse")}>
      <div className={cn("mt-0.5 h-7 w-7 shrink-0 rounded-full p-1.5", user ? "bg-secondary" : "bg-primary/15 text-primary")}>
        {user ? <UserIcon className="h-4 w-4" /> : <Bot className="h-4 w-4" />}
      </div>
      <div className={cn("max-w-[85%] rounded-lg px-3.5 py-2.5 text-sm", user ? "bg-secondary" : "border bg-card")}>
        <div className="prose-chat">
          <ReactMarkdown>{m.content}</ReactMarkdown>
        </div>
        {!user && (
          <div className="mt-2 flex flex-wrap items-center gap-1 border-t pt-2">
            {m.mode === "rule_based_fallback" ? <Badge variant="warning">Rule-based fallback</Badge> : <Badge>AI</Badge>}
            {m.sources.map((s) => (
              <Badge key={`${s.type}-${s.id}`} variant="outline" title={s.description ?? `${s.title ?? ""} ${s.section ?? ""}`}>
                {s.id}
                {s.type === "knowledge" && s.title ? ` · ${s.title.slice(0, 28)}` : ""}
              </Badge>
            ))}
            <span className="ml-auto text-[10px] text-muted-foreground">{fmtRelative(m.created_at)}</span>
          </div>
        )}
      </div>
    </div>
  );
}

function Chat({ caseId }: { caseId: string }) {
  const qc = useQueryClient();
  const [text, setText] = useState("");
  const [pendingQ, setPendingQ] = useState<string | null>(null);
  const bottom = useRef<HTMLDivElement>(null);
  const kase = useQuery({ queryKey: ["case", caseId], queryFn: () => api.case(caseId) });
  const history = useQuery({ queryKey: ["chat", caseId], queryFn: () => api.chat(caseId) });
  const ask = useMutation({
    mutationFn: (q: string) => api.ask(caseId, q),
    onMutate: (q) => setPendingQ(q),
    onSettled: () => {
      setPendingQ(null);
      qc.invalidateQueries({ queryKey: ["chat", caseId] });
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  const clear = useMutation({
    mutationFn: () => api.clearChat(caseId),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["chat", caseId] }),
  });
  useEffect(() => {
    // Block body: newer browsers return a Promise from scrollIntoView, which React would treat as a cleanup.
    bottom.current?.scrollIntoView({ behavior: "smooth" });
  }, [history.data, pendingQ]);

  const send = (q: string) => {
    if (!q.trim() || ask.isPending) return;
    setText("");
    ask.mutate(q.trim());
  };
  const c = kase.data;
  return (
    <Card className="flex h-[calc(100vh-11rem)] min-h-[480px] flex-col">
      <CardHeader className="flex-row items-center justify-between gap-2 border-b pb-3">
        <div className="min-w-0">
          {c ? (
            <>
              <div className="flex items-center gap-2">
                <Link to={`/cases/${c.id}`} className="font-mono text-xs text-primary hover:underline">
                  {c.case_number}
                </Link>
                <StatusBadge status={c.status} />
                <SeverityBadge severity={c.severity} />
              </div>
              <CardTitle className="mt-1 truncate">{c.title}</CardTitle>
            </>
          ) : (
            <Spinner />
          )}
        </div>
        <Button variant="ghost" size="sm" onClick={() => clear.mutate()} disabled={!history.data?.length}>
          <Trash2 /> Clear
        </Button>
      </CardHeader>
      <CardContent className="flex-1 space-y-4 overflow-y-auto pt-4">
        {c && !c.latest_investigation && (
          <p className="rounded-md bg-amber-500/10 p-2 text-xs text-amber-300">
            This case has no completed investigation; answers will be limited to case notes and the knowledge base.
          </p>
        )}
        {history.data?.length === 0 && !pendingQ && (
          <div className="space-y-2">
            <p className="text-sm text-muted-foreground">
              Ask about this case. Answers are grounded in the case evidence (cited as E#) and the knowledge base (KB#).
            </p>
            <div className="flex flex-wrap gap-2">
              {SUGGESTIONS.map((s) => (
                <button key={s} onClick={() => send(s)} className="rounded-full border px-3 py-1 text-xs hover:bg-accent">
                  {s}
                </button>
              ))}
            </div>
          </div>
        )}
        {history.data?.map((m) => <Message key={m.id} m={m} />)}
        {pendingQ && (
          <>
            <Message m={{ id: "p", role: "user", content: pendingQ, sources: [], mode: null, created_at: new Date().toISOString() }} />
            <div className="flex items-center gap-2 text-xs text-muted-foreground">
              <Spinner /> Analysing case evidence and knowledge base… (local LLM can take up to a minute)
            </div>
          </>
        )}
        <div ref={bottom} />
      </CardContent>
      <form
        className="flex gap-2 border-t p-3"
        onSubmit={(e) => {
          e.preventDefault();
          send(text);
        }}
      >
        <Textarea
          rows={1}
          className="min-h-[40px] resize-none"
          placeholder="Ask a question about this case…"
          value={text}
          onChange={(e) => setText(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && !e.shiftKey) {
              e.preventDefault();
              send(text);
            }
          }}
        />
        <Button type="submit" disabled={!text.trim() || ask.isPending} aria-label="Send">
          {ask.isPending ? <Spinner /> : <Send />}
        </Button>
      </form>
    </Card>
  );
}

export default function Assistant() {
  const { caseId } = useParams();
  const navigate = useNavigate();
  const [q, setQ] = useState("");
  const cases = useQuery({ queryKey: ["cases", "assistant", q], queryFn: () => api.cases({ q, page_size: 50 }) });
  return (
    <div>
      <PageHeader title="AI Investigation Assistant" description="Natural-language Q&A grounded in case evidence and retrieved knowledge." />
      <div className="grid gap-4 lg:grid-cols-[300px_1fr]">
        <Card className="h-fit">
          <CardHeader>
            <CardTitle>Select a case</CardTitle>
            <Input placeholder="Filter cases…" value={q} onChange={(e) => setQ(e.target.value)} />
          </CardHeader>
          <CardContent className="max-h-[calc(100vh-16rem)] space-y-1 overflow-y-auto">
            {cases.isLoading && <LoadingBlock />}
            {cases.data?.items.map((c) => (
              <button
                key={c.id}
                onClick={() => navigate(`/assistant/${c.id}`)}
                className={cn(
                  "w-full rounded-md border p-2 text-left transition-colors hover:bg-accent",
                  c.id === caseId && "border-primary/50 bg-primary/10",
                )}
              >
                <div className="flex items-center justify-between">
                  <span className="font-mono text-[11px] text-primary">{c.case_number}</span>
                  <SeverityBadge severity={c.severity} />
                </div>
                <p className="mt-0.5 line-clamp-2 text-xs">{c.title}</p>
              </button>
            ))}
            {cases.data?.items.length === 0 && <EmptyState title="No cases" />}
          </CardContent>
        </Card>
        {caseId ? (
          <Chat key={caseId} caseId={caseId} />
        ) : (
          <Card>
            <EmptyState title="Choose a case to start" description="The assistant answers questions using the selected case's evidence." />
          </Card>
        )}
      </div>
    </div>
  );
}
