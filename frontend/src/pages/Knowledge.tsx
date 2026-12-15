import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { RefreshCw, Search, Trash2, Upload } from "lucide-react";
import { useRef, useState } from "react";
import { toast } from "sonner";
import { EmptyState, LoadingBlock, PageHeader, Spinner, StatCard, StatusBadge } from "@/components/common";
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  Dialog,
  DialogContent,
  Input,
  Label,
  Select,
  Table,
  TBody,
  TD,
  TH,
  THead,
  TR,
} from "@/components/ui";
import { fmtBytes, fmtDate, humanize } from "@/lib/utils";
import { api, errorMessage } from "@/services/api";
import type { KnowledgeDoc, RagRef } from "@/types";
import { BookOpen, Database, Layers } from "lucide-react";

const CATEGORIES = ["playbook", "investigation_guide", "threat_report", "mitre", "policy", "general"];

export default function Knowledge() {
  const qc = useQueryClient();
  const fileRef = useRef<HTMLInputElement>(null);
  const [file, setFile] = useState<File | null>(null);
  const [category, setCategory] = useState("playbook");
  const [title, setTitle] = useState("");
  const [query, setQuery] = useState("");
  const [qCategory, setQCategory] = useState("");
  const [results, setResults] = useState<RagRef[] | null>(null);
  const [toDelete, setToDelete] = useState<KnowledgeDoc | null>(null);

  const docs = useQuery({
    queryKey: ["kdocs"],
    queryFn: api.documents,
    refetchInterval: (q) => (q.state.data?.some((d) => d.status === "pending" || d.status === "indexing") ? 2000 : false),
  });
  const stats = useQuery({ queryKey: ["kstats"], queryFn: api.knowledgeStats });
  const refresh = () => {
    qc.invalidateQueries({ queryKey: ["kdocs"] });
    qc.invalidateQueries({ queryKey: ["kstats"] });
  };
  const upload = useMutation({
    mutationFn: () => api.uploadDocument(file!, category, title),
    onSuccess: (d) => {
      toast.success(`Uploaded “${d.title}” – indexing started`);
      setFile(null);
      setTitle("");
      refresh();
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  const del = useMutation({
    mutationFn: (id: string) => api.deleteDocument(id),
    onSuccess: () => {
      toast.success("Document and its vectors deleted");
      setToDelete(null);
      refresh();
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  const reindex = useMutation({
    mutationFn: (id: string) => api.reindexDocument(id),
    onSuccess: () => {
      toast.success("Re-indexing started");
      refresh();
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  const search = useMutation({
    mutationFn: () => api.searchKnowledge(query, 6, qCategory),
    onSuccess: (r) => setResults(r.results),
    onError: (e) => toast.error(errorMessage(e)),
  });

  return (
    <div className="space-y-4">
      <PageHeader title="Knowledge Base" description="RAG corpus stored in ChromaDB: playbooks, investigation guides, threat reports and MITRE ATT&CK." />
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <StatCard label="Documents" value={stats.data?.documents ?? "—"} icon={<BookOpen />} />
        <StatCard label="Indexed" value={stats.data?.indexed ?? "—"} icon={<Database />} tone="low" />
        <StatCard label="Failed" value={stats.data?.failed ?? "—"} icon={<Database />} tone="critical" />
        <StatCard
          label="Vector chunks"
          value={stats.data?.chunks ?? "—"}
          icon={<Layers />}
          hint={stats.data?.collections.map((c) => c.name).join(", ")}
        />
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Upload document</CardTitle>
            <CardDescription>PDF, TXT or Markdown – up to 25 MB. Text is extracted, chunked, embedded and stored.</CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <input
              ref={fileRef}
              type="file"
              accept=".pdf,.txt,.md,.markdown"
              className="hidden"
              onChange={(e) => {
                setFile(e.target.files?.[0] ?? null);
                e.target.value = "";
              }}
            />
            <Button variant="outline" className="w-full" onClick={() => fileRef.current?.click()}>
              <Upload /> {file ? `${file.name} (${fmtBytes(file.size)})` : "Choose file…"}
            </Button>
            <div className="grid grid-cols-2 gap-2">
              <div className="space-y-1">
                <Label>Title (optional)</Label>
                <Input value={title} onChange={(e) => setTitle(e.target.value)} placeholder="Defaults to file name" />
              </div>
              <div className="space-y-1">
                <Label>Category</Label>
                <Select value={category} onChange={(e) => setCategory(e.target.value)}>
                  {CATEGORIES.map((c) => (
                    <option key={c} value={c}>
                      {humanize(c)}
                    </option>
                  ))}
                </Select>
              </div>
            </div>
            <Button className="w-full" disabled={!file || upload.isPending} onClick={() => upload.mutate()}>
              {upload.isPending && <Spinner />} Upload & index
            </Button>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Semantic search</CardTitle>
            <CardDescription>Query the vector store exactly as investigations do.</CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <form
              className="flex gap-2"
              onSubmit={(e) => {
                e.preventDefault();
                if (query.trim().length >= 2) search.mutate();
              }}
            >
              <Input placeholder="e.g. how to respond to password spraying" value={query} onChange={(e) => setQuery(e.target.value)} />
              <Select className="w-40" value={qCategory} onChange={(e) => setQCategory(e.target.value)} aria-label="Category filter">
                <option value="">All categories</option>
                {CATEGORIES.map((c) => (
                  <option key={c} value={c}>
                    {humanize(c)}
                  </option>
                ))}
              </Select>
              <Button type="submit" disabled={search.isPending} aria-label="Search">
                {search.isPending ? <Spinner /> : <Search />}
              </Button>
            </form>
            <div className="max-h-80 space-y-2 overflow-y-auto">
              {results?.length === 0 && <p className="text-xs text-muted-foreground">No results.</p>}
              {results?.map((r) => (
                <div key={r.chunk_id} className="rounded-md border p-2.5">
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <b className="truncate">
                      {r.title}
                      {r.section ? <span className="font-normal text-muted-foreground"> › {r.section}</span> : null}
                      {r.page ? <span className="font-normal text-muted-foreground"> · p.{r.page}</span> : null}
                    </b>
                    <Badge variant="secondary">{(r.score * 100).toFixed(0)}%</Badge>
                  </div>
                  <p className="mt-1 line-clamp-3 whitespace-pre-line text-[11px] text-muted-foreground">{r.text}</p>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Documents</CardTitle>
        </CardHeader>
        <CardContent>
          {docs.isLoading ? (
            <LoadingBlock />
          ) : !docs.data?.length ? (
            <EmptyState title="No documents" />
          ) : (
            <Table>
              <THead>
                <TR>
                  <TH>Title</TH>
                  <TH>Category</TH>
                  <TH>Type</TH>
                  <TH>Source</TH>
                  <TH>Status</TH>
                  <TH>Chunks</TH>
                  <TH>Embedding</TH>
                  <TH>Added</TH>
                  <TH />
                </TR>
              </THead>
              <TBody>
                {docs.data.map((d) => (
                  <TR key={d.id}>
                    <TD className="max-w-[320px]">
                      <p className="truncate text-xs font-medium" title={d.title}>
                        {d.title}
                      </p>
                      <p className="truncate text-[11px] text-muted-foreground">
                        {d.filename} · {fmtBytes(d.size_bytes)}
                      </p>
                      {d.error && <p className="text-[11px] text-destructive">{d.error}</p>}
                    </TD>
                    <TD>
                      <Badge variant="outline">{humanize(d.category)}</Badge>
                    </TD>
                    <TD className="text-xs uppercase">{d.doc_type}</TD>
                    <TD className="text-xs">{d.source}</TD>
                    <TD>
                      <StatusBadge status={d.status} />
                    </TD>
                    <TD className="tabular-nums">{d.chunk_count}</TD>
                    <TD className="text-[11px] text-muted-foreground">{d.embedding_model ?? "—"}</TD>
                    <TD className="whitespace-nowrap text-xs text-muted-foreground">{fmtDate(d.created_at)}</TD>
                    <TD>
                      <div className="flex justify-end gap-1">
                        <Button size="icon" variant="ghost" title="Re-index" onClick={() => reindex.mutate(d.id)} aria-label="Re-index">
                          <RefreshCw />
                        </Button>
                        <Button size="icon" variant="ghost" title="Delete" onClick={() => setToDelete(d)} aria-label="Delete">
                          <Trash2 className="text-destructive" />
                        </Button>
                      </div>
                    </TD>
                  </TR>
                ))}
              </TBody>
            </Table>
          )}
        </CardContent>
      </Card>

      <Dialog open={!!toDelete} onOpenChange={(o) => !o && setToDelete(null)}>
        <DialogContent title="Delete document?" description={`“${toDelete?.title}” and its ${toDelete?.chunk_count} vector chunks will be removed.`}>
          <div className="flex justify-end gap-2">
            <Button variant="ghost" onClick={() => setToDelete(null)}>
              Cancel
            </Button>
            <Button variant="destructive" disabled={del.isPending} onClick={() => toDelete && del.mutate(toDelete.id)}>
              {del.isPending && <Spinner />} Delete
            </Button>
          </div>
        </DialogContent>
      </Dialog>
    </div>
  );
}
