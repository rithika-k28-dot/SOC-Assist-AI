import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, PlugZap, Save, XCircle } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { toast } from "sonner";
import { ErrorState, LoadingBlock, PageHeader, Spinner } from "@/components/common";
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
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
} from "@/components/ui";
import { useAuth } from "@/hooks/useAuth";
import { ROLE_LABELS } from "@/lib/utils";
import { api, errorMessage } from "@/services/api";
import type { SettingItem } from "@/types";

const GROUPS: { id: string; label: string; test?: string; description: string }[] = [
  { id: "wazuh", label: "Wazuh", test: "wazuh", description: "Wazuh server API (55000) and indexer (9200) used to retrieve alerts." },
  { id: "ollama", label: "Ollama / LLM", test: "ollama", description: "Local LLM inference and embedding models." },
  { id: "threat_intel", label: "Threat intelligence", test: "threat_intel", description: "API keys are encrypted at rest and never sent back to the browser." },
  { id: "live", label: "Live operations", description: "Continuous ingestion, automatic triage and notifications." },
  { id: "detection", label: "Detection thresholds", description: "Failed-login detection engine parameters." },
  { id: "application", label: "Application", description: "General behaviour and demo mode." },
];

function TestResult({ result }: { result: Record<string, unknown> | null }) {
  if (!result) return null;
  const ok =
    result.status === "connected" || result.connected === true || (Array.isArray(result.providers) && result.providers.length > 0);
  return (
    <div className="mt-3 rounded-md border bg-muted/40 p-3">
      <p className="mb-1 flex items-center gap-1.5 text-xs font-medium">
        {ok ? <CheckCircle2 className="h-4 w-4 text-emerald-400" /> : <XCircle className="h-4 w-4 text-red-400" />} Test result
      </p>
      <pre className="max-h-56 overflow-auto font-mono text-[11px] text-muted-foreground">{JSON.stringify(result, null, 2)}</pre>
    </div>
  );
}

function Field({
  item,
  value,
  onChange,
  disabled,
  models,
}: {
  item: SettingItem;
  value: unknown;
  onChange: (v: unknown) => void;
  disabled: boolean;
  models?: string[];
}) {
  const id = `s-${item.key}`;
  if (item.kind === "bool")
    return (
      <label className="flex items-start gap-2 py-1 text-sm">
        <input id={id} type="checkbox" checked={Boolean(value)} onChange={(e) => onChange(e.target.checked)} disabled={disabled} className="mt-1" />
        <span>
          {item.label}
          {item.help && <span className="block text-xs text-muted-foreground">{item.help}</span>}
        </span>
      </label>
    );
  const isModel = ["ollama.model", "ollama.fallback_model", "ollama.embed_model"].includes(item.key) && models?.length;
  // Ollama lists untagged models as "name:latest"; match either spelling.
  const raw = String(value ?? "");
  const shown = raw && !models?.includes(raw) && models?.includes(`${raw}:latest`) ? `${raw}:latest` : raw;
  return (
    <div className="space-y-1">
      <Label htmlFor={id}>{item.label}</Label>
      {isModel ? (
        <Select id={id} value={shown} onChange={(e) => onChange(e.target.value)} disabled={disabled}>
          {item.key === "ollama.fallback_model" && <option value="">None (use rule-based fallback)</option>}
          {!!shown && !models!.includes(shown) && <option value={shown}>{shown} (not pulled)</option>}
          {models!.map((m) => (
            <option key={m} value={m}>
              {m}
            </option>
          ))}
        </Select>
      ) : (
        <Input
          id={id}
          type={item.kind === "secret" ? "password" : item.kind === "int" || item.kind === "float" ? "number" : "text"}
          step={item.kind === "float" ? "0.05" : undefined}
          value={value === null || value === undefined ? "" : String(value)}
          placeholder={item.kind === "secret" ? (item.is_set ? `Configured (${item.masked}) – leave blank to keep` : "Not configured") : ""}
          onChange={(e) => onChange(e.target.value)}
          disabled={disabled}
          autoComplete="off"
        />
      )}
      {item.kind === "secret" && item.is_set && (
        <button type="button" className="text-[11px] text-destructive hover:underline" onClick={() => onChange("")} disabled={disabled}>
          Remove stored key
        </button>
      )}
      {item.help && <p className="text-[11px] text-muted-foreground">{item.help}</p>}
    </div>
  );
}

function LiveActions({ isAdmin }: { isAdmin: boolean }) {
  const qc = useQueryClient();
  const [token, setToken] = useState("");
  const [confirmPurge, setConfirmPurge] = useState(false);
  const rotate = useMutation({
    mutationFn: api.rotateIngestToken,
    onSuccess: (r) => {
      setToken(r.token);
      qc.invalidateQueries({ queryKey: ["settings"] });
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  const notify = useMutation({
    mutationFn: api.testNotification,
    onSuccess: (r) => (r.sent ? toast.success("Test notification sent") : toast.error(r.error ?? `Webhook returned ${r.status_code}`)),
    onError: (e) => toast.error(errorMessage(e)),
  });
  const purge = useMutation({
    mutationFn: api.purgeSimulated,
    onSuccess: (r) => {
      toast.success(`Removed ${r.alerts} simulated alerts and ${r.cases} cases`);
      setConfirmPurge(false);
      qc.invalidateQueries();
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  return (
    <div className="mt-4 space-y-3 border-t pt-4">
      <div className="flex flex-wrap gap-2">
        <Button variant="outline" onClick={() => rotate.mutate()} disabled={rotate.isPending}>
          Generate ingest key
        </Button>
        <Button variant="outline" onClick={() => notify.mutate()} disabled={notify.isPending}>
          Send test notification
        </Button>
        {isAdmin && (
          <Button variant="outline" className="border-red-500/40 text-red-300" onClick={() => setConfirmPurge(true)}>
            Delete simulated data
          </Button>
        )}
      </div>
      {token && (
        <div className="rounded-md border bg-muted/40 p-3 text-xs">
          <p className="mb-1 font-medium">Copy this key now. It will not be shown again, and it replaces any previous key.</p>
          <code className="break-all font-mono">{token}</code>
        </div>
      )}
      <Dialog open={confirmPurge} onOpenChange={setConfirmPurge}>
        <DialogContent title="Delete simulated data?" description="Permanently removes all demo alerts and any case containing them, including their notes and reports. Real data is not touched.">
          <div className="flex justify-end gap-2">
            <Button variant="ghost" onClick={() => setConfirmPurge(false)}>
              Cancel
            </Button>
            <Button variant="destructive" onClick={() => purge.mutate()} disabled={purge.isPending}>
              {purge.isPending && <Spinner />} Delete
            </Button>
          </div>
        </DialogContent>
      </Dialog>
    </div>
  );
}

function UsersPanel() {
  const qc = useQueryClient();
  const users = useQuery({ queryKey: ["users"], queryFn: api.users });
  const [open, setOpen] = useState(false);
  const [form, setForm] = useState({ email: "", full_name: "", role: "tier1_analyst", password: "" });
  const create = useMutation({
    mutationFn: () => api.createUser(form),
    onSuccess: () => {
      toast.success("User created");
      setOpen(false);
      setForm({ email: "", full_name: "", role: "tier1_analyst", password: "" });
      qc.invalidateQueries({ queryKey: ["users"] });
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  const update = useMutation({
    mutationFn: ({ id, body }: { id: string; body: { role?: string; is_active?: boolean } }) => api.updateUser(id, body),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["users"] }),
    onError: (e) => toast.error(errorMessage(e)),
  });
  return (
    <Card>
      <CardHeader className="flex-row items-center justify-between">
        <div>
          <CardTitle>User management</CardTitle>
          <CardDescription>Administrators can add analysts and change roles.</CardDescription>
        </div>
        <Button size="sm" onClick={() => setOpen(true)}>
          Add user
        </Button>
      </CardHeader>
      <CardContent>
        <Table>
          <THead>
            <TR>
              <TH>Name</TH>
              <TH>Email</TH>
              <TH>Role</TH>
              <TH>Active</TH>
            </TR>
          </THead>
          <TBody>
            {users.data?.map((u) => (
              <TR key={u.id}>
                <TD className="text-xs">{u.full_name}</TD>
                <TD className="font-mono text-xs">{u.email}</TD>
                <TD>
                  <Select className="h-8" value={u.role} onChange={(e) => update.mutate({ id: u.id, body: { role: e.target.value } })}>
                    {Object.entries(ROLE_LABELS).map(([k, v]) => (
                      <option key={k} value={k}>
                        {v}
                      </option>
                    ))}
                  </Select>
                </TD>
                <TD>
                  <input type="checkbox" checked={u.is_active} onChange={(e) => update.mutate({ id: u.id, body: { is_active: e.target.checked } })} />
                </TD>
              </TR>
            ))}
          </TBody>
        </Table>
      </CardContent>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent title="Add user">
          <form
            className="space-y-3"
            onSubmit={(e) => {
              e.preventDefault();
              create.mutate();
            }}
          >
            {(["full_name", "email", "password"] as const).map((k) => (
              <div key={k} className="space-y-1">
                <Label>{k === "full_name" ? "Full name" : k === "email" ? "Email" : "Password (min 8 chars)"}</Label>
                <Input
                  type={k === "password" ? "password" : k === "email" ? "email" : "text"}
                  required
                  minLength={k === "password" ? 8 : 2}
                  value={form[k]}
                  onChange={(e) => setForm({ ...form, [k]: e.target.value })}
                />
              </div>
            ))}
            <div className="space-y-1">
              <Label>Role</Label>
              <Select value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })}>
                {Object.entries(ROLE_LABELS).map(([k, v]) => (
                  <option key={k} value={k}>
                    {v}
                  </option>
                ))}
              </Select>
            </div>
            <div className="flex justify-end">
              <Button type="submit" disabled={create.isPending}>
                {create.isPending && <Spinner />} Create
              </Button>
            </div>
          </form>
        </DialogContent>
      </Dialog>
    </Card>
  );
}

export default function SettingsPage() {
  const qc = useQueryClient();
  const { hasRole } = useAuth();
  const canEdit = hasRole("admin", "security_engineer");
  const q = useQuery({ queryKey: ["settings"], queryFn: api.settings });
  const models = useQuery({ queryKey: ["ollama-models"], queryFn: api.ollamaModels, retry: false });
  const mitre = useQuery({ queryKey: ["mitre-status"], queryFn: api.mitreStatus });
  const [draft, setDraft] = useState<Record<string, unknown>>({});
  const [results, setResults] = useState<Record<string, Record<string, unknown> | null>>({});

  const initial = useMemo(() => {
    const out: Record<string, unknown> = {};
    q.data?.settings.forEach((s) => (out[s.key] = s.kind === "secret" ? null : s.value));
    return out;
  }, [q.data]);
  useEffect(() => {
    setDraft(initial);
  }, [initial]);

  const save = useMutation({
    mutationFn: (group: string) => {
      const values: Record<string, unknown> = {};
      q.data!.settings
        .filter((s) => s.group === group)
        .forEach((s) => {
          const v = draft[s.key];
          if (s.kind === "secret") {
            if (v !== null && v !== undefined) values[s.key] = v;
          } else if (v !== initial[s.key]) values[s.key] = v;
        });
      return api.saveSettings(values);
    },
    onSuccess: (r) => {
      toast.success(r.changed.length ? `Saved ${r.changed.length} setting(s)` : "No changes");
      qc.invalidateQueries({ queryKey: ["settings"] });
      qc.invalidateQueries({ queryKey: ["health"] });
      qc.invalidateQueries({ queryKey: ["siem-status"] });
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  const test = useMutation({
    mutationFn: (component: string) => api.testComponent(component).then((r) => ({ component, r })),
    onSuccess: ({ component, r }) => {
      setResults((p) => ({ ...p, [component]: r }));
      qc.invalidateQueries({ queryKey: ["health"] });
    },
    onError: (e) => toast.error(errorMessage(e)),
  });

  if (q.isLoading) return <LoadingBlock />;
  if (q.isError) return <ErrorState message={errorMessage(q.error)} onRetry={() => q.refetch()} />;
  const data = q.data!;
  const modelNames = models.data?.map((m) => m.name);

  return (
    <div className="space-y-4">
      <PageHeader
        title="Settings"
        description={canEdit ? "Configure integrations. Changes take effect immediately." : "Read-only: only administrators and security engineers can change settings."}
      />
      <Tabs defaultValue="wazuh">
        <TabsList>
          {GROUPS.map((g) => (
            <TabsTrigger key={g.id} value={g.id}>
              {g.label}
            </TabsTrigger>
          ))}
          <TabsTrigger value="infra">Databases</TabsTrigger>
          {hasRole("admin") && <TabsTrigger value="users">Users</TabsTrigger>}
        </TabsList>
        {GROUPS.map((g) => (
          <TabsContent key={g.id} value={g.id}>
            <Card>
              <CardHeader>
                <CardTitle>{g.label}</CardTitle>
                <CardDescription>{g.description}</CardDescription>
              </CardHeader>
              <CardContent>
                {g.id === "threat_intel" && (
                  <div className="mb-3 flex flex-wrap gap-2">
                    {data.threat_intel.map((p) => (
                      <Badge key={p.provider} variant={p.configured ? "success" : "outline"}>
                        {p.provider}: {p.mode}
                      </Badge>
                    ))}
                  </div>
                )}
                <div className="grid gap-4 md:grid-cols-2">
                  {data.settings
                    .filter((s) => s.group === g.id)
                    .map((s) => (
                      <Field
                        key={s.key}
                        item={s}
                        value={draft[s.key]}
                        disabled={!canEdit}
                        models={modelNames}
                        onChange={(v) => setDraft((d) => ({ ...d, [s.key]: v }))}
                      />
                    ))}
                </div>
                <div className="mt-4 flex flex-wrap gap-2">
                  {canEdit && (
                    <Button onClick={() => save.mutate(g.id)} disabled={save.isPending}>
                      {save.isPending ? <Spinner /> : <Save />} Save
                    </Button>
                  )}
                  {g.test && (
                    <Button variant="outline" onClick={() => test.mutate(g.test!)} disabled={test.isPending}>
                      {test.isPending && test.variables === g.test ? <Spinner /> : <PlugZap />} Test connection
                    </Button>
                  )}
                </div>
                <TestResult result={g.test ? results[g.test] ?? null : null} />
                {g.id === "live" && canEdit && <LiveActions isAdmin={hasRole("admin")} />}
              </CardContent>
            </Card>
          </TabsContent>
        ))}
        <TabsContent value="infra">
          <Card>
            <CardHeader>
              <CardTitle>Database connections</CardTitle>
              <CardDescription>Configured through environment variables (.env); credentials are masked.</CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              <dl className="grid gap-3 text-sm md:grid-cols-2">
                {Object.entries(data.infrastructure).map(([k, v]) => (
                  <div key={k}>
                    <dt className="text-xs text-muted-foreground">{k.replace(/_/g, " ")}</dt>
                    <dd className="break-all font-mono text-xs">{v}</dd>
                  </div>
                ))}
                <div>
                  <dt className="text-xs text-muted-foreground">MITRE ATT&CK dataset</dt>
                  <dd className="font-mono text-xs">
                    {mitre.data ? `v${mitre.data.attack_version} · ${mitre.data.techniques_loaded} techniques` : "…"}
                  </dd>
                </div>
              </dl>
              <div className="flex flex-wrap gap-2">
                {["database", "redis", "mitre"].map((c) => (
                  <Button key={c} variant="outline" size="sm" onClick={() => test.mutate(c)} disabled={test.isPending}>
                    <PlugZap /> Test {c}
                  </Button>
                ))}
              </div>
              {["database", "redis", "mitre"].map((c) => (results[c] ? <TestResult key={c} result={results[c]} /> : null))}
            </CardContent>
          </Card>
        </TabsContent>
        {hasRole("admin") && (
          <TabsContent value="users">
            <UsersPanel />
          </TabsContent>
        )}
      </Tabs>
    </div>
  );
}
