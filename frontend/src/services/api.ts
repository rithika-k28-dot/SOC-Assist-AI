import axios, { AxiosError } from "axios";
import type {
  Alert,
  AuditEntry,
  AuthAnalysis,
  CaseDetail,
  CaseSummary,
  ChatMsg,
  DashboardSummary,
  Health,
  Investigation,
  KnowledgeDoc,
  LiveStatus,
  Note,
  Paged,
  RagRef,
  Report,
  ReportSummary,
  SettingItem,
  User,
} from "@/types";

export const TOKEN_KEY = "socassist.token";

/** Token storage that never throws (storage can be unavailable in private modes or tests). */
export const tokenStore = {
  get: (): string | null => {
    try {
      return globalThis.localStorage?.getItem(TOKEN_KEY) ?? null;
    } catch {
      return null;
    }
  },
  set: (v: string) => {
    try {
      globalThis.localStorage?.setItem(TOKEN_KEY, v);
    } catch {
      /* ignore */
    }
  },
  clear: () => {
    try {
      globalThis.localStorage?.removeItem(TOKEN_KEY);
    } catch {
      /* ignore */
    }
  },
};

export const http = axios.create({ baseURL: import.meta.env.VITE_API_URL ?? "/api", timeout: 120_000 });

http.interceptors.request.use((config) => {
  const token = tokenStore.get();
  if (token) config.headers.Authorization = `Bearer ${token}`;
  return config;
});

http.interceptors.response.use(
  (r) => r,
  (error: AxiosError) => {
    if (error.response?.status === 401 && !error.config?.url?.includes("/auth/login")) {
      tokenStore.clear();
      if (!window.location.pathname.startsWith("/login")) window.location.assign("/login");
    }
    return Promise.reject(error);
  },
);

export function errorMessage(err: unknown): string {
  if (axios.isAxiosError(err)) {
    const detail = (err.response?.data as { detail?: unknown } | undefined)?.detail;
    if (typeof detail === "string") return detail;
    if (Array.isArray(detail)) return detail.map((d: { msg?: string }) => d.msg).join("; ");
    return err.message;
  }
  return err instanceof Error ? err.message : String(err);
}

type Params = Record<string, string | number | boolean | string[] | undefined | null>;

function clean(params: Params) {
  const out: Record<string, unknown> = {};
  Object.entries(params).forEach(([k, v]) => {
    if (v !== undefined && v !== null && v !== "" && !(Array.isArray(v) && v.length === 0)) out[k] = v;
  });
  return out;
}

const get = async <T>(url: string, params: Params = {}) =>
  (await http.get<T>(url, { params: clean(params), paramsSerializer: { indexes: null } })).data;
const post = async <T>(url: string, body?: unknown) => (await http.post<T>(url, body)).data;

export async function downloadFile(url: string, filename: string) {
  const res = await http.get(url, { responseType: "blob" });
  const href = URL.createObjectURL(res.data);
  const a = document.createElement("a");
  a.href = href;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(href);
}

export const api = {
  // auth
  login: async (email: string, password: string) => {
    const form = new URLSearchParams({ username: email, password });
    return (await http.post<{ access_token: string; user: User }>("/auth/login", form)).data;
  },
  me: () => get<User>("/auth/me"),
  users: () => get<User[]>("/users"),
  createUser: (body: { email: string; full_name: string; role: string; password: string }) => post<User>("/users", body),
  updateUser: async (id: string, body: { role?: string; is_active?: boolean }) =>
    (await http.patch<User>(`/users/${id}`, body)).data,
  health: () => get<Health>("/health"),
  changePassword: (current_password: string, new_password: string) =>
    post<{ changed: boolean }>("/auth/change-password", { current_password, new_password }),

  // live operations
  liveStatus: () => get<LiveStatus>("/live/status"),
  rotateIngestToken: () => post<{ token: string; note: string }>("/live/ingest-token"),
  testNotification: () => post<{ sent: boolean; status_code?: number; error?: string }>("/live/test-notification"),
  purgeSimulated: () => post<{ cases: number; alerts: number }>("/live/purge-simulated"),
  investigations: (limit: number) =>
    get<(Investigation & { case_number: string; case_title: string; classification: string | null })[]>("/investigations", { limit }),

  // dashboard
  dashboard: (hours: number) => get<DashboardSummary>("/dashboard/summary", { hours }),

  // alerts & SIEM
  alerts: (p: Params) => get<Paged<Alert>>("/alerts", p),
  alert: (id: string) => get<Alert>(`/alerts/${id}`),
  investigateAlert: (id: string) =>
    post<{ case: CaseSummary; investigation: Investigation }>(`/alerts/${id}/investigate`),
  uploadLogs: async (file: File) => {
    const fd = new FormData();
    fd.append("file", file);
    return (await http.post<{ received: number; created: number; duplicates: number; auth_events: number }>(
      "/alerts/upload",
      fd,
    )).data;
  },
  loadDemo: (replace = true) =>
    post<{ received: number; created: number; duplicates: number; removed: number; notice: string }>(
      "/alerts/demo/load",
      { replace },
    ),
  siemStatus: () =>
    get<{
      configured: boolean;
      api_configured: boolean;
      indexer_configured: boolean;
      demo_mode: boolean;
      connected: boolean;
      last_check: Record<string, unknown> | null;
      counts: Record<string, number>;
    }>("/siem/status"),
  siemTest: () => post<Record<string, unknown>>("/siem/test"),
  siemSync: (body: { hours: number; auth_only: boolean; min_level?: number; limit?: number }) =>
    post<{ received: number; created: number; duplicates: number; auth_events: number }>("/siem/sync", body),
  runAuthAnalysis: (body: { hours: number; src_ip?: string }) => post<AuthAnalysis>("/auth-analysis/run", body),

  // cases
  cases: (p: Params) => get<Paged<CaseSummary>>("/cases", p),
  case: (id: string) => get<CaseDetail>(`/cases/${id}`),
  createCase: (body: { title: string; description?: string; severity: string; alert_ids?: string[]; assignee_id?: string | null }) =>
    post<CaseSummary>("/cases", body),
  updateCase: async (id: string, body: { title?: string; description?: string; severity?: string }) =>
    (await http.patch<CaseSummary>(`/cases/${id}`, body)).data,
  assignCase: (id: string, assignee_id: string | null) => post<CaseSummary>(`/cases/${id}/assign`, { assignee_id }),
  setStatus: (id: string, status: string, comment = "") => post<CaseSummary>(`/cases/${id}/status`, { status, comment }),
  escalate: (id: string, reason: string, assignee_id?: string | null) =>
    post<CaseSummary>(`/cases/${id}/escalate`, { reason, assignee_id }),
  requestInfo: (id: string, request: string, rerun: boolean) =>
    post<{ case: CaseSummary; investigation: Investigation | null }>(`/cases/${id}/request-info`, { request, rerun }),
  closeCase: (id: string, disposition: string, summary: string) =>
    post<CaseSummary>(`/cases/${id}/close`, { disposition, summary }),
  reopenCase: (id: string, reason: string) => post<CaseSummary>(`/cases/${id}/reopen`, { reason }),
  addNote: (id: string, content: string) => post<Note>(`/cases/${id}/notes`, { content }),
  caseAudit: (id: string) => get<AuditEntry[]>(`/cases/${id}/audit`),
  investigateCase: (id: string) => post<Investigation>(`/cases/${id}/investigate`),
  investigation: (id: string) => get<Investigation>(`/investigations/${id}`),

  // chat
  chat: (caseId: string) => get<ChatMsg[]>(`/cases/${caseId}/chat`),
  ask: (caseId: string, question: string) => post<ChatMsg>(`/cases/${caseId}/chat`, { question }),
  clearChat: async (caseId: string) => (await http.delete(`/cases/${caseId}/chat`)).data,

  // reports
  reports: (p: Params = {}) => get<ReportSummary[]>("/reports", p),
  report: (id: string) => get<Report>(`/reports/${id}`),
  reviewReport: (id: string, status: string, comment: string) => post<Report>(`/reports/${id}/review`, { status, comment }),
  exportReport: (r: ReportSummary, format: "pdf" | "docx") =>
    downloadFile(`/reports/${r.id}/export?format=${format}`, `${r.case_number ?? "report"}_v${r.version}.${format}`),

  // knowledge
  documents: () => get<KnowledgeDoc[]>("/knowledge/documents"),
  uploadDocument: async (file: File, category: string, title: string) => {
    const fd = new FormData();
    fd.append("file", file);
    fd.append("category", category);
    fd.append("title", title);
    return (await http.post<KnowledgeDoc>("/knowledge/documents", fd)).data;
  },
  deleteDocument: async (id: string) => (await http.delete(`/knowledge/documents/${id}`)).data,
  reindexDocument: (id: string) => post<KnowledgeDoc>(`/knowledge/documents/${id}/reindex`),
  searchKnowledge: (query: string, k: number, category?: string) =>
    post<{ query: string; results: RagRef[] }>("/knowledge/search", { query, k, category: category || null }),
  knowledgeStats: () =>
    get<{ documents: number; indexed: number; failed: number; chunks: number; collections: { name: string; chunks: number }[] }>(
      "/knowledge/stats",
    ),

  // MITRE
  mitreStatus: () => get<{ dataset: string; attack_version: string; techniques_loaded: number; available: boolean }>("/mitre/status"),

  // settings
  settings: () =>
    get<{
      settings: SettingItem[];
      infrastructure: Record<string, string>;
      threat_intel: { provider: string; configured: boolean; mode: string }[];
    }>("/settings"),
  saveSettings: async (values: Record<string, unknown>) =>
    (await http.put<{ changed: string[]; settings: SettingItem[] }>("/settings", { values })).data,
  testComponent: (component: string) => post<Record<string, unknown>>(`/settings/test/${component}`),
  ollamaModels: () => get<{ name: string; size: number; family: string; parameter_size: string }[]>("/settings/ollama/models"),

  // audit
  auditLogs: (p: Params) => get<AuditEntry[]>("/audit-logs", p),
};
