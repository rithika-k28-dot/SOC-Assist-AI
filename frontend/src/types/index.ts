export type Severity = "low" | "medium" | "high" | "critical";
export type CaseStatus = "open" | "in_progress" | "pending_review" | "awaiting_info" | "escalated" | "closed";

export interface User {
  id: string;
  email: string;
  full_name: string;
  role: string;
  is_active: boolean;
}

export interface Paged<T> {
  total: number;
  page: number;
  page_size: number;
  items: T[];
}

export interface AuthEvent {
  id: string;
  event_time: string;
  outcome: "failure" | "success" | "invalid_user" | "unknown";
  src_ip: string | null;
  src_port?: number | null;
  username: string | null;
  target_system: string | null;
  service: string;
  auth_method?: string | null;
  message: string;
}

export interface Alert {
  id: string;
  external_id: string;
  source: "wazuh" | "upload" | "demo";
  rule_id: string | null;
  rule_description: string;
  rule_level: number;
  rule_groups: string[];
  mitre_ids: string[];
  severity: Severity;
  agent_name: string | null;
  agent_ip: string | null;
  src_ip: string | null;
  src_user: string | null;
  dst_user: string | null;
  full_log: string;
  event_time: string;
  is_auth_related: boolean;
  is_simulated: boolean;
  status: string;
  case_id: string | null;
  raw?: Record<string, unknown>;
  auth_events?: AuthEvent[];
}

export interface CaseSummary {
  id: string;
  case_number: string;
  title: string;
  description: string;
  status: CaseStatus;
  severity: Severity;
  risk_score: number | null;
  disposition: string | null;
  escalation_tier: string;
  assignee: User | null;
  created_by: User | null;
  is_simulated: boolean;
  alert_count: number;
  created_at: string;
  updated_at: string;
  closed_at: string | null;
}

export interface Stage {
  stage: string;
  status: "running" | "completed" | "failed";
  started_at: string;
  completed_at?: string;
  duration_ms?: number;
  summary?: string;
}

export interface Detection {
  type: string;
  classification: string;
  severity: Severity;
  src_ip: string;
  usernames: string[];
  target_systems: string[];
  count: number;
  window_start: string | null;
  window_end: string | null;
  event_ids: string[];
  description: string;
  confidence: string;
}

export interface GroupSummary {
  src_ip?: string;
  username?: string;
  target_system?: string;
  total: number;
  failures: number;
  invalid_user: number;
  successes: number;
  source_ips: string[];
  usernames: string[];
  target_systems: string[];
  max_failures_in_window: number;
  first_seen: string;
  last_seen: string;
}

export interface TimelineEvent {
  id: string;
  time: string;
  outcome: AuthEvent["outcome"];
  src_ip: string | null;
  username: string | null;
  target_system: string | null;
  service: string;
  message: string;
}

export interface AuthAnalysis {
  classification: string;
  thresholds: Record<string, number>;
  stats: {
    total_events: number;
    failed_logins: number;
    invalid_user_attempts: number;
    successful_logins: number;
    unique_source_ips: number;
    unique_accounts: number;
    unique_target_systems: number;
    first_event: string | null;
    last_event: string | null;
  };
  groups: { by_source_ip: GroupSummary[]; by_account: GroupSummary[]; by_target_system: GroupSummary[] };
  ssh: Record<string, unknown>;
  detections: Detection[];
  timeline: TimelineEvent[];
  context?: LoginContext;
}

export interface LoginContext {
  detections: Detection[];
  findings: { type: "unfamiliar_source" | "no_baseline"; username: string; src_ip: string; location?: string; description: string }[];
  locations: Record<string, { city?: string; region?: string; country?: string; org?: string; lat?: number; lon?: number }>;
  baseline_days: number;
}

export interface MitreMapping {
  technique_id: string;
  name: string;
  tactics: string[];
  description: string;
  url: string;
  confidence: "low" | "medium" | "high";
  evidence: string[];
  basis: string[];
  detection_types: string[];
}

export interface TIResult {
  provider: string;
  status: string;
  verdict: string;
  score: number | null;
  summary: string;
  data?: Record<string, unknown>;
  is_simulated: boolean;
}

export interface Enrichment {
  type: string;
  value: string;
  results: TIResult[];
}

export interface RagRef {
  id?: string;
  chunk_id: string;
  document_id: string;
  title: string;
  category: string;
  source: string;
  section: string | null;
  page: number | null;
  url: string | null;
  score: number;
  text: string;
  query?: string;
}

export interface EvidenceItem {
  id: string;
  type: string;
  description: string;
  source: string;
  timestamp: string | null;
  simulated: boolean;
}

export interface GraphNode {
  id: string;
  label: string;
  type: string;
  severity?: string;
  confidence?: string;
  simulated?: boolean;
}

export interface Investigation {
  id: string;
  case_id: string;
  status: "queued" | "running" | "completed" | "failed";
  current_stage: string;
  stages: Stage[];
  risk_score: number | null;
  risk_level: Severity | null;
  analysis_mode: string;
  llm_model: string | null;
  llm_error: string | null;
  error: string | null;
  started_at: string;
  completed_at: string | null;
  auth_analysis?: AuthAnalysis;
  iocs?: { type: string; value: string; context: string; occurrences: number; ip_kind?: string }[];
  enrichment?: Enrichment[];
  mitre_mappings?: MitreMapping[];
  rag_references?: RagRef[];
  correlation?: {
    evidence: EvidenceItem[];
    graph: { nodes: GraphNode[]; edges: { source: string; target: string; label: string }[] };
    related_cases: RelatedCase[];
    data_provenance: Record<string, number | string[]>;
  };
  findings?: LLMFindings;
  risk_factors?: RiskFactor[];
}

export interface RiskFactor {
  factor: string;
  points: number;
  detail: string;
  simulated: boolean;
}

export interface RelatedCase {
  case_id: string;
  case_number: string;
  title: string;
  status: string;
  disposition: string | null;
  severity: string;
  created_at: string;
  shared_indicators: string[];
}

export interface Finding {
  title: string;
  detail: string;
  severity: Severity;
  evidence_ids: string[];
  supported?: boolean;
}

export interface LLMFindings {
  executive_summary: string;
  observed_activity: string;
  findings: Finding[];
  mitre_assessment: string;
  threat_intel_assessment: string;
  assessment: string;
  risk_rationale: string;
  recommended_investigation_steps: string[];
  recommended_remediation_actions: string[];
  missing_information: string[];
}

export interface Note {
  id: string;
  note_type: string;
  content: string;
  created_at: string;
  author: User | null;
}

export interface Indicator {
  id: string;
  type: string;
  value: string;
  context: string;
  occurrences: number;
  enrichments: (TIResult & { fetched_at: string })[];
}

export interface ReportSummary {
  id: string;
  case_id: string;
  investigation_id: string | null;
  version: number;
  title: string;
  generated_by: "llm" | "rule_based_fallback";
  llm_model: string | null;
  review_status: string;
  created_at: string;
  case_number: string | null;
  risk_score: number | null;
  risk_level: Severity | null;
}

export interface ReportContent {
  title: string;
  case_number: string;
  generated_at: string;
  generated_by: "llm" | "rule_based_fallback";
  llm_model: string | null;
  generation_note: string;
  data_provenance: Record<string, unknown>;
  executive_summary: string;
  observed_authentication_activity: {
    narrative: string;
    classification: string;
    stats: AuthAnalysis["stats"];
    detections: Detection[];
    top_sources: GroupSummary[];
    thresholds: Record<string, number>;
  };
  findings: Finding[];
  mitre_mapping: (MitreMapping & { note?: string })[];
  threat_intelligence: { indicator?: string; type?: string; results?: TIResult[]; note?: string }[];
  knowledge_references: (RagRef & { excerpt: string })[];
  risk_assessment: { score: number; level: Severity; assessment: string; factors: RiskFactor[]; rationale: string };
  evidence: EvidenceItem[];
  timeline: TimelineEvent[];
  related_cases: RelatedCase[];
  recommended_investigation_steps: string[];
  recommended_remediation_actions: string[];
  missing_information: string[];
  analyst_review: { status: string; reviewer?: string; comment?: string; note?: string };
}

export interface Report extends ReportSummary {
  content: ReportContent;
}

export interface CaseDetail extends CaseSummary {
  alerts: Alert[];
  indicators: Indicator[];
  notes: Note[];
  investigations: Investigation[];
  latest_investigation: Investigation | null;
  reports: ReportSummary[];
}

export interface AuditEntry {
  id: string;
  actor_email: string;
  action: string;
  entity_type: string;
  entity_id: string | null;
  details: Record<string, unknown>;
  created_at: string;
}

export interface ChatMsg {
  id: string;
  role: "user" | "assistant";
  content: string;
  sources: { type: string; id: string; title?: string; section?: string; description?: string; score?: number }[];
  mode: string | null;
  created_at: string;
}

export interface KnowledgeDoc {
  id: string;
  title: string;
  filename: string;
  doc_type: string;
  category: string;
  source: string;
  status: "pending" | "indexing" | "indexed" | "failed";
  chunk_count: number;
  size_bytes: number;
  embedding_model: string | null;
  error: string | null;
  created_at: string;
  indexed_at: string | null;
}

export interface SettingItem {
  key: string;
  group: string;
  label: string;
  kind: "str" | "int" | "bool" | "float" | "secret";
  help: string;
  value: string | number | boolean | null;
  is_set?: boolean;
  masked?: string;
}

export interface DashboardSummary {
  window_hours: number;
  sla: {
    mean_triage_seconds: number | null;
    mean_close_seconds: number | null;
    auto_cases: number;
    closed_cases: number;
  };
  total_alerts: number;
  critical_alerts: number;
  high_alerts: number;
  failed_logins: number;
  successful_logins: number;
  suspicious_auth_events: number;
  open_cases: number;
  case_status: Record<string, number>;
  severity_distribution: { severity: Severity; count: number }[];
  auth_trend: { time: string; failure: number; invalid_user: number; success: number }[];
  trend_bucket: "hour" | "day";
  top_source_ips: { src_ip: string; failures: number }[];
  top_accounts: { username: string; failures: number }[];
  recent_investigations: {
    id: string;
    case_id: string;
    case_number: string;
    case_title: string;
    status: string;
    risk_score: number | null;
    risk_level: Severity | null;
    analysis_mode: string;
    classification: string | null;
    started_at: string;
  }[];
  data_provenance: { simulated_alerts: number; real_alerts: number };
}

export interface LiveEvent {
  type: string;
  ts: string;
  data: Record<string, unknown>;
}

export interface LiveStatus {
  live_enabled: boolean;
  demo_mode: boolean;
  auto_triage: boolean;
  worker: {
    worker_running: boolean;
    last_poll: string | null;
    last_success: string | null;
    last_error: string | null;
    consecutive_failures: number;
    last_batch: number;
    total_ingested: number;
    last_triage: string | null;
  };
  sources: {
    wazuh_poll: { configured: boolean; poll_seconds: number };
    wazuh_webhook: { configured: boolean };
    syslog: { listening: boolean; port: number | null; received: number; auth_lines: number; last_received: string | null };
  };
  rates: { alerts_last_5m: number; alerts_last_hour: number; last_alert_at: string | null };
  queue: { investigations_running: number; investigations_queued: number };
}

export interface Health {
  status: string;
  database: { status: string; dialect: string; error?: string };
  cache: { status: string; backend: string };
  ollama: { status: string; model?: string; model_available?: boolean; models?: string[]; error?: string };
  wazuh: { configured: boolean; last_check: { connected?: boolean } | null };
  demo_mode: boolean;
}
