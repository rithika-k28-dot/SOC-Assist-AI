import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function fmtDate(value?: string | null, opts: { seconds?: boolean } = {}) {
  if (!value) return "—";
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return value;
  return d.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: opts.seconds ? "2-digit" : undefined,
  });
}

export function fmtRelative(value?: string | null) {
  if (!value) return "—";
  const diff = (Date.now() - new Date(value).getTime()) / 1000;
  if (diff < 60) return `${Math.max(0, Math.round(diff))}s ago`;
  if (diff < 3600) return `${Math.round(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.round(diff / 3600)}h ago`;
  return `${Math.round(diff / 86400)}d ago`;
}

export function humanize(value?: string | null) {
  if (!value) return "—";
  return value.replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
}

export function fmtBytes(n: number) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

export const ROLE_LABELS: Record<string, string> = {
  admin: "Administrator",
  soc_manager: "SOC Manager",
  tier1_analyst: "SOC Analyst (Tier 1)",
  tier2_analyst: "SOC Analyst (Tier 2)",
  security_engineer: "Security Engineer",
};

export const STAGE_LABELS: Record<string, string> = {
  alert_ingestion: "Alert Ingestion",
  authentication_analysis: "Authentication Analysis",
  ioc_extraction: "IOC Extraction",
  threat_intel_enrichment: "Threat Intel Enrichment",
  login_context: "Login Context Analysis",
  mitre_mapping: "MITRE ATT&CK Mapping",
  rag_retrieval: "RAG Knowledge Retrieval",
  context_correlation: "Context Correlation",
  llm_analysis: "LLM Analysis",
  risk_scoring: "Risk Scoring",
  report_generation: "Report Generation",
  analyst_review: "Analyst Review",
};

export const DISPOSITIONS = [
  { value: "true_positive", label: "True positive (malicious activity)" },
  { value: "benign_true_positive", label: "Benign true positive (legitimate activity)" },
  { value: "false_positive", label: "False positive" },
  { value: "confirmed_compromise", label: "Confirmed compromise (verified)" },
  { value: "inconclusive", label: "Inconclusive" },
  { value: "duplicate", label: "Duplicate" },
];
