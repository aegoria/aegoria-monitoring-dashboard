// response shapes of the dashboard backend

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type AlertStatus = "open" | "acknowledged" | "resolved";

export interface Page<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
}

export type Details = Record<string, string | number | boolean | null> | null;

export interface User {
  username: string;
  name: string;
  role: string;
}

export interface LogEntry {
  id: number;
  device_id: string | null;
  timestamp: string | null;
  event_type: string | null;
  severity: Severity;
  user_id: number | null;
  report_id: number | null;
  summary: string | null;
  details: Details;
}

export interface Alert {
  id: number;
  title: string | null;
  severity: Severity;
  status: AlertStatus;
  score: number | null;
  description: string | null;
  created_at: string | null;
  updated_at: string | null;
  audit_id: number | null;
  report_id: number | null;
  device_id: string | null;
  details: Details;
}

export interface AlertPage extends Page<Alert> {
  by_status: Partial<Record<AlertStatus, number>>;
}

export interface Device {
  id: string;
  hostname: string | null;
  os_type: string;
  last_ip: string | null;
  event_count: number;
  high_events: number;
  open_alerts: number;
  first_seen: string | null;
  last_seen: string | null;
}

export interface LatestReport {
  id: number;
  report_name: string;
  generated_at: string | null;
  risk_score: number | null;
  risk_level: string | null;
  summary: string | null;
  ai_classification: string | null;
  ai_score: number | null;
  ai_confidence: number | null;
  mitre_technique: string | null;
  explanation: string | null;
  events_processed: number | null;
  recommendations: string[] | null;
  correlation_findings: string[] | null;
}

export interface Summary {
  devices: number;
  events: number;
  events_last_day: number;
  last_event_at: string | null;
  open_alerts: number;
  alerts: number;
  reports: number;
  alerts_by_severity: Partial<Record<Severity, number>>;
  latest_report: LatestReport | null;
}

export interface ActivityDay {
  day: string;
  total: number;
  elevated: number;
}

export interface Facets {
  event_types: { value: string; count: number }[];
  devices: { value: string; count: number }[];
}

export interface ReportRow {
  id: number;
  report_name: string;
  generated_at: string | null;
  status: string | null;
  summary: string | null;
  risk_score: number | null;
  risk_level: string | null;
  events_processed: number | null;
  ai_classification: string | null;
  ai_score: number | null;
}

export interface TimelineEvent {
  timestamp: string;
  event_type: string;
  description: string;
  severity: Severity;
  source_ip: string | null;
  username: string | null;
  hostname?: string | null;
}

export interface ReportPayload {
  events_processed?: number;
  detected_threats?: {
    failed_login_bursts?: number;
    privilege_escalations?: number;
    suspicious_processes?: string[];
    network_anomalies?: string[];
  };
  correlation_findings?: string[];
  recommendations?: string[];
  event_distribution?: Record<string, number>;
  attack_timeline?: { events?: TimelineEvent[] };
  top_source_ips?: Record<string, number>;
  pipeline_metrics?: { events_per_second?: number; pipeline_latency_ms?: number };
  ai_analysis?: {
    ai_threat_score?: number | null;
    ai_threat_classification?: string | null;
    confidence_score?: number | null;
    primary_mitre_technique?: string | null;
    explanation?: string;
    top_attack_vectors?: string[];
    alerts?: unknown[];
    model_version?: string;
  };
}

export interface ReportDetail extends Omit<ReportRow, "events_processed" | "ai_classification" | "ai_score"> {
  payload: ReportPayload | null;
}
