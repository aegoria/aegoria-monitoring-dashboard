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
  incident_id: number | null;
  incident_title: string | null;
  analysis: AlertAnalysis | null;
  details: Details;
}

export interface Reason {
  feature: string;
  direction: "higher" | "lower";
  deviation: number;
}

// what the ai service said about an alert. missing on sample data and reports from old versions
export interface AlertAnalysis {
  source?: "ENGINE" | "RULE" | "MODEL";
  source_ip?: string | null;
  techniques?: string[];
  anomaly_score?: number;
  model_agrees?: boolean;
  reasons?: Reason[];
  actions?: string[];
  event_count?: number;
}

export type IncidentStatus = "open" | "investigating" | "resolved" | "dismissed";

export interface IncidentView {
  ai_score?: number;
  model_agrees?: boolean;
  events_checked?: number;
  unusual_events?: number;
  reasons?: Reason[];
}

export interface Incident {
  id: number;
  title: string;
  summary: string | null;
  severity: Severity;
  score: number;
  status: IncidentStatus;
  hosts: string[];
  users: string[];
  source_ips: string[];
  tactics: string[];
  techniques: string[];
  first_seen: string | null;
  last_seen: string | null;
  event_count: number;
  report_id: number | null;
  created_at: string;
  updated_at: string;
  ai: IncidentView | null;
}

export interface IncidentPage extends Page<Incident> {
  by_status: Partial<Record<IncidentStatus, number>>;
}

export interface Finding {
  id: string;
  title: string;
  description: string;
  severity: Severity;
  tactic: string;
  technique: string;
  technique_name: string;
  first_seen: string;
  last_seen: string;
  count: number;
  event_ids: string[];
  recommendation: string;
}

export interface IncidentEvent extends Omit<LogEntry, "user_id" | "report_id"> {
  event_key: string;
}

export interface Note {
  id: number;
  kind: "note" | "status";
  author: string;
  body: string;
  created_at: string;
}

export interface IncidentDetail extends Incident {
  findings: Finding[];
  recommendations: string[];
  events: IncidentEvent[];
  alerts: { id: number; title: string; severity: Severity; status: AlertStatus; score: number | null; payload: AlertAnalysis | null }[];
  notes: Note[];
}

export interface Technique {
  technique: string;
  name: string | null;
  tactic: string | null;
  incidents: number;
  active: number;
  events: number;
  severity: Severity;
  last_seen: string | null;
}

export interface SearchHit {
  kind: "incident" | "device" | "alert";
  id: string;
  title: string | null;
  hint: string | null;
}

export interface SystemState {
  database: { up: boolean };
  engine: { up: boolean; ms: number | null; version: string | null; stream: { running: boolean } | null };
  ai: {
    up: boolean;
    ms: number | null;
    version: string | null;
    model: {
      ready: boolean;
      frozen: boolean;
      freeze_reason: string;
      buffer_size: number;
      events_processed: number;
      latest_status: string | null;
      latest_canary: number | null;
      audits: { audit_date: string; verdict: string; poison_score: number }[];
    } | null;
  };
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
  active_incidents: number;
  first_seen: string | null;
  last_seen: string | null;
}

export interface LatestReport {
  id: number;
  report_name: string;
  generated_at: string | null;
  status: string | null;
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

export interface RiskPoint {
  id: number;
  generated_at: string | null;
  risk_score: number | null;
  risk_level: string | null;
}

export interface Summary {
  devices: number;
  events: number;
  events_last_day: number;
  last_event_at: string | null;
  open_alerts: number;
  alerts: number;
  active_incidents: number;
  incidents: number;
  reports: number;
  alerts_by_severity: Partial<Record<Severity, number>>;
  latest_report: LatestReport | null;
  risk_trend: RiskPoint[];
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
  incidents: number;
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
  incidents?: { id: string; title: string; severity: Severity; score: number; hosts?: string[]; first_seen?: string }[];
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

export interface ReportDetail extends Omit<ReportRow, "events_processed" | "ai_classification" | "ai_score" | "incidents"> {
  incident_links: Record<string, { id: number; status: IncidentStatus }>;
  payload: ReportPayload | null;
}
