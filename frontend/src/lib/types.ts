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

export type Role = "reader" | "analyst" | "admin";

export interface User {
  id: number;
  username: string;
  name: string;
  role: Role;
  from_environment: boolean;
  second_factor: boolean;
}

// somebody who may sign in, as an admin sees them
export interface Account extends User {
  disabled: boolean;
  has_password: boolean;
  link_expires: string | null;
  last_login: string | null;
  sessions: number;
}

// opens the page where the owner of an account chooses a password. shown once
export interface AccountLink {
  token: string;
  expires_at: string;
}

export interface SignedIn {
  id: number;
  address: string | null;
  agent: string | null;
  created_at: string;
  last_seen: string;
  expires_at: string;
  current?: boolean;
}

// the password was right, but no right code followed
export interface StoppedSignIn {
  account_id: number;
  username: string;
  name: string;
  address: string;
  wrong_codes: number;
  last_at: string;
}

export interface RecordEntry {
  id: number;
  at: string;
  who: string | null;
  address: string | null;
  area: string;
  what: string;
}

export interface RecordCheck {
  entries: number;
  broken_at: number | null;
  noted_at: number | null;
  seal: string | null;
}

// where incidents are announced. of the address, only the host is shown
export interface Webhook {
  id: number;
  name: string;
  host: string;
  format: "json" | "chat";
  min_severity: "critical" | "high" | "medium";
  paused: boolean;
  created_at: string;
  last_sent: string | null;
  // these three are about the newest message
  problem: string | null;
  attempts: number | null;
  next_try: string | null;
}

export interface WebhookMessage {
  id: string;
  created_at: string;
  // none in a test
  incidents: number;
  attempts: number;
  next_try: string | null;
  sent_at: string | null;
  problem: string | null;
}

export interface WebhookTest {
  arrived: boolean;
  problem: string | null;
  links_to: string;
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
  // strangers who only guessed at passwords, put together per host and day
  background: boolean;
  // who took it, since when, and what they decided
  assignee: string | null;
  investigation_started: string | null;
  verdict: Verdict | null;
  // set when the logs were imported from another machine
  source: string | null;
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
  kind: "note" | "status" | "step" | "verdict" | "assign";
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
  similar_cases: SimilarCase[];
  technique_info: Record<string, { id: string; name: string; tactics: string[]; url: string } | null>;
}

// a real attack, investigated and published, from mitre att&ck
export interface CaseSummary {
  id: string;
  name: string;
  first_seen: string | null;
  last_seen: string | null;
  groups: string[];
}

export interface SimilarCase extends CaseSummary {
  score: number;
  shared: { id: string; ours: string; exact: boolean; name: string; how: string }[];
}

export interface CaseRow extends CaseSummary {
  description: string;
  techniques: number;
  software: number;
  tactics: string[];
  seen_here: number;
}

export interface AttackAbout {
  version: string;
  source: string;
  notice: string;
  cases: number;
  groups: number;
  software: number;
  reports: number;
  techniques: number;
}

export interface CaseDetail extends CaseSummary {
  aliases: string[];
  description: string;
  url: string;
  software: string[];
  tactics: string[];
  references: { name: string; url: string }[];
  techniques: { id: string; name: string; tactics: string[]; how: string; seen_here: boolean }[];
  notice: string;
}

export interface TechniqueDetail {
  id: string;
  name: string;
  tactics: string[];
  platforms: string[];
  description: string;
  url: string;
  moved_from: string | null;
  mitigations: { id: string; name: string; url: string }[];
  parent: { id: string; name: string } | null;
  subtechniques: { id: string; name: string }[];
  cases: (CaseSummary & { how: string })[];
  related_cases: CaseSummary[];
  groups: { id: string; name: string }[];
  here: { incidents: number; active: number };
  notice: string;
}

export interface Address {
  ip: string;
  events: number;
  failures: number;
  successes: number;
  accounts: number;
  hosts: string[];
  first_seen: string | null;
  last_seen: string | null;
  incidents: number;
}

export interface AddressDetail extends Omit<Address, "incidents"> {
  account_names: { username: string; attempts: number; successes: number }[];
  days: { day: string; total: number; failures: number }[];
  incidents: Pick<Incident, "id" | "title" | "severity" | "score" | "status" | "background" | "first_seen" | "last_seen">[];
  recent: {
    id: number; device_id: string; timestamp: string | null; event_type: string; severity: Severity;
    username: string | null; outcome: string | null; summary: string | null; raw_log: string | null;
  }[];
}

export interface ImportRow {
  source: string;
  reports: number;
  imported_at: string | null;
  incidents: number;
  events: number;
  first_seen: string | null;
  last_seen: string | null;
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
  kind: "incident" | "device" | "alert" | "address" | "case" | "group";
  id: string;
  title: string | null;
  hint: string | null;
}

export interface SystemState {
  database: { up: boolean };
  // how much each log brings in, from the newest report
  logs: { at: string; items: { path: string; lines: number; events: number; events_per_day: number }[] } | null;
  // refused: why a service that is up does not answer the dashboard
  engine: { up: boolean; ms: number | null; version: string | null; stream: { running: boolean } | null; refused: string | null };
  ai: {
    up: boolean;
    ms: number | null;
    version: string | null;
    refused: string | null;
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
  background_incidents: number;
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
  source: string | null;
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

export type Verdict = "attack" | "false_alarm" | "expected";

export interface Step {
  id: number;
  position: number;
  title: string;
  why: string | null;
  added_by: string | null;
  done_by: string | null;
  done_at: string | null;
}

export interface Lead {
  id: string;
  name: string;
  stage: string;
  by: string[];
  how: string;
  detectable: boolean;
  seen_nearby: boolean;
}

export interface GroupMatch {
  id: string;
  name: string;
  aliases: string[];
  score: number;
  shared: { id: string; name: string; exact: boolean }[];
}

export interface Investigation {
  incident_id: number;
  status: IncidentStatus;
  assignee: string | null;
  started: string | null;
  verdict: Verdict | null;
  checked: { addresses: number; of_addresses: number; accounts: number; hours_after: number };
  suggestion: { verdict: Verdict | "unclear"; reasons: string[]; advice: string };
  got_in: { ip: string; username: string; host: string; times: number; first: string; last: string; before: number; later: number; first_ever: string }[];
  usual_places: { username: string; places: { ip: string; times: number; last: string }[] }[];
  afterwards: {
    events: { id: number; device_id: string; timestamp: string; event_type: string; username: string | null; source_ip: string | null; severity: Severity; summary: string | null }[];
    kinds: { kind: string; events: number }[];
    hosts: { host: string; events: number }[];
  };
  linked: (Pick<Incident, "id" | "title" | "severity" | "score" | "status" | "background" | "first_seen" | "last_seen"> & {
    same_address: boolean; same_account: boolean; same_host: boolean;
  })[];
  leads: Lead[];
  groups: GroupMatch[];
  cases: { id: string; name: string; score: number }[];
  steps: Step[];
}

export interface Named {
  id: string;
  name: string;
  kind: "group" | "software" | "case";
}

export interface PublishedReport {
  key: string;
  title: string;
  by: string;
  year: number | null;
  date: string | null;
  url: string;
  site: string;
}

export interface GroupRow {
  id: string;
  name: string;
  aliases: string[];
  description: string;
  techniques: number;
  software: number;
  reports: number;
  tactics: string[];
  seen_here: number;
}

export interface GroupDetail {
  id: string;
  name: string;
  aliases: string[];
  description: string;
  url: string;
  tactics: string[];
  techniques: { id: string; name: string; how: string; tactics: string[]; seen_here: boolean; detectable: boolean }[];
  software: Named[];
  cases: Named[];
  references: PublishedReport[];
  notice: string;
}

export interface SoftwareDetail {
  id: string;
  name: string;
  type: "malware" | "tool";
  aliases: string[];
  platforms: string[];
  description: string;
  url: string;
  techniques: { id: string; name: string; tactics: string[]; seen_here: boolean }[];
  groups: Named[];
  references: PublishedReport[];
  notice: string;
}

export interface LibraryPage {
  about: AttackAbout;
  total: number;
  limit: number;
  offset: number;
  years: { year: number; reports: number }[];
  items: (PublishedReport & { about: Named[] })[];
}
