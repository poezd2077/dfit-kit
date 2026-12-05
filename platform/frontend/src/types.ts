// Ответы API ядра. Пока описаны вручную; позже их будет генерировать OpenAPI.
export type Role = 'admin' | 'investigator' | 'user';
export type IndicatorType = 'phone' | 'domain' | 'url' | 'email' | 'username' | 'name' | 'card' | 'iban' | 'bitcoin' | 'ethereum' | 'tron' | 'other';
export type IncidentStatus = 'open' | 'closed';
export type RequestStatus = 'pending' | 'accepted' | 'rejected';
export type ServiceStatus = 'up' | 'down' | 'unknown';

export interface CustomRole { id:number; name:string; base_role:'user' | 'investigator'; permissions:string[]; revision:number; members:number }
export type RecordScope = 'own'|'assigned'|'department'|'all';
export interface User { incident_scope?:RecordScope; request_scope?:RecordScope; department_id?:number|null; custom_role?: {id:number; name:string; revision:number} | null; permissions?: string[]; permissions_revision?: number; id: number; username: string; email: string | null; role: Role; created_at?: string; totp_enabled?: boolean; must_enroll_2fa?: boolean }
export interface SessionRow { id: string; current: boolean; created_at: string; last_seen: string; user_agent: string; address: string }
export type Priority = 'low' | 'normal' | 'high' | 'critical';
export interface IncidentRow {
  id: number; title: string; status: IncidentStatus; created_at: string; created_by: string;
  indicator_count: number; match_count: number;
  priority: Priority; assignee: string | null; due_date: string | null; tags: string[]; merged_into: number | null;
}
export interface Incident { assignee_id?:number|null;department_id?:number|null;
  id: number; title: string; description: string; status: IncidentStatus;
  created_at: string; created_by: string; request_id: number | null;
  priority: Priority; assignee: { id: number; username: string } | null;
  due_date: string | null; tags: string[]; merged_into: number | null;
}
export interface TimelineEvent { id: number; kind: string; body: string; created_at: string; user: string | null }
export interface StaffUser { id: number; username: string; role: Role }
export interface Notice { id: number; text: string; incident_id: number | null; read: boolean; created_at: string }
export interface Notices { unread: number; items: Notice[] }
export interface ImportResult { created: number; ids: number[]; errors: { line: number; message: string }[] }
export interface Indicator { id: number; type: IndicatorType; value: string; sha256: string }
export interface IndicatorInput { type: IndicatorType; value: string }
export interface Shared { type: IndicatorType; value: string; matched?: string; reason: string }
export interface Match { incident_id: number; title: string; confidence: number; shared: Shared[] }
export interface IncidentDetail {
  incident: Incident; indicators: Indicator[]; matches: Match[]; matches_source: 'search-service' | 'core';
  network: { id: number; incidents: number } | null;
  timeline: TimelineEvent[];
  threat: Threat | null;
  /** Вид для обычного пользователя: значения скрыты, подробностей связей нет. */
  restricted?: boolean;
  match_count?: number;
}
export interface AuditCheck { records: number; intact: boolean; first_broken: number | null }
export interface Threat { score: number; level: 'low' | 'medium' | 'high'; reasons: { points: number; text: string }[] }
export interface Extracted { available: boolean; indicators: (IndicatorInput & { what?: string })[]; markers: string[] }
export interface Enrichment {
  domain: string; addresses: string[]; registered: string | null; expires: string | null; age_days: number | null;
  registrar: string | null; nameservers: string[]; status: string[]; notes: string[];
  fetched_at: string; fetched_by: string | null;
}
export interface CaseInput { title: string; description: string; indicators: IndicatorInput[] }
export interface RequestRow { department_id?:number|null; assignee_id?:number|null; assignee?:string|null; restricted?:boolean;
  id: number; title: string; description: string; indicators: IndicatorInput[]; status: RequestStatus;
  created_at: string; author: string; reviewer: string | null; reviewed_at: string | null;
  incident_id: number | null; comment: string;
}
export interface Service { id: number; name: string; url: string; api_version: string; status: ServiceStatus; registered_at: string }
export interface AuditEntry { id: number; created_at: string; user: string; action: string; details: string }
export interface TypeCount { type: IndicatorType; count: number }
export interface TopIndicator { type: IndicatorType; value: string; incidents: number }
export interface Stats {
  incidents: number; open: number; indicators: number; links: number;
  services_up: number; services: number; pending_requests: number; new_findings?: number;
  by_type: TypeCount[]; top_indicators: TopIndicator[];
}
export interface SearchResult {
  incidents: { id: number; title: string; status: IncidentStatus }[];
  indicators: { type: IndicatorType; value: string; incidents: number }[];
}
export interface IndicatorPage {
  indicator: { type: IndicatorType; value: string; sha256: string; host: string | null };
  enrichment: Enrichment | null;
  osint?: PhoneOsint | null;
  sightings?: Sighting[];
  username_osint?: UsernameOsint | null;
  incidents: { id: number; title: string; status: IncidentStatus; created_at: string }[];
  related: { type: IndicatorType; value: string; incidents: number }[];
}
export interface GraphNode {
  created_at?: string;
  id: string; kind: 'incident' | 'indicator'; label: string;
  ref?: number; status?: IncidentStatus; type?: IndicatorType; degree?: number;
  /** Номер сети, в которую входит инцидент. */
  network?: number | null;
}
export interface GraphEdge { source: string; target: string; observed_at?: string; time_estimated?: boolean }
export interface GraphData { nodes: GraphNode[]; edges: GraphEdge[]; truncated?: boolean; networks_source?: AnalysisSource }

export type AnalysisSource = 'graph-service' | 'core';
export interface NetworkIndicator { type: IndicatorType; value: string; degree: number; betweenness: number; bridge: boolean }
export interface NetworkRow {
  id: number; title: string; incidents: number; open: number; indicators: number;
  key: NetworkIndicator | null; bridges: number;
}
export interface Bridge { type: IndicatorType; value: string; networks: number[]; degree: number }
export interface NetworkList { networks: NetworkRow[]; bridges: Bridge[]; source: AnalysisSource; singles: number }
export interface NetworkDetail {
  network: { id: number; title: string; incidents: number; open: number };
  incidents: { id: number; title: string; status: IncidentStatus; created_at: string }[];
  indicators: NetworkIndicator[];
  graph: GraphData;
  source: AnalysisSource;
  summary: string | null;
}
export interface PathResult { path: GraphNode[] | null; source: AnalysisSource }

export interface OsintFinding {
  module: string; attribute: string; value: unknown; confidence?: string;
  source?: string | null; url?: string | null; evidence?: string | null; observed_at?: string | null;
}
export interface OsintRun {
  coverage?: OsintFinding[];
  findings: OsintFinding[]; limitations: string[]; errors: string[];
  ran: string[]; skipped: { module: string; reason: string }[]; hidden_ephemeral: number;
}
export interface PhoneOsint {
  offline: OsintRun | null; offline_at: string | null;
  mentions: OsintRun | null; mentions_at: string | null; mentions_by: string | null;
  mentions_pending?: boolean; mentions_error?: string | null;
}
export interface OsintSettings {
  mentions_enabled: boolean; daily_limit: number; min_incidents: number;
  service_up: boolean; mentions_available: boolean; mentions_reason: string | null;
  phones: number; offline_checked: number; mentions_checked: number; mentions_today: number; candidates: number;
}

export type FindingStatus = 'new' | 'accepted' | 'rejected';
export interface Finding {
  id: number; source: string; type: IndicatorType; value: string; matched: string | null; context: string;
  url: string | null; first_seen: string; last_seen: string; seen: number; status: FindingStatus;
  incident_id: number | null; reviewer: string | null; comment: string; known: boolean;
}
export interface FindingList {
  findings: Finding[]; total: number; counts: Partial<Record<FindingStatus, number>>;
  sources: { source: string; count: number }[];
}
export interface Sighting { id: number; source: string; context: string; url: string | null; status: FindingStatus; last_seen: string; seen: number }
export interface CollectorConfig {
  feeds_enabled: boolean; ct_enabled: boolean; dnstwist_enabled: boolean; telegram_enabled: boolean;
  brands: string[]; keywords: string[]; channels: string[];
}
export interface CollectorSourceState {
  last_run: string | null; last_ok: string | null; sent: number; error: string | null; running: boolean;
  found?: number; kept?: number; checked?: number;
}
export interface CollectorSettings {
  config: CollectorConfig; service_up: boolean;
  health: { sources: Record<'feeds' | 'ct' | 'dnstwist' | 'telegram', CollectorSourceState>; certstream: boolean; urlhaus: boolean; phishtank: boolean } | null;
}

export interface UsernameProfile { site: string; url: string; tags: string[]; check: string; similar: boolean }
export interface UsernameOsint {
  pending: boolean; error: string | null; checked_at: string | null; checked_by: string | null;
  result: { profiles: UsernameProfile[]; sites_checked: number; limitations: string[]; findings?: OsintFinding[]; extra_errors?: string[] } | null;
}
