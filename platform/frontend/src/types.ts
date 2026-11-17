// Ответы API ядра. Пока описаны вручную; позже их будет генерировать OpenAPI.
export type Role = 'admin' | 'investigator' | 'user';
export type IndicatorType = 'phone' | 'domain' | 'url' | 'email' | 'other';
export type IncidentStatus = 'open' | 'closed';
export type RequestStatus = 'pending' | 'accepted' | 'rejected';
export type ServiceStatus = 'up' | 'down' | 'unknown';

export interface User { id: number; username: string; email: string | null; role: Role; created_at?: string }
export interface IncidentRow {
  id: number; title: string; status: IncidentStatus; created_at: string; created_by: string;
  indicator_count: number; match_count: number;
}
export interface Incident {
  id: number; title: string; description: string; status: IncidentStatus;
  created_at: string; created_by: string; request_id: number | null;
}
export interface Indicator { id: number; type: IndicatorType; value: string; sha256: string }
export interface IndicatorInput { type: IndicatorType; value: string }
export interface Shared { type: IndicatorType; value: string; matched?: string; reason: string }
export interface Match { incident_id: number; title: string; confidence: number; shared: Shared[] }
export interface IncidentDetail {
  incident: Incident; indicators: Indicator[]; matches: Match[]; matches_source: 'search-service' | 'core';
  network: { id: number; incidents: number } | null;
}
export interface CaseInput { title: string; description: string; indicators: IndicatorInput[] }
export interface RequestRow {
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
  services_up: number; services: number; pending_requests: number;
  by_type: TypeCount[]; top_indicators: TopIndicator[];
}
export interface SearchResult {
  incidents: { id: number; title: string; status: IncidentStatus }[];
  indicators: { type: IndicatorType; value: string; incidents: number }[];
}
export interface IndicatorPage {
  indicator: { type: IndicatorType; value: string; sha256: string };
  incidents: { id: number; title: string; status: IncidentStatus; created_at: string }[];
  related: { type: IndicatorType; value: string; incidents: number }[];
}
export interface GraphNode {
  id: string; kind: 'incident' | 'indicator'; label: string;
  ref?: number; status?: IncidentStatus; type?: IndicatorType; degree?: number;
  /** Номер сети, в которую входит инцидент. */
  network?: number | null;
}
export interface GraphEdge { source: string; target: string }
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
}
export interface PathResult { path: GraphNode[] | null; source: AnalysisSource }
