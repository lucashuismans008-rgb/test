export type UserRole = "Owner" | "Administrator" | "Security Analyst" | "Read-only Viewer";

export interface User {
  id: number;
  email: string;
  full_name: string;
  role: UserRole;
  organization_id: number;
  organization_name?: string;
  totp_enabled: boolean;
}

export interface DashboardStats {
  overall_security_score: number;
  active_incidents_count: number;
  critical_vulnerabilities_count: number;
  high_vulnerabilities_count: number;
  monitored_assets_count: number;
  monitored_endpoints_count: number;
  online_endpoints_count: number;
  threat_indicators_count: number;
  recent_scans_average_score: number;
  recent_incidents: Array<{
    id: number;
    code: string;
    title: string;
    severity: string;
    status: string;
    created_at: string;
  }>;
  system_health: {
    database: string;
    scanner_engine: string;
    threat_feeds: string;
    endpoint_service: string;
  };
}

export interface ScanFinding {
  title: string;
  severity: "Critical" | "High" | "Medium" | "Low" | "Informational";
  affected_item: string;
  evidence?: string;
  explanation?: string;
  risk?: string;
  remediation?: string;
}

export interface ScanResult {
  scan_id?: number;
  target: string;
  score: number;
  resolved_ip?: string;
  tls_info?: any;
  findings: ScanFinding[];
}

export interface Vulnerability {
  id: number;
  cve_id?: string;
  title: string;
  description: string;
  cvss_score: number;
  severity: "Critical" | "High" | "Medium" | "Low" | "Informational";
  affected_software?: string;
  remediation?: string;
  status: "New" | "Confirmed" | "In progress" | "Fixed" | "Accepted risk" | "False positive";
  assigned_to?: string;
  created_at: string;
}

export interface ThreatIndicator {
  id: number;
  indicator_type: string;
  value: string;
  threat_type: string;
  confidence: number;
  source: string;
  severity: "Critical" | "High" | "Medium" | "Low" | "Informational";
  first_seen: string;
  notes?: string;
}

export interface MalwareReport {
  sample_id?: number;
  filename: string;
  file_size: number;
  sha256: string;
  sha1: string;
  md5: string;
  mime_type: string;
  file_kind: string;
  entropy: number;
  risk_score: number;
  severity: string;
  characteristics: {
    indicators: string[];
    is_executable: boolean;
    is_packed: boolean;
  };
  yara_matches: string[];
  summary: string;
}

export interface Endpoint {
  id: number;
  hostname: string;
  os_name: string;
  os_version?: string;
  ip_address?: string;
  mac_address?: string;
  status: "Online" | "Offline" | "Warning";
  defender_status: string;
  firewall_status: string;
  process_count: number;
  agent_version: string;
  risk_score?: number;
  isolation_status?: boolean;
  defender_health?: Record<string, unknown>;
  firewall_profile_details?: Record<string, string>;
  last_seen: string;
}

export interface Incident {
  id: number;
  incident_code: string;
  title: string;
  description: string;
  severity: "Critical" | "High" | "Medium" | "Low" | "Informational";
  status: "Open" | "Investigating" | "Contained" | "Resolved" | "Closed";
  detection_source: string;
  affected_assets?: string[];
  evidence?: string;
  assigned_to?: string;
  created_at: string;
  resolution_summary?: string;
}
