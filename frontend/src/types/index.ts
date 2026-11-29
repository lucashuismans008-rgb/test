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
  status: "Online" | "Offline" | "Warning" | "Critical";
  defender_status: string;
  firewall_status: string;
  process_count: number;
  agent_version: string;
  risk_score?: number;
  isolation_status?: boolean;
  defender_health?: Record<string, unknown>;
  firewall_profile_details?: Record<string, string>;
  protection_status?: Record<string, unknown>;
  blocked_ips?: string[];
  last_seen: string;
}

export interface EDRDetection {
  id: number;
  endpoint_id: number;
  organization_id: number;
  detection_type: string;
  severity: "Critical" | "High" | "Medium" | "Low" | "Informational";
  confidence: number;
  title: string;
  description: string;
  evidence: Record<string, unknown>;
  process_name?: string;
  process_pid?: number;
  process_path?: string;
  process_cmdline?: string;
  process_sha256?: string;
  response_action_taken: string;
  status: string;
  detected_at: string;
}

export interface NetworkConnection {
  id: number;
  endpoint_id: number;
  protocol: string;
  local_ip?: string;
  local_port?: number;
  remote_ip: string;
  remote_port?: number;
  process_pid?: number;
  process_name?: string;
  state: string;
  reputation: string;
  risk_score: number;
  is_blocked: boolean;
  last_seen: string;
}

export interface QuarantinedFile {
  id: number;
  endpoint_id: number;
  file_name: string;
  original_path: string;
  quarantine_path: string;
  sha256: string;
  file_size: number;
  detection_reason: string;
  status: "QUARANTINED" | "RESTORED" | "DELETED";
  quarantined_at: string;
  resolved_at?: string;
  resolved_by?: string;
}

export interface FIMBaseline {
  id: number;
  endpoint_id: number;
  file_path: string;
  baseline_sha256: string;
  current_sha256?: string;
  status: string;
  risk_level: string;
  last_scanned: string;
  approved_by?: string;
}

export interface EDRSecurityPolicy {
  id: number;
  organization_id: number;
  endpoint_id?: number;
  real_time_monitoring: boolean;
  ransomware_shield: boolean;
  process_protection: boolean;
  network_protection: boolean;
  usb_protection_mode: "ALLOW_ALL" | "BLOCK_ALL" | "ALLOW_AUTHORIZED_ONLY";
  fim_enabled: boolean;
  auto_isolation_threshold: "CRITICAL" | "HIGH" | "MANUAL_ONLY";
  scan_interval_seconds: number;
  updated_at: string;
}

export interface EndpointProtectionShields {
  real_time_monitoring: boolean;
  ransomware_shield: boolean;
  process_protection: boolean;
  network_protection: boolean;
  usb_protection: boolean;
  file_integrity: boolean;
  windows_defender: boolean;
  windows_firewall: boolean;
  self_protection: boolean;
}

export interface EndpointProtectionStatus {
  endpoint_id: number;
  hostname: string;
  status: string;
  isolation_status: boolean;
  risk_score: number;
  last_seen: string;
  shields: EndpointProtectionShields;
  engine_details: {
    agent_version: string;
    offline_buffer_count: number;
    active_honeypots: number;
    blocked_ip_count: number;
  };
}

export interface ThreatIntelResult {
  query_type: string;
  value: string;
  reputation: string;
  score: number;
  details: Record<string, unknown>;
  sources: string[];
}

export interface EndpointProcess {
  id: number;
  endpoint_id: number;
  pid: number;
  ppid?: number;
  parent_name?: string;
  name: string;
  path?: string;
  cmdline?: string;
  sha256?: string;
  signature_status?: string;
  username?: string;
  cpu_percent: number;
  memory_mb: number;
  is_suspicious: boolean;
  anomaly_type?: string;
  flags?: string;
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


// ============================================================
// EDR Advanced 8-Module Types
// ============================================================

export interface TerminalLog {
  id: number;
  endpoint_id: number;
  user_email: string;
  command: string;
  output: string;
  status: string;
  executed_at: string;
}

export interface YaraScanRecord {
  id: number;
  endpoint_id: number;
  target_path: string;
  rule_name: string;
  matches_count: number;
  findings: Array<Record<string, any>>;
  status: string;
  scanned_at: string;
}

export interface MitreHeatmapData {
  total_detections: number;
  total_hits: number;
  period_days: number;
  tactics: Array<{
    tactic_id: string;
    tactic_name: string;
    techniques: Array<{
      technique_id: string;
      technique_name: string;
      hit_count: number;
      severity: string;
    }>;
    total_hits: number;
  }>;
  top_techniques: Array<Record<string, any>>;
}

export interface SysmonEvent {
  id: number;
  endpoint_id: number;
  event_id: number;
  event_type: string;
  description: string;
  process_name: string;
  process_path: string;
  mitre_tactic: string;
  mitre_technique: string;
  severity: string;
  timestamp: string;
  event_data: Record<string, any>;
}

export interface MemoryFinding {
  id: number;
  endpoint_id: number;
  pid: number | null;
  process_name: string;
  detection_type: string;
  confidence: number;
  severity: string;
  evidence: Record<string, any>;
  detected_at: string;
}

export interface InstalledSoftware {
  id: number;
  endpoint_id: number;
  display_name: string;
  version: string;
  publisher: string;
  install_location: string;
  cve_count: number;
  cve_matches: Array<Record<string, any>>;
  risk_level: string;
  last_audited: string;
}

export interface PlaybookRule {
  id: number;
  organization_id: number;
  name: string;
  description: string;
  trigger_type: string;
  condition_config: Record<string, any>;
  action_type: string;
  is_active: boolean;
  execution_count: number;
  last_triggered_at: string | null;
  created_at: string;
}

export interface AntivirusEngineStatus {
  engine_version: string;
  definitions_version: string;
  definitions_count: number;
  real_time_protection: boolean;
  ransomware_shield: boolean;
  cloud_reputation: boolean;
  behavioral_analysis: boolean;
  tamper_protection: boolean;
  cooperative_defender_mode: boolean;
  last_scan_time?: string;
  active_threats_count: number;
  quarantined_count: number;
  engine_status: "ACTIVE" | "SCANNING" | "DEGRADED" | "STOPPED";
}

export interface AntivirusScanFinding {
  path: string;
  threat_name: string;
  severity: "Critical" | "High" | "Medium" | "Low";
  action_taken: string;
  hash?: string;
  timestamp: string;
}

export interface AntivirusScanResult {
  scan_id: string;
  scan_type: "quick" | "full" | "custom";
  status: "Completed" | "Scanning" | "Aborted";
  files_scanned: number;
  threats_detected: number;
  duration_seconds: number;
  start_time: string;
  end_time?: string;
  findings: AntivirusScanFinding[];
}

export interface AntivirusQuarantineItem {
  id: number;
  file_path: string;
  threat_name: string;
  hash: string;
  quarantined_at: string;
  encrypted_size: number;
  status: "quarantined" | "restored" | "deleted";
}

export interface HoneypotCanaryStatus {
  canary_files_deployed: number;
  tampered_canaries: number;
  health: "HEALTHY" | "TRIGGERED" | "UNKNOWN";
  canary_locations: string[];
}
