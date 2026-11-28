from pydantic import BaseModel, EmailStr, Field, ConfigDict
from typing import Optional, List, Dict, Any
from datetime import datetime
from app.models.entities import UserRole, SeverityLevel, VulnStatus, IncidentStatus, EndpointStatus

class Token(BaseModel):
    access_token: str
    token_type: str
    user: Dict[str, Any]

class TokenData(BaseModel):
    user_id: Optional[int] = None
    email: Optional[str] = None
    role: Optional[str] = None
    org_id: Optional[int] = None

class UserLogin(BaseModel):
    email: EmailStr
    password: str
    totp_code: Optional[str] = None

class TotpVerifyRequest(BaseModel):
    code: str

class UserRegister(BaseModel):
    email: EmailStr
    password: str
    full_name: str
    organization_name: str
    role: Optional[UserRole] = UserRole.OWNER

class UserResponse(BaseModel):
    id: int
    email: str
    full_name: str
    role: UserRole
    organization_id: int
    organization_name: Optional[str] = None
    totp_enabled: bool
    is_active: bool
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)

class AssetCreate(BaseModel):
    name: str
    type: str
    target: str
    scope_confirmed: bool = True
    authorized_by: Optional[str] = None

class AssetResponse(BaseModel):
    id: int
    name: str
    type: str
    target: str
    scope_confirmed: bool
    authorized_by: Optional[str]
    risk_score: float
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)

class ScanRequest(BaseModel):
    asset_id: Optional[int] = None
    target: str
    scan_type: str = "website"  # website, ssl, dns, ip
    authorization_confirmed: bool = True

class ScanFindingResponse(BaseModel):
    id: int
    title: str
    severity: SeverityLevel
    affected_item: str
    evidence: Optional[str]
    explanation: Optional[str]
    risk: Optional[str]
    remediation: Optional[str]
    detected_at: datetime

    model_config = ConfigDict(from_attributes=True)

class ScanResponse(BaseModel):
    id: int
    asset_id: Optional[int]
    scan_type: str
    target: str
    status: str
    score: float
    summary: Optional[str]
    findings: List[ScanFindingResponse] = []
    started_at: datetime
    completed_at: Optional[datetime]

    model_config = ConfigDict(from_attributes=True)

class VulnerabilityCreate(BaseModel):
    asset_id: Optional[int] = None
    cve_id: Optional[str] = None
    title: str
    description: str
    cvss_score: float = 0.0
    severity: SeverityLevel
    affected_software: Optional[str] = None
    remediation: Optional[str] = None
    assigned_to: Optional[str] = None
    due_date: Optional[datetime] = None

class VulnerabilityUpdate(BaseModel):
    title: Optional[str] = None
    description: Optional[str] = None
    cvss_score: Optional[float] = None
    severity: Optional[SeverityLevel] = None
    status: Optional[VulnStatus] = None
    assigned_to: Optional[str] = None
    remediation: Optional[str] = None

class ThreatIndicatorCreate(BaseModel):
    indicator_type: str
    value: str
    threat_type: str
    confidence: int = 80
    source: str = "Analyst Submission"
    severity: SeverityLevel = SeverityLevel.HIGH
    notes: Optional[str] = None

class PhishingRequest(BaseModel):
    target_type: str = "url"  # url, email, domain
    content: str

class IncidentCreate(BaseModel):
    title: str
    description: str
    severity: SeverityLevel = SeverityLevel.MEDIUM
    detection_source: str = "Analyst Submission"
    affected_assets: Optional[List[str]] = []
    assigned_to: Optional[str] = None
    evidence: Optional[str] = None

class IncidentUpdate(BaseModel):
    title: Optional[str] = None
    description: Optional[str] = None
    severity: Optional[SeverityLevel] = None
    status: Optional[IncidentStatus] = None
    assigned_to: Optional[str] = None
    resolution_summary: Optional[str] = None
    timeline_action: Optional[str] = None
    timeline_notes: Optional[str] = None

class AIAssistantRequest(BaseModel):
    prompt: str
    context_type: Optional[str] = None  # incident, scan, vuln, log, general
    context_id: Optional[int] = None
    require_approval: bool = False

class AIAssistantResponse(BaseModel):
    response: str
    evidence_references: List[str] = []
    recommended_actions: List[Dict[str, Any]] = []
    requires_human_approval: bool = False
    provider: Optional[str] = "heuristic"


# ─────────────────────────── WINDOWS EDR SCHEMAS ───────────────────────────

class QuarantinedFileResponse(BaseModel):
    id: int
    endpoint_id: int
    organization_id: int
    file_name: str
    original_path: str
    quarantine_path: str
    sha256: str
    file_size: int
    detection_reason: str
    status: str
    quarantined_at: datetime
    resolved_at: Optional[datetime] = None
    resolved_by: Optional[str] = None

    model_config = ConfigDict(from_attributes=True)


class QuarantineActionRequest(BaseModel):
    reason: Optional[str] = "SOC Analyst action"


class NetworkConnectionResponse(BaseModel):
    id: int
    endpoint_id: int
    organization_id: int
    protocol: str
    local_ip: Optional[str] = None
    local_port: Optional[int] = None
    remote_ip: str
    remote_port: Optional[int] = None
    process_pid: Optional[int] = None
    process_name: Optional[str] = None
    state: str
    reputation: str
    risk_score: float
    is_blocked: bool
    last_seen: datetime

    model_config = ConfigDict(from_attributes=True)


class NetworkBlockRequest(BaseModel):
    remote_ip: str
    direction: Optional[str] = "outbound"
    reason: Optional[str] = "EDR Autonomous Defense / Analyst Block"


class EDRDetectionResponse(BaseModel):
    id: int
    endpoint_id: int
    organization_id: int
    detection_type: str
    severity: SeverityLevel
    confidence: int
    title: str
    description: str
    evidence: Dict[str, Any] = {}
    process_name: Optional[str] = None
    process_pid: Optional[int] = None
    process_path: Optional[str] = None
    process_cmdline: Optional[str] = None
    process_sha256: Optional[str] = None
    response_action_taken: str
    status: str
    detected_at: datetime

    model_config = ConfigDict(from_attributes=True)


class EDRDetectionResolveRequest(BaseModel):
    resolution_status: str = "RESOLVED"  # RESOLVED, FALSE_POSITIVE, SUPPRESSED
    notes: Optional[str] = "Resolved by SOC Analyst"


class EDRSecurityPolicyResponse(BaseModel):
    id: int
    organization_id: int
    endpoint_id: Optional[int] = None
    real_time_monitoring: bool
    ransomware_shield: bool
    process_protection: bool
    network_protection: bool
    usb_protection_mode: str
    fim_enabled: bool
    auto_isolation_threshold: str
    scan_interval_seconds: int
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class EDRSecurityPolicyUpdate(BaseModel):
    real_time_monitoring: Optional[bool] = None
    ransomware_shield: Optional[bool] = None
    process_protection: Optional[bool] = None
    network_protection: Optional[bool] = None
    usb_protection_mode: Optional[str] = None
    fim_enabled: Optional[bool] = None
    auto_isolation_threshold: Optional[str] = None
    scan_interval_seconds: Optional[int] = None


class FIMBaselineResponse(BaseModel):
    id: int
    endpoint_id: int
    organization_id: int
    file_path: str
    baseline_sha256: str
    current_sha256: Optional[str] = None
    status: str
    risk_level: SeverityLevel
    last_scanned: datetime
    approved_by: Optional[str] = None

    model_config = ConfigDict(from_attributes=True)


class FIMApproveRequest(BaseModel):
    baseline_id: int
    approved_by: Optional[str] = "SOC Admin"


class ProcessTerminateRequest(BaseModel):
    pid: int
    process_name: Optional[str] = None
    reason: Optional[str] = "EDR Behavioral Violation Termination"


class ThreatIntelLookupRequest(BaseModel):
    query_type: str  # sha256, ip, domain
    value: str


class ThreatIntelLookupResponse(BaseModel):
    query_type: str
    value: str
    reputation: str  # CLEAN, SUSPICIOUS, MALICIOUS, UNKNOWN
    score: int  # 0 to 100
    details: Dict[str, Any] = {}
    sources: List[str] = []



# ==============================================================================
# EDR ADVANCED SCHEMAS — 8 Module Extension
# ==============================================================================

class TerminalCommandRequest(BaseModel):
    command: str
    shell: str = "powershell"
    timeout_seconds: int = 30


class TerminalCommandResponse(BaseModel):
    log_id: int
    status: str
    output: str
    executed_at: datetime


class TerminalLogResponse(BaseModel):
    id: int
    endpoint_id: int
    user_email: str
    command: str
    output: str
    status: str
    executed_at: datetime

    model_config = ConfigDict(from_attributes=True)


class YaraScanRequest(BaseModel):
    target_path: str
    rule_name: str
    rule_content: Optional[str] = None


class YaraScanResponse(BaseModel):
    id: int
    endpoint_id: int
    target_path: str
    rule_name: str
    matches_count: int
    findings: List[Dict[str, Any]] = []
    status: str
    scanned_at: datetime

    model_config = ConfigDict(from_attributes=True)


class MitreTechniqueHit(BaseModel):
    technique_id: str
    technique_name: str
    hit_count: int
    severity: str


class MitreTacticCell(BaseModel):
    tactic_id: str
    tactic_name: str
    techniques: List[MitreTechniqueHit]
    total_hits: int


class MitreHeatmapResponse(BaseModel):
    total_detections: int
    total_hits: int
    period_days: int
    tactics: List[Dict[str, Any]]
    top_techniques: List[Dict[str, Any]]


class SysmonEventResponse(BaseModel):
    id: int
    endpoint_id: int
    event_id: int
    event_type: str
    description: str
    process_name: str
    process_path: str
    mitre_tactic: str
    mitre_technique: str
    severity: str
    timestamp: datetime
    event_data: Dict[str, Any] = {}

    model_config = ConfigDict(from_attributes=True)


class MemoryFindingResponse(BaseModel):
    id: int
    endpoint_id: int
    pid: Optional[int] = None
    process_name: str
    detection_type: str
    confidence: int
    severity: str
    evidence: Dict[str, Any] = {}
    detected_at: datetime

    model_config = ConfigDict(from_attributes=True)


class DefenderActionRequest(BaseModel):
    action: str  # QUICK_SCAN, FULL_SCAN, UPDATE_DEFINITIONS, GET_STATUS


class InstalledSoftwareResponse(BaseModel):
    id: int
    endpoint_id: int
    display_name: str
    version: str
    publisher: str
    install_location: str
    cve_count: int
    cve_matches: List[Dict[str, Any]] = []
    risk_level: str
    last_audited: datetime

    model_config = ConfigDict(from_attributes=True)


class EDRPlaybookRuleCreate(BaseModel):
    name: str
    description: Optional[str] = None
    trigger_type: str  # RANSOMWARE_BURST, UNVERIFIED_TEMP_EXEC, MALICIOUS_IP_OUTBOUND, UNAUTHORIZED_USB, FIM_TAMPERING
    condition_config: Dict[str, Any] = {}
    action_type: str  # ISOLATE_HOST, TERMINATE_PROCESS, QUARANTINE_FILE, BLOCK_IP, NOTIFY_SOC


class EDRPlaybookRuleUpdate(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    trigger_type: Optional[str] = None
    condition_config: Optional[Dict[str, Any]] = None
    action_type: Optional[str] = None
    is_active: Optional[bool] = None


class EDRPlaybookRuleResponse(BaseModel):
    id: int
    organization_id: int
    name: str
    description: str
    trigger_type: str
    condition_config: Dict[str, Any]
    action_type: str
    is_active: bool
    execution_count: int
    last_triggered_at: Optional[datetime] = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)
