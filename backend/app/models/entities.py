import enum
from datetime import datetime, timezone
from sqlalchemy import (
    Column, Integer, String, Boolean, DateTime, ForeignKey, 
    Text, Float, Enum, JSON
)
from sqlalchemy.orm import relationship
from app.core.database import Base

def utc_now():
    return datetime.now(timezone.utc).replace(tzinfo=None)

class UserRole(str, enum.Enum):
    OWNER = "Owner"
    ADMIN = "Administrator"
    ANALYST = "Security Analyst"
    DEVELOPER = "Developer"
    VIEWER = "Read-only Viewer"

class Organization(Base):
    __tablename__ = "organizations"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(255), nullable=False, unique=True)
    agent_registration_token = Column(String(128), default="cg-win-agent-token-alpha", unique=True, index=True)
    api_integrations = Column(JSON, default=dict)
    settings_config = Column(JSON, default=lambda: {"enforce_mfa": False, "strict_ssrf": True, "alert_email": ""})
    created_at = Column(DateTime, default=utc_now)

    users = relationship("User", back_populates="organization", cascade="all, delete-orphan")
    assets = relationship("Asset", back_populates="organization", cascade="all, delete-orphan")
    incidents = relationship("Incident", back_populates="organization", cascade="all, delete-orphan")

class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    email = Column(String(255), unique=True, index=True, nullable=False)
    hashed_password = Column(String(255), nullable=False)
    full_name = Column(String(255), nullable=False)
    role = Column(Enum(UserRole), default=UserRole.ANALYST, nullable=False)
    is_active = Column(Boolean, default=True)
    must_change_password = Column(Boolean, default=False)
    totp_secret = Column(String(64), nullable=True)
    totp_enabled = Column(Boolean, default=False)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=False)
    created_at = Column(DateTime, default=utc_now)

    organization = relationship("Organization", back_populates="users")

class AssetType(str, enum.Enum):
    WEBSITE = "website"
    IP = "ip"
    DOMAIN = "domain"
    ENDPOINT = "endpoint"
    NETWORK = "network"

class Asset(Base):
    __tablename__ = "assets"

    id = Column(Integer, primary_key=True, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    name = Column(String(255), nullable=False)
    type = Column(Enum(AssetType), nullable=False)
    target = Column(String(512), nullable=False)
    scope_confirmed = Column(Boolean, default=True)
    authorized_by = Column(String(255), nullable=True)
    risk_score = Column(Float, default=0.0)
    criticality = Column(String(32), default="Medium")
    exposure_score = Column(Float, default=0.0)
    discovered_services = Column(JSON, default=list)
    certificate_info = Column(JSON, default=dict)
    last_scanned = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=utc_now)
    updated_at = Column(DateTime, default=utc_now, onupdate=utc_now)

    organization = relationship("Organization", back_populates="assets")
    scans = relationship("Scan", back_populates="asset", cascade="all, delete-orphan")
    vulnerabilities = relationship("Vulnerability", back_populates="asset", cascade="all, delete-orphan")
    change_logs = relationship("AssetChangeLog", back_populates="asset", cascade="all, delete-orphan")

class ScanStatus(str, enum.Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"

class ScanType(str, enum.Enum):
    WEBSITE = "website"
    SSL = "ssl"
    DNS = "dns"
    IP = "ip"

class Scan(Base):
    __tablename__ = "scans"

    id = Column(Integer, primary_key=True, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    asset_id = Column(Integer, ForeignKey("assets.id"), nullable=True, index=True)
    scan_type = Column(Enum(ScanType), nullable=False)
    target = Column(String(512), nullable=False)
    status = Column(Enum(ScanStatus), default=ScanStatus.PENDING)
    score = Column(Float, default=100.0)
    summary = Column(Text, nullable=True)
    raw_results = Column(JSON, nullable=True)
    started_at = Column(DateTime, default=utc_now)
    completed_at = Column(DateTime, nullable=True)

    asset = relationship("Asset", back_populates="scans")
    findings = relationship("ScanFinding", back_populates="scan", cascade="all, delete-orphan")

class SeverityLevel(str, enum.Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Informational"

class ScanFinding(Base):
    __tablename__ = "scan_findings"

    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("scans.id"), nullable=False, index=True)
    title = Column(String(255), nullable=False)
    severity = Column(Enum(SeverityLevel), nullable=False)
    affected_item = Column(String(512), nullable=False)
    evidence = Column(Text, nullable=True)
    explanation = Column(Text, nullable=True)
    risk = Column(Text, nullable=True)
    remediation = Column(Text, nullable=True)
    detected_at = Column(DateTime, default=utc_now)

    scan = relationship("Scan", back_populates="findings")

class VulnStatus(str, enum.Enum):
    NEW = "New"
    CONFIRMED = "Confirmed"
    IN_PROGRESS = "In progress"
    FIXED = "Fixed"
    ACCEPTED_RISK = "Accepted risk"
    FALSE_POSITIVE = "False positive"

class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    id = Column(Integer, primary_key=True, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    asset_id = Column(Integer, ForeignKey("assets.id"), nullable=True, index=True)
    cve_id = Column(String(64), nullable=True, index=True)
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=False)
    cvss_score = Column(Float, default=0.0)
    severity = Column(Enum(SeverityLevel), nullable=False)
    affected_software = Column(String(255), nullable=True)
    remediation = Column(Text, nullable=True)
    status = Column(Enum(VulnStatus), default=VulnStatus.NEW)
    assigned_to = Column(String(255), nullable=True)
    due_date = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=utc_now)
    updated_at = Column(DateTime, default=utc_now, onupdate=utc_now)

    asset = relationship("Asset", back_populates="vulnerabilities")

class ThreatIndicator(Base):
    __tablename__ = "threat_indicators"

    id = Column(Integer, primary_key=True, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    indicator_type = Column(String(32), nullable=False)  # ip, domain, hash, url
    value = Column(String(512), nullable=False, index=True)
    threat_type = Column(String(64), nullable=False)  # C2, Ransomware, Phishing, Scanner, Botnet
    confidence = Column(Integer, default=85)  # 0 - 100
    source = Column(String(128), default="Internal Feed")
    severity = Column(Enum(SeverityLevel), default=SeverityLevel.HIGH)
    first_seen = Column(DateTime, default=utc_now)
    last_seen = Column(DateTime, default=utc_now)
    expiration = Column(DateTime, nullable=True)
    notes = Column(Text, nullable=True)

class MalwareSample(Base):
    __tablename__ = "malware_samples"

    id = Column(Integer, primary_key=True, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    filename = Column(String(255), nullable=False)
    file_size = Column(Integer, nullable=False)
    sha256 = Column(String(64), nullable=False, index=True)
    sha1 = Column(String(40), nullable=False)
    md5 = Column(String(32), nullable=False)
    mime_type = Column(String(128), nullable=False)
    entropy = Column(Float, default=0.0)
    characteristics = Column(JSON, nullable=True)
    yara_matches = Column(JSON, nullable=True)
    risk_level = Column(Enum(SeverityLevel), default=SeverityLevel.LOW)
    status = Column(String(32), default="Analyzed")
    analysis_summary = Column(Text, nullable=True)
    created_at = Column(DateTime, default=utc_now)

class PhishingScan(Base):
    __tablename__ = "phishing_scans"

    id = Column(Integer, primary_key=True, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    target_type = Column(String(32), nullable=False)  # url, email, domain
    content = Column(Text, nullable=False)
    risk_score = Column(Float, default=0.0)
    risk_level = Column(Enum(SeverityLevel), default=SeverityLevel.LOW)
    findings = Column(JSON, nullable=True)
    created_at = Column(DateTime, default=utc_now)

class EndpointStatus(str, enum.Enum):
    ONLINE = "Online"
    OFFLINE = "Offline"
    WARNING = "Warning"
    CRITICAL = "Critical"
    UNREGISTERED = "Unregistered"

class Endpoint(Base):
    __tablename__ = "endpoints"

    id = Column(Integer, primary_key=True, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    hostname = Column(String(255), nullable=False, index=True)
    device_id = Column(String(255), nullable=True, index=True)
    agent_auth_token_hash = Column(String(64), nullable=True)
    is_revoked = Column(Boolean, default=False)
    os_name = Column(String(128), default="Windows 11")
    os_version = Column(String(128), nullable=True)
    ip_address = Column(String(64), nullable=True)
    mac_address = Column(String(64), nullable=True)
    status = Column(Enum(EndpointStatus), default=EndpointStatus.ONLINE)
    defender_status = Column(String(64), default="Active & Protected")
    firewall_status = Column(String(64), default="Enabled (Domain, Private, Public)")
    process_count = Column(Integer, default=0)
    cpu_percent = Column(Float, default=0.0)
    memory_percent = Column(Float, default=0.0)
    memory_mb = Column(Float, default=0.0)
    agent_version = Column(String(32), default="1.0.0")
    registration_token = Column(String(128), nullable=True)
    risk_score = Column(Float, default=15.0)
    isolation_status = Column(Boolean, default=False)
    protection_status = Column(JSON, default=dict)
    blocked_ips = Column(JSON, default=list)
    defender_health = Column(JSON, default=dict)
    firewall_profile_details = Column(JSON, default=dict)
    last_seen = Column(DateTime, default=utc_now)
    registered_at = Column(DateTime, default=utc_now)

    processes = relationship("EndpointProcess", back_populates="endpoint", cascade="all, delete-orphan")
    alerts = relationship("EndpointAlert", back_populates="endpoint", cascade="all, delete-orphan")
    startup_entries = relationship("StartupEntry", back_populates="endpoint", cascade="all, delete-orphan")
    fim_records = relationship("FileIntegrityRecord", back_populates="endpoint", cascade="all, delete-orphan")
    timeline_events = relationship("EndpointTimelineEvent", back_populates="endpoint", cascade="all, delete-orphan")
    usb_events = relationship("USBDeviceEvent", back_populates="endpoint", cascade="all, delete-orphan")
    quarantined_files = relationship("QuarantinedFile", back_populates="endpoint", cascade="all, delete-orphan")
    network_connections = relationship("NetworkConnectionRecord", back_populates="endpoint", cascade="all, delete-orphan")
    edr_detections = relationship("EDRDetection", back_populates="endpoint", cascade="all, delete-orphan")
    fim_baselines = relationship("FIMBaselineRecord", back_populates="endpoint", cascade="all, delete-orphan")
    installed_software = relationship("InstalledSoftwareRecord", back_populates="endpoint", cascade="all, delete-orphan")
    terminal_logs = relationship("TerminalSessionLog", back_populates="endpoint", cascade="all, delete-orphan")
    yara_scans = relationship("YaraScanRecord", back_populates="endpoint", cascade="all, delete-orphan")

class EndpointProcess(Base):
    __tablename__ = "endpoint_processes"

    id = Column(Integer, primary_key=True, index=True)
    endpoint_id = Column(Integer, ForeignKey("endpoints.id"), nullable=False, index=True)
    pid = Column(Integer, nullable=False)
    ppid = Column(Integer, nullable=True)
    parent_name = Column(String(255), nullable=True)
    name = Column(String(255), nullable=False)
    path = Column(String(512), nullable=True)
    cmdline = Column(Text, nullable=True)
    sha256 = Column(String(64), nullable=True)
    signature_status = Column(String(64), default="UNSIGNED")
    username = Column(String(128), nullable=True)
    cpu_percent = Column(Float, default=0.0)
    memory_mb = Column(Float, default=0.0)
    is_suspicious = Column(Boolean, default=False)
    anomaly_type = Column(String(128), nullable=True)
    flags = Column(String(255), nullable=True)

    endpoint = relationship("Endpoint", back_populates="processes")

class LogEvent(Base):
    __tablename__ = "log_events"

    id = Column(Integer, primary_key=True, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    source = Column(String(64), nullable=False)  # Windows Event, Syslog, Web Server, Firewall
    event_type = Column(String(64), nullable=False)
    severity = Column(Enum(SeverityLevel), default=SeverityLevel.INFO)
    timestamp = Column(DateTime, default=utc_now, index=True)
    raw_message = Column(Text, nullable=False)
    parsed_fields = Column(JSON, nullable=True)
    suspicious_indicators = Column(JSON, nullable=True)

class IncidentStatus(str, enum.Enum):
    OPEN = "Open"
    INVESTIGATING = "Investigating"
    CONTAINED = "Contained"
    RESOLVED = "Resolved"
    CLOSED = "Closed"
    DETECTED = "Detected"
    SUSPECTED = "Suspected"
    CONFIRMED = "Confirmed"
    FALSE_POSITIVE = "False Positive"

class Incident(Base):
    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    incident_code = Column(String(32), unique=True, index=True, nullable=False)
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=False)
    severity = Column(Enum(SeverityLevel), default=SeverityLevel.MEDIUM)
    status = Column(Enum(IncidentStatus), default=IncidentStatus.OPEN)
    detection_source = Column(String(128), default="Automated Detection")
    affected_assets = Column(JSON, nullable=True)
    evidence = Column(Text, nullable=True)
    assigned_to = Column(String(255), nullable=True)
    correlation_data = Column(JSON, nullable=True)
    related_endpoints = Column(JSON, default=list)
    related_ips = Column(JSON, default=list)
    related_users = Column(JSON, default=list)
    confidence_score = Column(Integer, default=85)
    recommended_response = Column(String(255), nullable=True)
    resolution_summary = Column(Text, nullable=True)
    created_at = Column(DateTime, default=utc_now)
    updated_at = Column(DateTime, default=utc_now, onupdate=utc_now)

    organization = relationship("Organization", back_populates="incidents")
    timeline = relationship("IncidentTimeline", back_populates="incident", cascade="all, delete-orphan")

class IncidentTimeline(Base):
    __tablename__ = "incident_timeline"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(Integer, ForeignKey("incidents.id"), nullable=False, index=True)
    author = Column(String(255), nullable=False)
    action = Column(String(128), nullable=False)
    notes = Column(Text, nullable=True)
    timestamp = Column(DateTime, default=utc_now)

    incident = relationship("Incident", back_populates="timeline")

class Report(Base):
    __tablename__ = "reports"

    id = Column(Integer, primary_key=True, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    title = Column(String(255), nullable=False)
    report_type = Column(String(64), nullable=False)
    format = Column(String(16), default="PDF")  # PDF, CSV
    file_path = Column(String(512), nullable=True)
    summary = Column(Text, nullable=True)
    generated_by = Column(String(255), nullable=False)
    created_at = Column(DateTime, default=utc_now)

class Notification(Base):
    __tablename__ = "notifications"

    id = Column(Integer, primary_key=True, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    user_id = Column(Integer, nullable=True)
    title = Column(String(255), nullable=False)
    message = Column(Text, nullable=False)
    severity = Column(Enum(SeverityLevel), default=SeverityLevel.INFO)
    is_read = Column(Boolean, default=False)
    link = Column(String(255), nullable=True)
    created_at = Column(DateTime, default=utc_now)

class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    user_id = Column(Integer, nullable=True)
    user_email = Column(String(255), nullable=True)
    action = Column(String(128), nullable=False)
    resource_type = Column(String(64), nullable=False)
    resource_id = Column(String(64), nullable=True)
    details = Column(Text, nullable=True)
    ip_address = Column(String(64), nullable=True)
    created_at = Column(DateTime, default=utc_now)

class ThreatHunt(Base):
    __tablename__ = "threat_hunts"

    id = Column(Integer, primary_key=True, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    title = Column(String(255), nullable=False)
    hypothesis = Column(Text, nullable=False)
    status = Column(String(32), default="ACTIVE")  # ACTIVE, COMPLETED, ARCHIVED
    target_type = Column(String(64), default="CROSS_CORRELATION")  # PROCESS, NETWORK, IDENTITY, FILE_HASH, ATTACK_TECHNIQUE
    confidence = Column(String(32), default="Medium")  # Low, Medium, High, Confirmed
    findings_count = Column(Integer, default=0)
    summary = Column(Text, nullable=True)
    created_by = Column(String(255), default="SOC Lead")
    created_at = Column(DateTime, default=utc_now)
    updated_at = Column(DateTime, default=utc_now, onupdate=utc_now)

    correlations = relationship("HuntingCorrelation", back_populates="hunt", cascade="all, delete-orphan")

class HuntingCorrelation(Base):
    __tablename__ = "hunting_correlations"

    id = Column(Integer, primary_key=True, index=True)
    hunt_id = Column(Integer, ForeignKey("threat_hunts.id"), nullable=False, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    event_category = Column(String(64), nullable=False)  # process, security_event, failed_login, suspicious_ip, dns, firewall, file_hash, endpoint_alert
    entity_key = Column(String(255), nullable=False)  # IP, Hostname, SHA256, User, PID, Domain
    entity_value = Column(String(512), nullable=False)
    evidence = Column(Text, nullable=False)
    confidence_level = Column(String(32), default="High")  # Low, Medium, High, Confirmed
    confidence_score = Column(Float, default=85.0)  # 0-100
    relationships = Column(JSON, default=list)  # List of connected nodes/edges
    timestamp = Column(DateTime, default=utc_now)

    hunt = relationship("ThreatHunt", back_populates="correlations")

class EndpointAlert(Base):
    __tablename__ = "endpoint_alerts"

    id = Column(Integer, primary_key=True, index=True)
    endpoint_id = Column(Integer, ForeignKey("endpoints.id"), nullable=False, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    alert_type = Column(String(64), nullable=False)  # PROCESS_ANOMALY, STARTUP_MODIFIED, PRIVILEGE_ESCALATION, DEFENDER_TAMPERING, FIREWALL_MODIFIED, FIM_VIOLATION, SUSPICIOUS_BINARY
    severity = Column(Enum(SeverityLevel), default=SeverityLevel.HIGH)
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=False)
    evidence = Column(Text, nullable=True)
    mitre_tactic = Column(String(64), nullable=True)  # Persistence, Defense Evasion, Privilege Escalation, Execution, Discovery
    status = Column(String(32), default="New")  # New, Investigating, Resolved, Suppressed
    created_at = Column(DateTime, default=utc_now)

    endpoint = relationship("Endpoint", back_populates="alerts")

class StartupEntry(Base):
    __tablename__ = "startup_entries"

    id = Column(Integer, primary_key=True, index=True)
    endpoint_id = Column(Integer, ForeignKey("endpoints.id"), nullable=False, index=True)
    name = Column(String(255), nullable=False)
    command = Column(String(1024), nullable=False)
    location = Column(String(255), nullable=False)  # HKLM\...\Run, HKCU\...\Run, Startup Folder
    sha256 = Column(String(64), nullable=True)
    is_suspicious = Column(Boolean, default=False)
    first_seen = Column(DateTime, default=utc_now)

    endpoint = relationship("Endpoint", back_populates="startup_entries")

class FileIntegrityRecord(Base):
    __tablename__ = "file_integrity_records"

    id = Column(Integer, primary_key=True, index=True)
    endpoint_id = Column(Integer, ForeignKey("endpoints.id"), nullable=False, index=True)
    file_path = Column(String(512), nullable=False)
    baseline_sha256 = Column(String(64), nullable=False)
    current_sha256 = Column(String(64), nullable=False)
    status = Column(String(32), default="Unchanged")  # Unchanged, Modified, Added, Deleted
    last_checked = Column(DateTime, default=utc_now)

    endpoint = relationship("Endpoint", back_populates="fim_records")

class AssetChangeLog(Base):
    __tablename__ = "asset_change_logs"

    id = Column(Integer, primary_key=True, index=True)
    asset_id = Column(Integer, ForeignKey("assets.id"), nullable=False, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    change_type = Column(String(64), nullable=False)  # PORT_OPENED, CERTIFICATE_RENEWED, DNS_CHANGED, EXPOSURE_SPIKE
    old_value = Column(Text, nullable=True)
    new_value = Column(Text, nullable=True)
    risk_impact = Column(String(32), default="Medium")
    detected_at = Column(DateTime, default=utc_now)

    asset = relationship("Asset", back_populates="change_logs")

class ResponsePlaybook(Base):
    __tablename__ = "response_playbooks"

    id = Column(Integer, primary_key=True, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    name = Column(String(255), nullable=False)
    trigger_type = Column(String(64), nullable=False)  # RANSOMWARE_SUSPICION, C2_BEACONING, BRUTE_FORCE, UNAUTHORIZED_PROCESS
    action_type = Column(String(64), nullable=False)  # ISOLATE_ENDPOINT, BLOCK_IP, TERMINATE_PROCESS, DISABLE_USER_SESSION
    description = Column(Text, nullable=False)
    requires_approval = Column(Boolean, default=True)  # True by default for human approval safety
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=utc_now)

class PlaybookExecution(Base):
    __tablename__ = "playbook_executions"

    id = Column(Integer, primary_key=True, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    playbook_id = Column(Integer, ForeignKey("response_playbooks.id"), nullable=True, index=True)
    incident_id = Column(Integer, ForeignKey("incidents.id"), nullable=True, index=True)
    playbook_name = Column(String(255), nullable=False)
    action_type = Column(String(64), nullable=False)
    target_entity = Column(String(255), nullable=False)  # e.g. "198.51.100.45" or "WIN-SEC-WORKSTATION-01" or PID 4320
    status = Column(String(32), default="PENDING_APPROVAL")  # PENDING_APPROVAL, APPROVED, EXECUTED, REJECTED, ROLLED_BACK
    recommended_reason = Column(Text, nullable=False)
    approved_by = Column(String(255), nullable=True)
    execution_result = Column(Text, nullable=True)
    can_rollback = Column(Boolean, default=True)
    is_rolled_back = Column(Boolean, default=False)
    created_at = Column(DateTime, default=utc_now)
    executed_at = Column(DateTime, nullable=True)

class ScheduledJob(Base):
    __tablename__ = "scheduled_jobs"

    id = Column(Integer, primary_key=True, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    job_name = Column(String(64), nullable=False)  # ssl_monitor, asset_attack_surface, endpoint_health, threat_intel_sync
    interval_minutes = Column(Integer, default=60)
    status = Column(String(32), default="IDLE")  # IDLE, RUNNING, SUCCESS, FAILED
    last_run = Column(DateTime, nullable=True)
    next_run = Column(DateTime, default=utc_now)
    last_result = Column(Text, nullable=True)
    failure_count = Column(Integer, default=0)
    created_at = Column(DateTime, default=utc_now)


class AgentCommand(Base):
    """Signed commands issued by the server to a Windows agent endpoint."""
    __tablename__ = "agent_commands"

    id = Column(Integer, primary_key=True, index=True)
    endpoint_id = Column(Integer, ForeignKey("endpoints.id"), nullable=False, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    command_id = Column(String(64), unique=True, nullable=False, index=True)  # UUID nonce
    command_type = Column(String(64), nullable=False)   # ISOLATE, RELEASE, COLLECT_TELEMETRY, PING
    payload = Column(JSON, default=dict)
    nonce = Column(String(64), nullable=False)
    issued_at = Column(DateTime, default=utc_now)
    expires_at = Column(DateTime, nullable=False)
    signature = Column(String(128), nullable=False)     # HMAC-SHA256 hex
    status = Column(String(32), default="PENDING")      # PENDING, EXECUTED, EXPIRED, FAILED
    executed_at = Column(DateTime, nullable=True)
    result = Column(Text, nullable=True)
    issued_by = Column(String(255), nullable=True)      # admin email that triggered command


class JobExecutionLog(Base):
    """Tracks individual execution history for scheduled background jobs."""
    __tablename__ = "job_execution_logs"

    id = Column(Integer, primary_key=True, index=True)
    job_name = Column(String(64), nullable=False, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=True, index=True)
    started_at = Column(DateTime, default=utc_now)
    finished_at = Column(DateTime, nullable=True)
    status = Column(String(32), default="RUNNING")      # RUNNING, SUCCESS, FAILED, SKIPPED
    result = Column(Text, nullable=True)
    error = Column(Text, nullable=True)


class BackupRecord(Base):
    """Tracks database backup archives, checksums and integrity status."""
    __tablename__ = "backup_records"

    id = Column(Integer, primary_key=True, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=True, index=True)
    filename = Column(String(255), nullable=False, unique=True)
    filepath = Column(String(512), nullable=False)
    size_bytes = Column(Integer, default=0)
    sha256_hash = Column(String(64), nullable=False)
    backup_type = Column(String(32), default="MANUAL")   # MANUAL, SCHEDULED
    status = Column(String(32), default="COMPLETED")     # COMPLETED, FAILED, VERIFIED
    is_verified = Column(Boolean, default=False)
    verified_at = Column(DateTime, nullable=True)
    created_by = Column(String(255), default="system")
    details = Column(Text, nullable=True)
    created_at = Column(DateTime, default=utc_now)


class SystemSetting(Base):
    """Global system configuration key-value storage for installation and setup."""
    __tablename__ = "system_settings"

    id = Column(Integer, primary_key=True, index=True)
    key = Column(String(128), unique=True, index=True, nullable=False)
    value = Column(Text, nullable=True)
    is_encrypted = Column(Boolean, default=False)
    updated_at = Column(DateTime, default=utc_now)


class USBPolicy(Base):
    """Organization-level USB perimeter and peripheral access policy."""
    __tablename__ = "usb_policies"

    id = Column(Integer, primary_key=True, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, unique=True, index=True)
    policy_mode = Column(String(32), default="ALLOW_ALL")  # ALLOW_ALL, BLOCK_STORAGE, ALLOW_AUTHORIZED_ONLY
    authorized_devices = Column(JSON, default=list)       # list of authorized device IDs/serial numbers
    block_unauthorized_usb = Column(Boolean, default=False)
    created_at = Column(DateTime, default=utc_now)
    updated_at = Column(DateTime, default=utc_now, onupdate=utc_now)


class USBDeviceEvent(Base):
    """Tracks physical and virtual USB plug/unplug events and authorization decisions."""
    __tablename__ = "usb_device_events"

    id = Column(Integer, primary_key=True, index=True)
    endpoint_id = Column(Integer, ForeignKey("endpoints.id"), nullable=False, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    device_id = Column(String(255), nullable=False)
    friendly_name = Column(String(255), nullable=True)
    device_type = Column(String(64), default="USB Storage")
    action = Column(String(32), default="CONNECTED")      # CONNECTED, DISCONNECTED, BLOCKED
    is_allowed = Column(Boolean, default=True)
    vendor_id = Column(String(64), nullable=True)
    product_id = Column(String(64), nullable=True)
    serial_number = Column(String(128), nullable=True)
    created_at = Column(DateTime, default=utc_now)

    endpoint = relationship("Endpoint", back_populates="usb_events")


class EndpointTimelineEvent(Base):
    """Chronological security incident and telemetry timeline for endpoint forensics."""
    __tablename__ = "endpoint_timeline_events"

    id = Column(Integer, primary_key=True, index=True)
    endpoint_id = Column(Integer, ForeignKey("endpoints.id"), nullable=False, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    event_category = Column(String(64), nullable=False)   # PROCESS, RANSOMWARE, USB, SECURITY_EVENT, DEFENDER, FIREWALL, ISOLATION
    title = Column(String(255), nullable=False)
    process_name = Column(String(255), nullable=True)
    process_pid = Column(Integer, nullable=True)
    parent_process = Column(String(255), nullable=True)
    evidence = Column(JSON, default=dict)
    confidence = Column(Integer, default=85)              # 0 - 100
    severity = Column(Enum(SeverityLevel), default=SeverityLevel.MEDIUM)
    action_taken = Column(String(128), default="LOGGED")
    approved_by = Column(String(128), nullable=True)
    timestamp = Column(DateTime, default=utc_now, index=True)

    endpoint = relationship("Endpoint", back_populates="timeline_events")


class EnrollmentToken(Base):
    """Secure one-time enrollment token for onboarding Windows endpoints."""
    __tablename__ = "enrollment_tokens"

    id = Column(Integer, primary_key=True, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    token_hash = Column(String(64), unique=True, nullable=False, index=True)
    created_by = Column(String(255), nullable=True)
    expires_at = Column(DateTime, nullable=False)
    is_used = Column(Boolean, default=False)
    used_at = Column(DateTime, nullable=True)
    enrolled_hostname = Column(String(255), nullable=True)
    enrolled_endpoint_id = Column(Integer, ForeignKey("endpoints.id"), nullable=True)
    created_at = Column(DateTime, default=utc_now)


class QuarantinedFile(Base):
    """Securely quarantined files isolated by the Windows EDR agent or SOC."""
    __tablename__ = "quarantined_files"

    id = Column(Integer, primary_key=True, index=True)
    endpoint_id = Column(Integer, ForeignKey("endpoints.id"), nullable=False, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    file_name = Column(String(255), nullable=False)
    original_path = Column(String(512), nullable=False)
    quarantine_path = Column(String(512), nullable=False)
    sha256 = Column(String(64), nullable=False, index=True)
    file_size = Column(Integer, default=0)
    detection_reason = Column(Text, nullable=False)
    status = Column(String(32), default="QUARANTINED")  # QUARANTINED, RESTORED, DELETED
    quarantined_at = Column(DateTime, default=utc_now)
    resolved_at = Column(DateTime, nullable=True)
    resolved_by = Column(String(255), nullable=True)

    endpoint = relationship("Endpoint", back_populates="quarantined_files")


class NetworkConnectionRecord(Base):
    """Active live network connections monitored on endpoints."""
    __tablename__ = "network_connection_records"

    id = Column(Integer, primary_key=True, index=True)
    endpoint_id = Column(Integer, ForeignKey("endpoints.id"), nullable=False, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    protocol = Column(String(16), default="TCP")
    local_ip = Column(String(64), nullable=True)
    local_port = Column(Integer, nullable=True)
    remote_ip = Column(String(64), nullable=False, index=True)
    remote_port = Column(Integer, nullable=True)
    process_pid = Column(Integer, nullable=True)
    process_name = Column(String(255), nullable=True)
    state = Column(String(32), default="ESTABLISHED")
    reputation = Column(String(32), default="UNKNOWN")  # CLEAN, SUSPICIOUS, MALICIOUS, UNKNOWN
    risk_score = Column(Float, default=0.0)
    is_blocked = Column(Boolean, default=False)
    last_seen = Column(DateTime, default=utc_now)

    endpoint = relationship("Endpoint", back_populates="network_connections")


class EDRDetection(Base):
    """High-fidelity EDR behavioral and signature detections."""
    __tablename__ = "edr_detections"

    id = Column(Integer, primary_key=True, index=True)
    endpoint_id = Column(Integer, ForeignKey("endpoints.id"), nullable=False, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    detection_type = Column(String(64), nullable=False)  # RANSOMWARE, PROCESS_HOLLOWING, SCRATCH_DIR_EXEC, MIMIKATZ, SUSPICIOUS_CHILD, RECOVERY_TAMPERING, PORT_SCAN, FIM_ALTERATION
    severity = Column(Enum(SeverityLevel), default=SeverityLevel.HIGH)
    confidence = Column(Integer, default=85)
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=False)
    evidence = Column(JSON, default=dict)
    process_name = Column(String(255), nullable=True)
    process_pid = Column(Integer, nullable=True)
    process_path = Column(String(512), nullable=True)
    process_cmdline = Column(Text, nullable=True)
    process_sha256 = Column(String(64), nullable=True)
    response_action_taken = Column(String(128), default="LOGGED")  # TERMINATED, ISOLATED, BLOCKED, QUARANTINED, LOGGED
    status = Column(String(32), default="NEW")  # NEW, INVESTIGATING, CONTAINED, RESOLVED, FALSE_POSITIVE
    detected_at = Column(DateTime, default=utc_now, index=True)

    endpoint = relationship("Endpoint", back_populates="edr_detections")


class EDRSecurityPolicy(Base):
    """Centralized policy configuration for endpoint real-time defense modules."""
    __tablename__ = "edr_security_policies"

    id = Column(Integer, primary_key=True, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    endpoint_id = Column(Integer, ForeignKey("endpoints.id"), nullable=True, index=True)  # Null = Org-wide default
    real_time_monitoring = Column(Boolean, default=True)
    ransomware_shield = Column(Boolean, default=True)
    process_protection = Column(Boolean, default=True)
    network_protection = Column(Boolean, default=True)
    usb_protection_mode = Column(String(32), default="ALLOW_ALL")  # ALLOW_ALL, BLOCK_ALL, ALLOW_AUTHORIZED_ONLY
    fim_enabled = Column(Boolean, default=True)
    auto_isolation_threshold = Column(String(32), default="HIGH")  # CRITICAL, HIGH, MANUAL_ONLY
    scan_interval_seconds = Column(Integer, default=30)
    updated_at = Column(DateTime, default=utc_now, onupdate=utc_now)


class FIMBaselineRecord(Base):
    """Persistent File Integrity Monitoring baseline and modification records."""
    __tablename__ = "fim_baseline_records"

    id = Column(Integer, primary_key=True, index=True)
    endpoint_id = Column(Integer, ForeignKey("endpoints.id"), nullable=False, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    file_path = Column(String(512), nullable=False)
    baseline_sha256 = Column(String(64), nullable=False)
    current_sha256 = Column(String(64), nullable=True)
    status = Column(String(32), default="CLEAN")  # CLEAN, MODIFIED, MISSING, SUSPICIOUS
    risk_level = Column(Enum(SeverityLevel), default=SeverityLevel.LOW)
    last_scanned = Column(DateTime, default=utc_now)
    approved_by = Column(String(255), nullable=True)

    endpoint = relationship("Endpoint", back_populates="fim_baselines")


class EDRPlaybookRule(Base):
    """Custom automated detection-and-response rules configured by SOC admins."""
    __tablename__ = "edr_playbook_rules"

    id = Column(Integer, primary_key=True, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    name = Column(String(255), nullable=False)
    description = Column(Text, nullable=True)
    trigger_type = Column(String(64), nullable=False)  # RANSOMWARE_BURST, UNVERIFIED_TEMP_EXEC, MALICIOUS_IP_OUTBOUND, UNAUTHORIZED_USB, FIM_TAMPERING
    condition_config = Column(JSON, default=dict)
    action_type = Column(String(64), nullable=False)   # ISOLATE_HOST, TERMINATE_PROCESS, QUARANTINE_FILE, BLOCK_IP, NOTIFY_SOC
    is_active = Column(Boolean, default=True)
    execution_count = Column(Integer, default=0)
    last_triggered_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=utc_now)


class InstalledSoftwareRecord(Base):
    """Inventory of software applications installed on endpoints correlated against CVE vulnerabilities."""
    __tablename__ = "installed_software_records"

    id = Column(Integer, primary_key=True, index=True)
    endpoint_id = Column(Integer, ForeignKey("endpoints.id"), nullable=False, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    display_name = Column(String(255), nullable=False)
    version = Column(String(64), nullable=True)
    publisher = Column(String(255), nullable=True)
    install_location = Column(String(512), nullable=True)
    cve_count = Column(Integer, default=0)
    cve_matches = Column(JSON, default=list)
    risk_level = Column(Enum(SeverityLevel), default=SeverityLevel.LOW)
    last_audited = Column(DateTime, default=utc_now)

    endpoint = relationship("Endpoint", back_populates="installed_software")


class TerminalSessionLog(Base):
    """Audit log of interactive forensic terminal commands dispatched to Windows endpoints."""
    __tablename__ = "terminal_session_logs"

    id = Column(Integer, primary_key=True, index=True)
    endpoint_id = Column(Integer, ForeignKey("endpoints.id"), nullable=False, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    user_email = Column(String(255), nullable=False)
    command = Column(Text, nullable=False)
    output = Column(Text, nullable=True)
    status = Column(String(32), default="SUCCESS")  # SUCCESS, FAILED, TIMEOUT, BLOCKED
    executed_at = Column(DateTime, default=utc_now)

    endpoint = relationship("Endpoint", back_populates="terminal_logs")


class YaraScanRecord(Base):
    """Cryptographic signature and heuristic scan results using YARA rulesets."""
    __tablename__ = "yara_scan_records"

    id = Column(Integer, primary_key=True, index=True)
    endpoint_id = Column(Integer, ForeignKey("endpoints.id"), nullable=False, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    target_path = Column(String(512), nullable=False)
    rule_name = Column(String(128), nullable=False)
    matches_count = Column(Integer, default=0)
    findings = Column(JSON, default=list)
    status = Column(String(32), default="CLEAN")  # CLEAN, THREAT_FOUND, ERROR
    scanned_at = Column(DateTime, default=utc_now)

    endpoint = relationship("Endpoint", back_populates="yara_scans")


# ─────────────────────────── PHASE 6 MODELS ────────────────────────────────

class NetworkAnomalyType(str, enum.Enum):
    PORT_SCAN      = "PORT_SCAN"
    BEACONING      = "BEACONING"
    DNS_TUNNELING  = "DNS_TUNNELING"
    C2_PATTERN     = "C2_PATTERN"
    CONN_FLOOD     = "CONN_FLOOD"
    UNUSUAL_PORT   = "UNUSUAL_PORT"
    LATERAL_MOVE   = "LATERAL_MOVE"


class NetworkAnomalyEvent(Base):
    """Network intrusion detection events recorded by the NIDS engine."""
    __tablename__ = "network_anomaly_events"

    id                  = Column(Integer, primary_key=True, index=True)
    organization_id     = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    source_ip           = Column(String(64), nullable=False, index=True)
    destination_ip      = Column(String(64), nullable=True)
    source_port         = Column(Integer, nullable=True)
    destination_port    = Column(Integer, nullable=True)
    protocol            = Column(String(16), default="TCP")
    anomaly_type        = Column(Enum(NetworkAnomalyType), nullable=False, index=True)
    severity            = Column(Enum(SeverityLevel), default=SeverityLevel.MEDIUM)
    confidence          = Column(Integer, default=75)   # 0-100
    evidence            = Column(JSON, default=dict)
    connection_count    = Column(Integer, default=1)
    time_window_seconds = Column(Integer, default=60)
    is_blocked          = Column(Boolean, default=False)
    ioc_match           = Column(JSON, default=dict)    # matching ThreatIndicator details
    created_at          = Column(DateTime, default=utc_now, index=True)


class ZeroTrustTrustLevel(str, enum.Enum):
    TRUSTED     = "TRUSTED"
    CONDITIONAL = "CONDITIONAL"
    UNTRUSTED   = "UNTRUSTED"


class ZeroTrustDevice(Base):
    """Device trust registry for Zero Trust Architecture."""
    __tablename__ = "zero_trust_devices"

    id               = Column(Integer, primary_key=True, index=True)
    organization_id  = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    device_fingerprint = Column(String(255), nullable=False, index=True)   # unique within org
    hostname         = Column(String(255), nullable=True)
    ip_address       = Column(String(64), nullable=True)
    mac_address      = Column(String(64), nullable=True)
    os_name          = Column(String(128), nullable=True)
    trust_score      = Column(Integer, default=50)      # 0-100
    trust_level      = Column(Enum(ZeroTrustTrustLevel), default=ZeroTrustTrustLevel.CONDITIONAL)
    last_verified    = Column(DateTime, default=utc_now)
    compliance_checks = Column(JSON, default=dict)
    is_compliant     = Column(Boolean, default=False)
    registered_at    = Column(DateTime, default=utc_now)


class ZeroTrustSession(Base):
    """Active session risk tracking for Zero Trust access control."""
    __tablename__ = "zero_trust_sessions"

    id                 = Column(Integer, primary_key=True, index=True)
    organization_id    = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    user_id            = Column(Integer, ForeignKey("users.id"), nullable=True, index=True)
    user_email         = Column(String(255), nullable=False)
    device_fingerprint = Column(String(255), nullable=True)
    session_token_hash = Column(String(128), nullable=False, unique=True)
    ip_address         = Column(String(64), nullable=True)
    user_agent         = Column(String(512), nullable=True)
    risk_score         = Column(Integer, default=20)    # 0-100
    risk_factors       = Column(JSON, default=list)
    mfa_verified       = Column(Boolean, default=False)
    is_revoked         = Column(Boolean, default=False)
    revoked_by         = Column(String(255), nullable=True)
    revoked_reason     = Column(String(512), nullable=True)
    created_at         = Column(DateTime, default=utc_now)
    last_active        = Column(DateTime, default=utc_now)
    expires_at         = Column(DateTime, nullable=True)


class ZeroTrustAccessPolicy(Base):
    """Administrator-defined access control policies for Zero Trust enforcement."""
    __tablename__ = "zero_trust_access_policies"

    id              = Column(Integer, primary_key=True, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    name            = Column(String(255), nullable=False)
    description     = Column(Text, nullable=True)
    min_trust_score = Column(Integer, default=60)
    require_mfa     = Column(Boolean, default=True)
    allowed_roles   = Column(JSON, default=list)
    blocked_ips     = Column(JSON, default=list)
    is_active       = Column(Boolean, default=True)
    created_by      = Column(String(255), nullable=True)
    created_at      = Column(DateTime, default=utc_now)


class AttackPathPriority(str, enum.Enum):
    CRITICAL = "CRITICAL"
    HIGH     = "HIGH"
    MEDIUM   = "MEDIUM"
    LOW      = "LOW"


class AttackPathNode(Base):
    """Nodes in the attack path graph (assets, users, services, vulnerabilities, privileges)."""
    __tablename__ = "attack_path_nodes"

    id              = Column(Integer, primary_key=True, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    node_type       = Column(String(64), nullable=False)   # ASSET, USER, SERVICE, VULNERABILITY, PRIVILEGE
    node_ref_id     = Column(String(128), nullable=True)   # reference id in source table
    label           = Column(String(255), nullable=False)
    risk_score      = Column(Float, default=0.0)
    attributes      = Column(JSON, default=dict)
    created_at      = Column(DateTime, default=utc_now)


class AttackPath(Base):
    """Attack path records linking source to target node with risk context."""
    __tablename__ = "attack_paths"

    id                 = Column(Integer, primary_key=True, index=True)
    organization_id    = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    title              = Column(String(512), nullable=False)
    source_node_id     = Column(Integer, nullable=True)
    target_node_id     = Column(Integer, nullable=True)
    path_nodes         = Column(JSON, default=list)        # ordered list of AttackPathNode ids
    risk_priority      = Column(Enum(AttackPathPriority), default=AttackPathPriority.MEDIUM)
    attack_techniques  = Column(JSON, default=list)        # MITRE ATT&CK technique IDs
    remediation_steps  = Column(JSON, default=list)
    is_active          = Column(Boolean, default=True)
    analyzed_at        = Column(DateTime, default=utc_now)


class CorrelatedIncident(Base):
    """Unified cross-module correlated security incident record."""
    __tablename__ = "correlated_incidents"

    id                 = Column(Integer, primary_key=True, index=True)
    organization_id    = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    title              = Column(String(512), nullable=False)
    severity           = Column(Enum(SeverityLevel), default=SeverityLevel.HIGH)
    status             = Column(String(32), default="ACTIVE")   # ACTIVE, INVESTIGATING, RESOLVED
    source_modules     = Column(JSON, default=list)             # ["EDR", "NIDS", "THREAT_INTEL"]
    source_event_ids   = Column(JSON, default=dict)             # {"EDR": [1,2], "NIDS": [5]}
    related_endpoints  = Column(JSON, default=list)
    related_ips        = Column(JSON, default=list)
    related_users      = Column(JSON, default=list)
    evidence_summary   = Column(JSON, default=dict)
    confidence_score   = Column(Integer, default=75)            # 0-100
    recommended_response = Column(Text, nullable=True)
    mitre_techniques   = Column(JSON, default=list)
    assigned_to        = Column(String(255), nullable=True)
    created_at         = Column(DateTime, default=utc_now)
    updated_at         = Column(DateTime, default=utc_now, onupdate=utc_now)


# ==============================================================================
# External Developer API & Webhooks Models (Phase 6 & 7)
# ==============================================================================

class ApiKey(Base):
    """External developer API keys for programmatic access with scoped permissions."""
    __tablename__ = "api_keys"

    id                    = Column(Integer, primary_key=True, index=True)
    organization_id       = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    user_id               = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    name                  = Column(String(255), nullable=False)
    key_prefix            = Column(String(32), nullable=False, index=True)   # e.g. "cg_live_a1b2..."
    key_hash              = Column(String(64), nullable=False, unique=True, index=True) # SHA-256
    scopes                = Column(JSON, default=list) # ["read:devices", "read:incidents", "read:threat_intel", "read:overview", "read:reports"]
    rate_limit_per_minute = Column(Integer, default=120)
    is_active             = Column(Boolean, default=True)
    last_used_at          = Column(DateTime, nullable=True)
    expires_at            = Column(DateTime, nullable=True)
    created_at            = Column(DateTime, default=utc_now)


class ApiKeyUsageLog(Base):
    """Auditing and request telemetry for external developer API calls."""
    __tablename__ = "api_key_usage_logs"

    id               = Column(Integer, primary_key=True, index=True)
    api_key_id       = Column(Integer, ForeignKey("api_keys.id"), nullable=False, index=True)
    organization_id  = Column(Integer, nullable=False, index=True)
    endpoint         = Column(String(255), nullable=False)
    method           = Column(String(16), nullable=False)
    status_code      = Column(Integer, nullable=False)
    ip_address       = Column(String(64), nullable=True)
    response_time_ms = Column(Float, default=0.0)
    timestamp        = Column(DateTime, default=utc_now, index=True)


class Webhook(Base):
    """Configured webhook destination endpoints for real-time security notifications."""
    __tablename__ = "webhooks"

    id                 = Column(Integer, primary_key=True, index=True)
    organization_id    = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    name               = Column(String(255), nullable=False)
    target_url         = Column(String(1024), nullable=False)
    secret             = Column(String(128), nullable=False) # HMAC-SHA256 signature secret
    subscribed_events  = Column(JSON, default=list) # ["device.registered", "device.online", "device.offline", "incident.created", "threat.detected", "incident.resolved", "agent.revoked"]
    is_active          = Column(Boolean, default=True)
    failure_count      = Column(Integer, default=0)
    created_at         = Column(DateTime, default=utc_now)
    last_triggered_at  = Column(DateTime, nullable=True)


class WebhookDeliveryLog(Base):
    """Delivery log and audit trail for webhook dispatch events."""
    __tablename__ = "webhook_delivery_logs"

    id               = Column(Integer, primary_key=True, index=True)
    webhook_id       = Column(Integer, ForeignKey("webhooks.id"), nullable=False, index=True)
    organization_id  = Column(Integer, nullable=False, index=True)
    event_type       = Column(String(64), nullable=False)
    payload          = Column(JSON, default=dict)
    response_status  = Column(Integer, nullable=True)
    response_body    = Column(Text, nullable=True)
    duration_ms      = Column(Float, default=0.0)
    is_success       = Column(Boolean, default=False)
    attempt          = Column(Integer, default=1)
    created_at       = Column(DateTime, default=utc_now, index=True)

