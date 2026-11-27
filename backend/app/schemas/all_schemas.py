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
