"""
Pydantic schemas for request/response models
"""
from datetime import datetime
from enum import Enum
from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field, HttpUrl


class ScanStatus(str, Enum):
    """Scan status enumeration"""
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class Severity(str, Enum):
    """Vulnerability severity levels"""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class VulnerabilityModule(str, Enum):
    """Available vulnerability scanning modules"""
    JWT = "jwt"
    OAUTH = "oauth"
    SSRF = "ssrf"
    CORS = "cors"
    GRAPHQL = "graphql"


# Request Models
class ScanRequest(BaseModel):
    """Request model for starting a new scan"""
    target_url: str = Field(..., description="Target URL to scan")
    depth: int = Field(default=3, ge=1, le=5, description="Scan depth")
    modules: List[VulnerabilityModule] = Field(
        default=[
            VulnerabilityModule.JWT,
            VulnerabilityModule.OAUTH,
            VulnerabilityModule.SSRF,
            VulnerabilityModule.CORS,
            VulnerabilityModule.GRAPHQL
        ],
        description="Modules to run"
    )
    options: Optional[Dict[str, Any]] = Field(default=None, description="Additional scan options")


class PoCRequest(BaseModel):
    """Request model for generating PoC"""
    finding_id: str = Field(..., description="Finding ID")
    format: str = Field(default="python", description="PoC format (python, curl)")


# Response Models
class Finding(BaseModel):
    """Vulnerability finding model"""
    id: str = Field(..., description="Unique finding ID")
    scan_id: str = Field(..., description="Scan ID this finding belongs to")
    title: str = Field(..., description="Vulnerability title")
    description: str = Field(..., description="Vulnerability description")
    severity: Severity = Field(..., description="Severity level")
    module: VulnerabilityModule = Field(..., description="Module that detected this")
    affected_url: str = Field(..., description="Affected endpoint URL")
    evidence: Dict[str, Any] = Field(default_factory=dict, description="Evidence data")
    remediation: Optional[str] = Field(default=None, description="Remediation steps")
    references: List[str] = Field(default_factory=list, description="Reference links")
    created_at: datetime = Field(default_factory=datetime.utcnow, description="Discovery timestamp")


class ScanProgress(BaseModel):
    """Scan progress information"""
    scan_id: str
    status: ScanStatus
    progress: float = Field(ge=0, le=100, description="Progress percentage")
    current_module: Optional[str] = Field(default=None, description="Currently running module")
    findings_count: Dict[str, int] = Field(
        default_factory=lambda: {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
        description="Findings count by severity"
    )
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    error_message: Optional[str] = None


class ScanResponse(BaseModel):
    """Response model for scan creation"""
    scan_id: str
    status: ScanStatus
    target_url: str
    created_at: datetime


class FindingDetail(BaseModel):
    """Detailed finding information with PoC and patch"""
    finding: Finding
    poc: Optional[str] = None
    patch: Optional[str] = None


class ScanHistoryItem(BaseModel):
    """Scan history item"""
    scan_id: str
    target_url: str
    status: ScanStatus
    findings_count: int
    severity_counts: Dict[str, int]
    started_at: datetime
    completed_at: Optional[datetime] = None


class ExportRequest(BaseModel):
    """Export request model"""
    scan_id: str
    format: str = Field(default="json", description="Export format (json, html, markdown)")
    include_poc: bool = Field(default=True, description="Include PoC in export")
    include_patch: bool = Field(default=True, description="Include patch suggestions")


# WebSocket message models
class WSMessage(BaseModel):
    """WebSocket message model"""
    type: str = Field(..., description="Message type")
    data: Dict[str, Any] = Field(default_factory=dict, description="Message data")
    timestamp: datetime = Field(default_factory=datetime.utcnow)

