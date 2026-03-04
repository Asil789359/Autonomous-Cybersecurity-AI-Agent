"""
Finding data structures and management
"""
import uuid
from datetime import datetime
from typing import Dict, Any, List, Optional
from dataclasses import dataclass, field, asdict

from .schemas import Severity, VulnerabilityModule


@dataclass
class FindingData:
    """Finding data class for internal processing"""
    title: str
    description: str
    severity: Severity
    module: VulnerabilityModule
    affected_url: str
    evidence: Dict[str, Any] = field(default_factory=dict)
    remediation: Optional[str] = None
    references: List[str] = field(default_factory=list)
    cvss_score: Optional[float] = None
    cwe_id: Optional[str] = None
    cve_id: Optional[str] = None
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary"""
        data = asdict(self)
        data['severity'] = self.severity.value if isinstance(self.severity, Severity) else self.severity
        data['module'] = self.module.value if isinstance(self.module, VulnerabilityModule) else self.module
        return data


class FindingManager:
    """Manager for handling findings"""
    
    def __init__(self):
        self._findings: Dict[str, List[FindingData]] = {}
    
    def add_finding(self, scan_id: str, finding: FindingData) -> str:
        """Add a finding to a scan"""
        if scan_id not in self._findings:
            self._findings[scan_id] = []
        
        finding_id = str(uuid.uuid4())[:8]
        finding.id = finding_id
        self._findings[scan_id].append(finding)
        return finding_id
    
    def get_findings(self, scan_id: str) -> List[FindingData]:
        """Get all findings for a scan"""
        return self._findings.get(scan_id, [])
    
    def get_finding(self, scan_id: str, finding_id: str) -> Optional[FindingData]:
        """Get a specific finding"""
        findings = self._findings.get(scan_id, [])
        for f in findings:
            if hasattr(f, 'id') and f.id == finding_id:
                return f
        return None
    
    def get_severity_counts(self, scan_id: str) -> Dict[str, int]:
        """Get count of findings by severity"""
        findings = self._findings.get(scan_id, [])
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in findings:
            sev = f.severity.value if isinstance(f.severity, Severity) else f.severity
            if sev in counts:
                counts[sev] += 1
        return counts
    
    def clear_findings(self, scan_id: str):
        """Clear findings for a scan"""
        if scan_id in self._findings:
            del self._findings[scan_id]


# Global finding manager instance
finding_manager = FindingManager()

