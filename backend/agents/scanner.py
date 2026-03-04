"""
Main Scanner Orchestrator

Coordinates the scanning process across all modules
"""
import asyncio
import uuid
from datetime import datetime
from typing import Dict, Any, List, Optional, Callable

from ..config import get_settings
from ..models.schemas import (
    ScanStatus, ScanRequest, ScanResponse, Finding, ScanProgress, Severity
)
from ..models.findings import finding_manager, FindingData
from ..agents.crawler import web_crawler, CrawlerResult
from ..modules.jwt_analyzer import jwt_analyzer
from ..modules.oauth_analyzer import oauth_analyzer
from ..modules.ssrf_detector import ssrf_detector
from ..modules.cors_analyzer import cors_analyzer
from ..modules.graphql_analyzer import graphql_analyzer
from ..utils.logger import get_logger

logger = get_logger("scanner")


class ScanState:
    """Tracks the state of a scan"""
    def __init__(self, scan_id: str, request: ScanRequest):
        self.scan_id = scan_id
        self.request = request
        self.status = ScanStatus.PENDING
        self.progress = 0.0
        self.current_module = ""
        self.findings: List[FindingData] = []
        self.started_at = datetime.utcnow()
        self.completed_at: Optional[datetime] = None
        self.error_message: Optional[str] = None
        self.crawl_result: Optional[CrawlerResult] = None
    
    def to_progress(self) -> ScanProgress:
        """Convert to progress response model"""
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in self.findings:
            sev = f.severity.value if hasattr(f.severity, 'value') else f.severity
            if sev in severity_counts:
                severity_counts[sev] += 1
        
        return ScanProgress(
            scan_id=self.scan_id,
            status=self.status,
            progress=self.progress,
            current_module=self.current_module,
            findings_count=severity_counts,
            started_at=self.started_at,
            completed_at=self.completed_at,
            error_message=self.error_message
        )


class Scanner:
    """Main scanner orchestrator"""
    
    def __init__(self):
        self.settings = get_settings()
        self._scans: Dict[str, ScanState] = {}
        self._progress_callbacks: Dict[str, List[Callable]] = {}
    
    async def start_scan(
        self, 
        request: ScanRequest,
        progress_callback: Optional[Callable] = None
    ) -> str:
        """
        Start a new security scan
        
        Args:
            request: Scan configuration
            progress_callback: Optional callback for progress updates
            
        Returns:
            Scan ID
        """
        scan_id = str(uuid.uuid4())[:8]
        
        # Create scan state
        scan_state = ScanState(scan_id, request)
        self._scans[scan_id] = scan_state
        
        if progress_callback:
            if scan_id not in self._progress_callbacks:
                self._scans[scan_id] = scan_state
                self._progress_callbacks[scan_id] = []
            self._progress_callbacks[scan_id].append(progress_callback)
        
        # Start scan in background
        asyncio.create_task(self._run_scan(scan_id))
        
        logger.info(f"Started scan {scan_id} for {request.target_url}")
        
        return scan_id
    
    async def _run_scan(self, scan_id: str):
        """Run the scan process"""
        scan_state = self._scans.get(scan_id)
        if not scan_state:
            return
        
        try:
            scan_state.status = ScanStatus.RUNNING
            self._notify_progress(scan_id)
            
            # Step 1: Crawl the target
            scan_state.current_module = "crawling"
            scan_state.progress = 10
            self._notify_progress(scan_id)
            
            crawl_result = await web_crawler.crawl(
                scan_state.request.target_url,
                depth=scan_state.request.depth
            )
            scan_state.crawl_result = crawl_result
            
            scan_state.progress = 30
            self._notify_progress(scan_id)
            
            # Step 2: Run enabled modules
            modules = scan_state.request.modules
            module_progress = 70 / len(modules) if modules else 70
            
            for module in modules:
                scan_state.current_module = module.value
                await self._run_module(scan_id, module, crawl_result)
                
                scan_state.progress += module_progress
                self._notify_progress(scan_id)
            
            # Complete
            scan_state.status = ScanStatus.COMPLETED
            scan_state.progress = 100
            scan_state.completed_at = datetime.utcnow()
            scan_state.current_module = ""
            
        except Exception as e:
            logger.error(f"Scan {scan_id} failed: {e}")
            scan_state.status = ScanStatus.FAILED
            scan_state.error_message = str(e)
            scan_state.completed_at = datetime.utcnow()
        
        self._notify_progress(scan_id)
    
    async def _run_module(self, scan_id: str, module, crawl_result: CrawlerResult):
        """Run a specific security module"""
        target_url = self._scans[scan_id].request.target_url
        
        findings: List[FindingData] = []
        
        try:
            if module.value == "jwt":
                findings = await jwt_analyzer.analyze(
                    target_url,
                    crawl_result.cookies,
                    crawl_result.headers
                )
            
            elif module.value == "oauth":
                findings = await oauth_analyzer.analyze(
                    target_url,
                    crawl_result.html_content,
                    crawl_result.headers
                )
            
            elif module.value == "ssrf":
                findings = await ssrf_detector.analyze(
                    target_url,
                    crawl_result.html_content,
                    crawl_result.forms
                )
            
            elif module.value == "cors":
                findings = await cors_analyzer.analyze(
                    target_url,
                    crawl_result.headers
                )
            
            elif module.value == "graphql":
                findings = await graphql_analyzer.analyze(
                    target_url,
                    crawl_result.html_content
                )
        
        except Exception as e:
            logger.error(f"Error in module {module.value}: {e}")
        
        # Add findings to scan state
        for finding in findings:
            finding.scan_id = scan_id
            finding_id = finding_manager.add_finding(scan_id, finding)
            self._scans[scan_id].findings.append(finding)
        
        logger.info(f"Module {module.value} found {len(findings)} findings")
    
    def _notify_progress(self, scan_id: str):
        """Notify progress callbacks"""
        scan_state = self._scans.get(scan_id)
        if not scan_state:
            return
        
        progress = scan_state.to_progress()
        
        for callback in self._progress_callbacks.get(scan_id, []):
            try:
                callback(progress)
            except Exception as e:
                logger.error(f"Progress callback error: {e}")
    
    def get_scan_status(self, scan_id: str) -> Optional[ScanProgress]:
        """Get scan progress"""
        scan_state = self._scans.get(scan_id)
        if scan_state:
            return scan_state.to_progress()
        return None
    
    def get_findings(self, scan_id: str) -> List[Finding]:
        """Get findings for a scan"""
        findings_data = finding_manager.get_findings(scan_id)
        
        findings = []
        for f in findings_data:
            finding = Finding(
                id=f.id,
                scan_id=scan_id,
                title=f.title,
                description=f.description,
                severity=f.severity,
                module=f.module,
                affected_url=f.affected_url,
                evidence=f.evidence,
                remediation=f.remediation,
                references=f.references,
                created_at=datetime.utcnow()
            )
            findings.append(finding)
        
        return findings
    
    def get_scan_history(self) -> List[Dict[str, Any]]:
        """Get history of all scans"""
        history = []
        
        for scan_id, state in self._scans.items():
            severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
            for f in state.findings:
                sev = f.severity.value if hasattr(f.severity, 'value') else f.severity
                if sev in severity_counts:
                    severity_counts[sev] += 1
            
            history.append({
                "scan_id": scan_id,
                "target_url": state.request.target_url,
                "status": state.status.value,
                "findings_count": len(state.findings),
                "severity_counts": severity_counts,
                "started_at": state.started_at,
                "completed_at": state.completed_at
            })
        
        return sorted(history, key=lambda x: x["started_at"], reverse=True)


# Global scanner instance
scanner = Scanner()

