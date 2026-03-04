"""
FastAPI Main Application

Autonomous Cybersecurity AI Agent API
"""
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Optional
import uuid
import json

from fastapi import FastAPI, HTTPException, BackgroundTasks, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, HTMLResponse
from pydantic import BaseModel

from .config import get_settings, Settings
from .models.schemas import (
    ScanRequest, ScanResponse, ScanProgress, ScanStatus,
    Finding, FindingDetail, ScanHistoryItem, ExportRequest
)
from .models.findings import finding_manager
from .agents.scanner import scanner
from .agents.crawler import web_crawler
from .services.poc_generator import poc_generator
from .services.patch_suggester import patch_suggester
from .services.vector_db import vector_db
from .utils.logger import get_logger

logger = get_logger("main")


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan handler"""
    # Startup
    logger.info("Starting Autonomous Cybersecurity AI Agent")
    settings = get_settings()
    
    # Initialize vector DB
    try:
        vector_db.initialize()
    except Exception as e:
        logger.warning(f"Vector DB initialization failed: {e}")
    
    yield
    
    # Shutdown
    logger.info("Shutting down")
    await web_crawler.close()


def create_app(settings: Settings = None) -> FastAPI:
    """Create FastAPI application"""
    
    if settings is None:
        settings = get_settings()
    
    app = FastAPI(
        title="Autonomous Cybersecurity AI Agent",
        description="AI-powered security scanning and vulnerability detection",
        version="1.0.0",
        lifespan=lifespan
    )
    
    # CORS middleware
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    
    # Health check
    @app.get("/health")
    async def health_check():
        return {"status": "healthy", "service": "autonomous-cybersecurity-agent"}
    
    # API Routes
    @app.post("/api/scan/start", response_model=ScanResponse)
    async def start_scan(request: ScanRequest, background_tasks: BackgroundTasks):
        """Start a new security scan"""
        scan_id = await scanner.start_scan(request)
        
        return ScanResponse(
            scan_id=scan_id,
            status=ScanStatus.PENDING,
            target_url=request.target_url,
            created_at=datetime.utcnow()
        )
    
    @app.get("/api/scan/{scan_id}/status")
    async def get_scan_status(scan_id: str):
        """Get scan status and progress"""
        progress = scanner.get_scan_status(scan_id)
        
        if not progress:
            raise HTTPException(status_code=404, detail="Scan not found")
        
        return progress
    
    @app.get("/api/scan/{scan_id}/findings")
    async def get_findings(scan_id: str):
        """Get findings for a scan"""
        status = scanner.get_scan_status(scan_id)
        
        if not status:
            raise HTTPException(status_code=404, detail="Scan not found")
        
        findings = scanner.get_findings(scan_id)
        
        return {
            "scan_id": scan_id,
            "findings": findings,
            "total": len(findings)
        }
    
    @app.get("/api/scan/{scan_id}/findings/{finding_id}")
    async def get_finding_detail(scan_id: str, finding_id: str):
        """Get detailed finding with PoC and patch"""
        findings_data = finding_manager.get_findings(scan_id)
        
        finding_data = None
        for f in findings_data:
            if hasattr(f, 'id') and f.id == finding_id:
                finding_data = f
                break
        
        if not finding_data:
            raise HTTPException(status_code=404, detail="Finding not found")
        
        # Generate PoC
        poc = poc_generator.generate(finding_data)
        
        # Generate patch
        patch = patch_suggester.suggest(finding_data)
        
        finding = Finding(
            id=finding_data.id,
            scan_id=scan_id,
            title=finding_data.title,
            description=finding_data.description,
            severity=finding_data.severity,
            module=finding_data.module,
            affected_url=finding_data.affected_url,
            evidence=finding_data.evidence,
            remediation=finding_data.remediation,
            references=finding_data.references,
            created_at=datetime.utcnow()
        )
        
        return FindingDetail(
            finding=finding,
            poc=poc,
            patch=patch
        )
    
    @app.get("/api/scan/{scan_id}/poc/{finding_id}")
    async def get_poc(scan_id: str, finding_id: str, format: str = "python"):
        """Generate PoC for a finding"""
        findings_data = finding_manager.get_findings(scan_id)
        
        finding_data = None
        for f in findings_data:
            if hasattr(f, 'id') and f.id == finding_id:
                finding_data = f
                break
        
        if not finding_data:
            raise HTTPException(status_code=404, detail="Finding not found")
        
        poc = poc_generator.generate(finding_data, format=format)
        
        return {
            "scan_id": scan_id,
            "finding_id": finding_id,
            "format": format,
            "poc": poc
        }
    
    @app.get("/api/scan/{scan_id}/patch/{finding_id}")
    async def get_patch(scan_id: str, finding_id: str):
        """Get patch suggestion for a finding"""
        findings_data = finding_manager.get_findings(scan_id)
        
        finding_data = None
        for f in findings_data:
            if hasattr(f, 'id') and f.id == finding_id:
                finding_data = f
                break
        
        if not finding_data:
            raise HTTPException(status_code=404, detail="Finding not found")
        
        patch = patch_suggester.suggest(finding_data)
        
        return {
            "scan_id": scan_id,
            "finding_id": finding_id,
            "patch": patch
        }
    
    @app.get("/api/history")
    async def get_history():
        """Get scan history"""
        history = scanner.get_scan_history()
        return {"scans": history, "total": len(history)}
    
    @app.post("/api/export/{scan_id}")
    async def export_scan(scan_id: str, request: ExportRequest):
        """Export scan report"""
        status = scanner.get_scan_status(scan_id)
        
        if not status:
            raise HTTPException(status_code=404, detail="Scan not found")
        
        findings = scanner.get_findings(scan_id)
        
        # Build report
        report = {
            "scan_id": scan_id,
            "target_url": status.status,
            "status": status.status.value if hasattr(status.status, 'value') else status.status,
            "started_at": status.started_at.isoformat() if status.started_at else None,
            "completed_at": status.completed_at.isoformat() if status.completed_at else None,
            "findings": []
        }
        
        for finding in findings:
            finding_dict = {
                "id": finding.id,
                "title": finding.title,
                "description": finding.description,
                "severity": finding.severity.value if hasattr(finding.severity, 'value') else finding.severity,
                "module": finding.module.value if hasattr(finding.module, 'value') else finding.module,
                "affected_url": finding.affected_url,
                "evidence": finding.evidence,
                "remediation": finding.remediation,
                "references": finding.references
            }
            
            if request.include_poc:
                finding_data = None
                for f in finding_manager.get_findings(scan_id):
                    if hasattr(f, 'id') and f.id == finding.id:
                        finding_data = f
                        break
                if finding_data:
                    finding_dict["poc"] = poc_generator.generate(finding_data)
            
            if request.include_patch:
                finding_data = None
                for f in finding_manager.get_findings(scan_id):
                    if hasattr(f, 'id') and f.id == finding.id:
                        finding_data = f
                        break
                if finding_data:
                    finding_dict["patch"] = patch_suggester.suggest(finding_data)
            
            report["findings"].append(finding_dict)
        
        # Format output
        if request.format == "json":
            return JSONResponse(content=report, media_type="application/json")
        elif request.format == "markdown":
            md = f"# Security Scan Report\n\n"
            md += f"**Scan ID**: {scan_id}\n"
            md += f"**Target**: {status.status}\n"
            md += f"**Status**: {status.status.value if hasattr(status.status, 'value') else status.status}\n\n"
            md += f"## Findings ({len(findings)})\n\n"
            
            for f in report["findings"]:
                md += f"### {f['title']}\n"
                md += f"**Severity**: {f['severity']}\n\n"
                md += f"{f['description']}\n\n"
            
            return MarkdownResponse(content=md, media_type="text/markdown")
        else:
            return JSONResponse(content=report)
    
    # WebSocket for real-time updates
    @app.websocket("/ws/scan/{scan_id}")
    async def websocket_scan(websocket: WebSocket, scan_id: str):
        """WebSocket for real-time scan progress"""
        await websocket.accept()
        
        try:
            # Send initial status
            progress = scanner.get_scan_status(scan_id)
            if progress:
                await websocket.send_json({
                    "type": "progress",
                    "data": progress.dict()
                })
            
            # Note: For real-time updates, you'd need to register a callback
            # This is a simplified version
            
        except WebSocketDisconnect:
            logger.info(f"WebSocket disconnected for scan {scan_id}")
    
    return app


# Create app instance
app = create_app()


if __name__ == "__main__":
    import uvicorn
    
    settings = get_settings()
    uvicorn.run(
        "main:app",
        host=settings.host,
        port=settings.port,
        reload=settings.debug
    )

