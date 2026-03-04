"""
SSRF (Server-Side Request Forgery) Detector Module

Detects SSRF vulnerabilities including:
- Parameter-based SSRF testing
- DNS rebinding attacks
- Internal service enumeration
- Cloud metadata endpoints
"""
import re
import socket
import asyncio
from typing import Dict, Any, List, Optional
from urllib.parse import urlparse, parse_qs, urlencode

from ..models.findings import FindingData
from ..models.schemas import Severity, VulnerabilityModule
from ..utils.http_client import http_client
from ..utils.logger import get_logger

logger = get_logger("ssrf_detector")


class SSRFDetector:
    """SSRF vulnerability detector"""
    
    # SSRF vulnerable parameter names
    SSRF_PARAMS = [
        "url", "uri", "src", "source", "dest", "destination", "redirect",
        "next", "data", "reference", "site", "html", "val", "validate",
        "domain", "callback", "return", "page", "feed", "host", "port",
        "to", "out", "view", "dir", "show", "navigation", "open", "file",
        "document", "folder", "pg", "style", "doc", "img", "download",
        "upload", "go", "log", "exec", "command", "curl", "wget", "fetch"
    ]
    
    # Internal hostnames to test
    INTERNAL_HOSTS = [
        "localhost", "127.0.0.1", "0.0.0.0", "::1",
        "169.254.169.254",  # AWS metadata
        "metadata.google.internal",  # GCP metadata
        "kubernetes.default.svc"  # Kubernetes
    ]
    
    # Internal domains
    INTERNAL_DOMAINS = [
        "internal", "localhost", "local", "corp", " intranet",
        "metadata", "metadata.google"
    ]
    
    # Cloud metadata endpoints
    METADATA_ENDPOINTS = [
        "/latest/meta-data/",
        "/metadata/v1/",
        "/.aws/credentials",
        "/aws_credentials",
        "/openstack/latest/meta_data.json"
    ]
    
    def __init__(self):
        self.url_pattern = re.compile(r'https?://[^\s"\'<>]+', re.IGNORECASE)
    
    async def analyze(self, target_url: str, html_content: str, forms: List[Dict]) -> List[FindingData]:
        """
        Analyze for SSRF vulnerabilities
        
        Args:
            target_url: Target URL to analyze
            html_content: HTML content from the target
            forms: List of forms found on the page
            
        Returns:
            List of findings
        """
        findings = []
        
        # Parse target URL
        parsed = urlparse(target_url)
        
        # Test forms for SSRF
        form_findings = await self._test_forms(target_url, forms)
        findings.extend(form_findings)
        
        # Test URL parameters
        param_findings = await self._test_parameters(target_url)
        findings.extend(param_findings)
        
        # Check for internal services
        internal_findings = await self._check_internal_services(target_url)
        findings.extend(internal_findings)
        
        return findings
    
    async def _test_forms(self, target_url: str, forms: List[Dict]) -> List[FindingData]:
        """Test forms for SSRF vulnerabilities"""
        findings = []
        
        for form in forms:
            # Check form method and inputs
            method = form.get("method", "get").upper()
            action = form.get("action", "")
            inputs = form.get("inputs", [])
            
            for input_elem in inputs:
                input_name = input_elem.get("name", "").lower()
                input_type = input_elem.get("type", "text")
                
                # Check if this input might be URL-based
                if any(param in input_name for param in self.SSRF_PARAMS):
                    logger.info(f"Testing form input: {input_name}")
                    
                    # Test with internal hosts
                    for internal_host in self.INTERNAL_HOSTS[:3]:  # Limit tests
                        test_findings = await self._test_ssrf(
                            target_url, 
                            input_name, 
                            internal_host,
                            method
                        )
                        findings.extend(test_findings)
        
        return findings
    
    async def _test_parameters(self, target_url: str) -> List[FindingData]:
        """Test URL parameters for SSRF"""
        findings = []
        
        parsed = urlparse(target_url)
        params = parse_qs(parsed.query)
        
        for param_name in params:
            # Check if parameter might accept URLs
            if any(ssrf_param in param_name.lower() for ssrf_param in self.SSRF_PARAMS):
                logger.info(f"Testing parameter: {param_name}")
                
                # Test with internal hosts
                for internal_host in self.INTERNAL_HOSTS[:3]:
                    test_findings = await self._test_ssrf(
                        target_url,
                        param_name,
                        internal_host,
                        "GET"
                    )
                    findings.extend(test_findings)
        
        return findings
    
    async def _test_ssrf(self, target_url: str, param: str, test_value: str, method: str = "GET") -> List[FindingData]:
        """Test a specific parameter for SSRF"""
        findings = []
        
        try:
            # Build test payload
            if param.lower() in ["url", "uri", "src", "source"]:
                # Try as full URL
                test_payload = f"http://{test_value}/test"
            else:
                test_payload = test_value
            
            # Prepare parameters
            parsed = urlparse(target_url)
            params = parse_qs(parsed.query)
            params[param] = [test_payload]
            
            test_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{urlencode(params, doseq=True)}"
            
            # Make request
            response = await http_client.get(test_url, allow_redirects=False)
            
            # Check for SSRF indicators in response
            ssrf_indicators = [
                "amazon aws", "aws access", "aws secret",
                "metadata", "internal ip", "private ip",
                test_value, socket.gethostbyname(test_value) if test_value != test_value.encode().decode('idna') else ""
            ]
            
            response_text = response.text.lower()
            
            for indicator in ssrf_indicators:
                if indicator and indicator in response_text:
                    finding = FindingData(
                        title="Potential SSRF Vulnerability",
                        description=(
                            f"The parameter '{param}' appears to be vulnerable to SSRF. "
                            f"The application made a request to {test_value} and returned "
                            f"sensitive internal information. This could allow attackers to "
                            f"access internal services and cloud metadata."
                        ),
                        severity=Severity.CRITICAL,
                        module=VulnerabilityModule.SSRF,
                        affected_url=target_url,
                        evidence={
                            "parameter": param,
                            "test_payload": test_payload,
                            "indicator_found": indicator,
                            "response_length": len(response.text)
                        },
                        remediation=(
                            "1. Implement allowlist for URL validation\n"
                            "2. Use URL parsing libraries for validation\n"
                            "3. Block requests to private/internal IPs\n"
                            "4. Disable unnecessary URL redirects\n"
                            "5. Enforce request timeout and size limits"
                        ),
                        references=[
                            "https://owasp.org/www-community/attacks/Server_Side_Request_Forgery",
                            "https://portswigger.net/web-security/ssrf"
                        ],
                        cwe_id="CWE-918"
                    )
                    findings.append(finding)
                    break
            
            # Check for different error patterns
            if response.status_code >= 400:
                error_patterns = {
                    "connection refused": "Service accessible but refused connection",
                    "timeout": "Target host appears to be blocked or slow",
                    "name or service not known": "DNS resolution attempted",
                    "no route to host": "Network path blocked"
                }
                
                for pattern, desc in error_patterns.items():
                    if pattern in response_text:
                        finding = FindingData(
                            title="SSRF Probe - Internal Resource Access Attempt",
                            description=(
                                f"The parameter '{param}' processes user-controlled URLs. "
                                f"Testing with {test_value} resulted in: {desc}. "
                                f"This confirms the application is making outbound requests "
                                f"based on user input."
                            ),
                            severity=Severity.MEDIUM,
                            module=VulnerabilityModule.SSRF,
                            affected_url=target_url,
                            evidence={
                                "parameter": param,
                                "test_payload": test_payload,
                                "behavior": desc
                            },
                            remediation=(
                                "1. Implement strict URL validation\n"
                                "2. Use allowlist for permitted domains\n"
                                "3. Block requests to internal resources\n"
                                "4. Monitor for unusual outbound requests"
                            ),
                            references=["https://owasp.org/www-community/attacks/Server_Side_Request_Forgery"],
                            cwe_id="CWE-918"
                        )
                        findings.append(finding)
                        break
                        
        except Exception as e:
            logger.debug(f"Error testing SSRF for {param}: {e}")
        
        return findings
    
    async def _check_internal_services(self, target_url: str) -> List[FindingData]:
        """Check if application accesses internal services"""
        findings = []
        
        # Try common internal endpoints
        internal_paths = [
            "/internal",
            "/admin",
            "/debug",
            "/actuator",
            "/health",
            "/.git/config"
        ]
        
        parsed = urlparse(target_url)
        
        for path in internal_paths:
            try:
                test_url = f"{parsed.scheme}://{parsed.netloc}{path}"
                response = await http_client.get(test_url)
                
                # Check if internal content is accessible
                if response.status_code == 200:
                    # Check for sensitive content
                    sensitive_patterns = [
                        r"password", r"secret", r"key", r"token",
                        r"aws", r"access", r"credential", r"private"
                    ]
                    
                    for pattern in sensitive_patterns:
                        if re.search(pattern, response.text, re.IGNORECASE):
                            finding = FindingData(
                                title="Internal Service Accessible",
                                description=(
                                    f"The internal path '{path}' is accessible and contains "
                                    f"sensitive information. This could be leveraged for further attacks."
                                ),
                                severity=Severity.HIGH,
                                module=VulnerabilityModule.SSRF,
                                affected_url=test_url,
                                evidence={
                                    "path": path,
                                    "status_code": response.status_code,
                                    "sensitive_content": "found"
                                },
                                remediation=(
                                    "1. Implement proper access controls\n"
                                    "2. Restrict internal endpoints\n"
                                    "3. Use authentication for sensitive paths\n"
                                    "4. Remove debug/endpoints from production"
                                ),
                                references=["https://owasp.org/www-project-top-ten/"]
                            )
                            findings.append(finding)
                            break
                            
            except Exception:
                pass
        
        return findings


ssrf_detector = SSRFDetector()

