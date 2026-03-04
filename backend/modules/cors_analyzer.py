"""
CORS (Cross-Origin Resource Sharing) Misconfiguration Analyzer

Detects CORS vulnerabilities including:
- Origin reflection
- Wildcard origin with credentials
- Improper Access-Control-Allow-Credentials
- Missing or insecure CORS headers
"""
import re
from typing import Dict, Any, List, Optional
from urllib.parse import urlparse

from ..models.findings import FindingData
from ..models.schemas import Severity, VulnerabilityModule
from ..utils.http_client import http_client
from ..utils.logger import get_logger

logger = get_logger("cors_analyzer")


class CORSAnalyzer:
    """CORS misconfiguration analyzer"""
    
    # Dangerous origin patterns
    DANGEROUS_ORIGINS = [
        "null", "null",  # null origin
        "*",  # wildcard
        "http://*",
        "https://*",
    ]
    
    def __init__(self):
        self.test_origins = [
            "https://evil.com",
            "http://localhost",
            "http://127.0.0.1",
            "null",
            "https://attacker.com",
            "https://subdomain.target.com",
            "https://target.com.evil.com"
        ]
    
    async def analyze(self, target_url: str, headers: Dict[str, str]) -> List[FindingData]:
        """
        Analyze CORS configuration
        
        Args:
            target_url: Target URL to analyze
            headers: Response headers from the target
            
        Returns:
            List of findings
        """
        findings = []
        
        # First, check existing CORS headers
        header_findings = self._analyze_existing_headers(target_url, headers)
        findings.extend(header_findings)
        
        # Test with custom origins
        origin_findings = await self._test_custom_origins(target_url)
        findings.extend(origin_findings)
        
        return findings
    
    def _analyze_existing_headers(self, target_url: str, headers: Dict[str, str]) -> List[FindingData]:
        """Analyze existing CORS headers"""
        findings = []
        
        # Normalize headers to lowercase
        headers_lower = {k.lower(): v for k, v in headers.items()}
        
        allow_origin = headers_lower.get("access-control-allow-origin", "")
        allow_credentials = headers_lower.get("access-control-allow-credentials", "")
        allow_methods = headers_lower.get("access-control-allow-methods", "")
        allow_headers = headers_lower.get("access-control-allow-headers", "")
        expose_headers = headers_lower.get("access-control-expose-headers", "")
        
        # Check for wildcard origin with credentials
        if allow_origin == "*" and allow_credentials.lower() == "true":
            finding = FindingData(
                title="CORS Wildcard Origin with Credentials",
                description=(
                    "The server allows all origins (*) with Access-Control-Allow-Credentials=true. "
                    "This is a critical misconfiguration as browsers will block credentials "
                    "transmission to wildcard origins. This creates a false sense of security."
                ),
                severity=Severity.CRITICAL,
                module=VulnerabilityModule.CORS,
                affected_url=target_url,
                evidence={
                    "access-control-allow-origin": allow_origin,
                    "access-control-allow-credentials": allow_credentials
                },
                remediation=(
                    "1. Remove Access-Control-Allow-Credentials=true when using wildcard\n"
                    "2. Use explicit origin whitelist instead of wildcard\n"
                    "3. Implement proper origin validation\n"
                    "4. Consider using CORS only for public endpoints"
                ),
                references=[
                    "https://portswigger.net/web-security/cors",
                    "https://owasp.org/www-community/attacks/CORS"
                ],
                cwe_id="CWE-346"
            )
            findings.append(finding)
        
        # Check for null origin
        if allow_origin.lower() == "null":
            finding = FindingData(
                title="CORS Dangerous 'null' Origin Allowed",
                description=(
                    "The server allows the 'null' origin. This can be exploited using "
                    "various techniques like data: URLs, sandboxed iframes, or "
                    "file: URLs to bypass CORS restrictions."
                ),
                severity=Severity.HIGH,
                module=VulnerabilityModule.CORS,
                affected_url=target_url,
                evidence={
                    "access-control-allow-origin": allow_origin
                },
                remediation=(
                    "1. Remove 'null' from allowed origins\n"
                    "2. Use explicit whitelist of allowed origins\n"
                    "3. Validate Origin header against allowlist"
                ),
                references=["https://portswigger.net/web-security/cors"],
                cwe_id="CWE-346"
            )
            findings.append(finding)
        
        # Check for missing CORS headers entirely
        if not allow_origin:
            # Not necessarily a vulnerability, but note it
            logger.debug(f"No CORS headers found at {target_url}")
        
        # Check for insecure methods allowed
        if allow_methods:
            dangerous_methods = ["PUT", "DELETE", "PATCH", "TRACE", "CONNECT"]
            allowed = [m.strip().upper() for m in allow_methods.split(",")]
            
            for method in dangerous_methods:
                if method in allowed:
                    finding = FindingData(
                        title="CORS Allows Dangerous HTTP Methods",
                        description=(
                            f"The server allows the dangerous HTTP method '{method}' via CORS. "
                            "This can increase the impact of cross-origin attacks."
                        ),
                        severity=Severity.MEDIUM,
                        module=VulnerabilityModule.CORS,
                        affected_url=target_url,
                        evidence={
                            "access-control-allow-methods": allow_methods
                        },
                        remediation=(
                            "1. Only allow necessary HTTP methods\n"
                            "2. Restrict CORS to read-only methods for public APIs\n"
                            "3. Implement CSRF protection for state-changing operations"
                        ),
                        references=["https://portswigger.net/web-security/cors"]
                    )
                    findings.append(finding)
        
        # Check for sensitive headers exposure
        if expose_headers:
            sensitive_headers = ["authorization", "cookie", "x-api-key", "x-auth-token"]
            exposed = [h.strip().lower() for h in expose_headers.split(",")]
            
            for header in sensitive_headers:
                if header in exposed:
                    finding = FindingData(
                        title="CORS Exposes Sensitive Headers",
                        description=(
                            f"The server exposes sensitive header '{header}' to cross-origin "
                            "requests via Access-Control-Expose-Headers. This can leak "
                            "authentication credentials or sensitive data."
                        ),
                        severity=Severity.MEDIUM,
                        module=VulnerabilityModule.CORS,
                        affected_url=target_url,
                        evidence={
                            "access-control-expose-headers": expose_headers,
                            "exposed_header": header
                        },
                        remediation=(
                            "1. Only expose necessary headers\n"
                            "2. Avoid exposing authentication headers\n"
                            "3. Use separate endpoints for different CORS policies"
                        ),
                        references=["https://portswigger.net/web-security/cors"],
                        cwe_id="CWE-346"
                    )
                    findings.append(finding)
        
        return findings
    
    async def _test_custom_origins(self, target_url: str) -> List[FindingData]:
        """Test CORS with custom origin headers"""
        findings = []
        
        parsed = urlparse(target_url)
        
        # Test with OPTIONS (preflight) and GET
        for test_origin in self.test_origins:
            try:
                # Test preflight request
                options_headers = {
                    "Origin": test_origin,
                    "Access-Control-Request-Method": "GET",
                    "Access-Control-Request-Headers": "Content-Type"
                }
                
                options_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
                options_response = await http_client.options(options_url, headers=options_headers)
                
                # Check if origin is reflected
                acao = options_response.headers.get("Access-Control-Allow-Origin", "")
                acac = options_response.headers.get("Access-Control-Allow-Credentials", "")
                
                # Origin reflection
                if acao.lower() == test_origin.lower() or acao == "*":
                    # Check if this is dangerous
                    if test_origin in ["null", "*"] or test_origin.startswith("http://"):
                        severity = Severity.HIGH if acac.lower() == "true" else Severity.MEDIUM
                        
                        finding = FindingData(
                            title=f"CORS Origin Reflection - {test_origin}",
                            description=(
                                f"The server reflects the Origin header '{test_origin}' in "
                                f"Access-Control-Allow-Origin. This allows any website to "
                                f"make cross-origin requests to this endpoint."
                            ),
                            severity=severity,
                            module=VulnerabilityModule.CORS,
                            affected_url=target_url,
                            evidence={
                                "test_origin": test_origin,
                                "access-control-allow-origin": acao,
                                "access-control-allow-credentials": acac,
                                "tested_url": options_url
                            },
                            remediation=(
                                "1. Implement strict origin whitelist\n"
                                "2. Validate Origin header server-side\n"
                                "3. Don't rely solely on Origin header for security\n"
                                "4. Use CORS for intended cross-origin access only"
                            ),
                            references=[
                                "https://portswigger.net/web-security/cors",
                                "https://owasp.org/www-community/attacks/CORS"
                            ],
                            cwe_id="CWE-346"
                        )
                        findings.append(finding)
                        break  # Only report one origin reflection
                
                # Test GET request with origin
                get_headers = {"Origin": test_origin}
                get_response = await http_client.get(target_url, headers=get_headers)
                
                acao_get = get_response.headers.get("Access-Control-Allow-Origin", "")
                
                # Check if origin is reflected in simple request
                if acao_get.lower() == test_origin.lower() and test_origin != "null":
                    finding = FindingData(
                        title=f"CORS Simple Request Origin Reflection",
                        description=(
                            f"The server reflects the Origin header '{test_origin}' in "
                            f"simple (GET) cross-origin requests. This could allow "
                            f"data theft from the vulnerable endpoint."
                        ),
                        severity=Severity.MEDIUM,
                        module=VulnerabilityModule.CORS,
                        affected_url=target_url,
                        evidence={
                            "test_origin": test_origin,
                            "response_acao": acao_get
                        },
                        remediation=(
                            "1. Implement strict origin allowlist\n"
                            "2. Validate all origins against known good list\n"
                            "3. Consider API keys or tokens for API access"
                        ),
                        references=["https://portswigger.net/web-security/cors"],
                        cwe_id="CWE-346"
                    )
                    findings.append(finding)
                    break
                    
            except Exception as e:
                logger.debug(f"Error testing CORS with origin {test_origin}: {e}")
        
        return findings


cors_analyzer = CORSAnalyzer()

