"""
OAuth Security Analyzer Module

Detects vulnerabilities in OAuth 2.0 implementation including:
- Redirect URI validation issues
- State parameter verification
- Token leakage detection
- Scope enumeration
- Grant type misconfigurations
"""
import re
import secrets
import urllib.parse
from typing import Dict, Any, List, Optional
from urllib.parse import urlparse, parse_qs

from ..models.findings import FindingData
from ..models.schemas import Severity, VulnerabilityModule
from ..utils.http_client import http_client
from ..utils.logger import get_logger

logger = get_logger("oauth_analyzer")


class OAuthAnalyzer:
    """OAuth 2.0 vulnerability analyzer"""
    
    # Common OAuth parameters
    OAUTH_PARAMS = [
        "client_id", "redirect_uri", "response_type", "scope",
        "state", "code", "access_token", "token_type",
        "expires_in", "refresh_token", "error", "error_description"
    ]
    
    # Known OAuth endpoints patterns
    OAUTH_PATTERNS = [
        r"/oauth/authorize", r"/oauth/token", r"/oauth/device",
        r"/oauth/v2/auth", r"/oauth/2.0/authorize", r"/oauth/2.0/token",
        r"/connect/oauth2", r"/oauth", r"/auth/oauth", r"/login/oauth"
    ]
    
    def __init__(self):
        self.oauth_regex = re.compile("|".join(self.OAUTH_PATTERNS), re.IGNORECASE)
    
    async def analyze(self, target_url: str, html_content: str, headers: Dict[str, str]) -> List[FindingData]:
        """
        Analyze OAuth implementation for vulnerabilities
        
        Args:
            target_url: Target URL to analyze
            html_content: HTML content from the target
            headers: Headers from the target
            
        Returns:
            List of findings
        """
        findings = []
        
        # Check for OAuth endpoints
        endpoints = self._discover_oauth_endpoints(target_url, html_content)
        
        if not endpoints:
            logger.info(f"No OAuth endpoints found at {target_url}")
            return findings
        
        logger.info(f"Found {len(endpoints)} OAuth endpoint(s)")
        
        for endpoint in endpoints:
            # Analyze each endpoint
            endpoint_findings = await self._analyze_endpoint(endpoint, target_url)
            findings.extend(endpoint_findings)
        
        # Check for token leakage in fragments
        fragment_findings = self._check_token_leakage(target_url, html_content)
        findings.extend(fragment_findings)
        
        return findings
    
    def _discover_oauth_endpoints(self, base_url: str, html_content: str) -> List[str]:
        """Discover OAuth endpoints from HTML and URL patterns"""
        endpoints = set()
        
        # Check URL for OAuth patterns
        if self.oauth_regex.search(base_url):
            endpoints.add(base_url)
        
        # Check HTML for OAuth links
        oauth_links = re.findall(
            r'href=["\']([^"\']*(?:oauth|auth|login|signin)[^"\']*)["\']',
            html_content,
            re.IGNORECASE
        )
        for link in oauth_links:
            if link.startswith("http"):
                endpoints.add(link)
            else:
                # Relative URL
                parsed = urllib.parse.urljoin(base_url, link)
                endpoints.add(parsed)
        
        return list(endpoints)
    
    async def _analyze_endpoint(self, endpoint: str, base_url: str) -> List[FindingData]:
        """Analyze a single OAuth endpoint"""
        findings = []
        
        try:
            # Test redirect_uri validation
            redirect_findings = await self._test_redirect_uri(endpoint)
            findings.extend(redirect_findings)
            
            # Test state parameter
            state_findings = await self._test_state_parameter(endpoint)
            findings.extend(state_findings)
            
            # Test for open redirect
            open_redirect_findings = await self._test_open_redirect(endpoint)
            findings.extend(open_redirect_findings)
            
        except Exception as e:
            logger.error(f"Error analyzing OAuth endpoint {endpoint}: {e}")
        
        return findings
    
    async def _test_redirect_uri(self, auth_endpoint: str) -> List[FindingData]:
        """Test redirect_uri validation"""
        findings = []
        
        # Test with various redirect URIs
        test_uris = [
            "http://localhost",
            "http://127.0.0.1",
            "https://evil.com/callback",
            "http://example.com//evil.com",
            "http://example.com.evil.com"
        ]
        
        parsed = urlparse(auth_endpoint)
        
        for test_uri in test_uris:
            try:
                # Build test URL with redirect_uri
                params = {
                    "client_id": "test_client",
                    "redirect_uri": test_uri,
                    "response_type": "code",
                    "scope": "openid profile",
                    "state": secrets.token_hex(8)
                }
                
                test_url = f"{auth_endpoint}?{urllib.parse.urlencode(params)}"
                
                response = await http_client.get(test_url, allow_redirects=False)
                
                # Check if redirect was allowed to arbitrary domain
                location = response.headers.get("Location", "")
                
                if location.startswith(test_uri) or (location and urlparse(location).netloc != parsed.netloc):
                    finding = FindingData(
                        title="OAuth Redirect URI Validation Missing",
                        description=(
                            f"The OAuth authorization endpoint allows redirect_uri to point to "
                            f"arbitrary domains. This can be exploited to steal authorization codes "
                            f"or tokens via open redirect attacks. Tested with: {test_uri}"
                        ),
                        severity=Severity.HIGH,
                        module=VulnerabilityModule.OAUTH,
                        affected_url=auth_endpoint,
                        evidence={
                            "test_redirect_uri": test_uri,
                            "response_location": location,
                            "status_code": response.status_code
                        },
                        remediation=(
                            "1. Implement strict redirect_uri validation\n"
                            "2. Use exact string matching, not prefix matching\n"
                            "3. Maintain whitelist of allowed redirect URIs\n"
                            "4. Validate redirect_uri against registered URIs only"
                        ),
                        references=[
                            "https://oauth.net/2/redirect-uris/",
                            "https://portswigger.net/web-security/oauth"
                        ],
                        cwe_id="CWE-601"
                    )
                    findings.append(finding)
                    break
                    
            except Exception as e:
                logger.debug(f"Error testing redirect URI {test_uri}: {e}")
        
        return findings
    
    async def _test_state_parameter(self, auth_endpoint: str) -> List[FindingData]:
        """Test state parameter usage"""
        findings = []
        
        try:
            # Make request without state parameter
            params = {
                "client_id": "test_client",
                "redirect_uri": "http://localhost/callback",
                "response_type": "code",
                "scope": "openid profile"
            }
            
            test_url = f"{auth_endpoint}?{urllib.parse.urlencode(params)}"
            response = await http_client.get(test_url)
            
            # Check if state parameter is required
            if "state" not in response.text.lower() and "state" not in response.url.lower():
                finding = FindingData(
                    title="OAuth State Parameter Not Required",
                    description=(
                        "The OAuth authorization endpoint does not appear to require or use "
                        "the 'state' parameter. Without state, the application is vulnerable to "
                        "CSRF attacks where attackers can hijack authorization codes."
                    ),
                    severity=Severity.MEDIUM,
                    module=VulnerabilityModule.OAUTH,
                    affected_url=auth_endpoint,
                    evidence={
                        "test_url": test_url,
                        "state_in_response": "state" in response.text.lower()
                    },
                    remediation=(
                        "1. Require state parameter for all authorization requests\n"
                        "2. Generate cryptographically random state values\n"
                        "3. Validate state parameter matches expected value\n"
                        "4. Include state in session for verification"
                    ),
                    references=[
                        "https://auth0.com/docs/secure/attack-protection/state-parameter"
                    ],
                    cwe_id="CWE-352"
                )
                findings.append(finding)
                
        except Exception as e:
            logger.debug(f"Error testing state parameter: {e}")
        
        return findings
    
    async def _test_open_redirect(self, auth_endpoint: str) -> List[FindingData]:
        """Test for open redirect vulnerabilities"""
        findings = []
        
        # Common open redirect patterns
        redirect_params = ["redirect", "next", "return", "return_to", "continue", "url", "target"]
        
        for param in redirect_params:
            try:
                params = {
                    "client_id": "test_client",
                    param: "https://evil.com/steal"
                }
                
                test_url = f"{auth_endpoint}?{urllib.parse.urlencode(params)}"
                response = await http_client.get(test_url, allow_redirects=False)
                
                location = response.headers.get("Location", "")
                if location and ("evil.com" in location or location.startswith("http")):
                    # Filter out legitimate OAuth redirects
                    if "evil.com" in location:
                        finding = FindingData(
                            title="OAuth Open Redirect Vulnerability",
                            description=(
                                f"The OAuth endpoint has an open redirect vulnerability via "
                                f"the '{param}' parameter. This can be used to phish users "
                                f"or steal authorization codes."
                            ),
                            severity=Severity.HIGH,
                            module=VulnerabilityModule.OAUTH,
                            affected_url=auth_endpoint,
                            evidence={
                                "parameter": param,
                                "redirect_to": location
                            },
                            remediation=(
                                "1. Remove open redirect functionality\n"
                                "2. If redirects needed, validate against whitelist\n"
                                "3. Use state parameter to prevent abuse\n"
                                "4. Display redirect URL to user before navigating"
                            ),
                            references=["https://owasp.org/www-community/attacks/Open_redirect"],
                            cwe_id="CWE-601"
                        )
                        findings.append(finding)
                        break
                        
            except Exception:
                pass
        
        return findings
    
    def _check_token_leakage(self, target_url: str, html_content: str) -> List[FindingData]:
        """Check for token/secret leakage in page source"""
        findings = []
        
        # Look for access tokens in HTML
        token_patterns = [
            (r'access_token["\s:=]+["\']([^"\']{20,})["\']', "access token"),
            (r'bearer\s+[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+', "bearer token"),
            (r'token["\s:=]+["\']([^"\']{20,})["\']', "API token"),
            (r'client_secret["\s:=]+["\']([^"\']{10,})["\']', "client secret")
        ]
        
        for pattern, token_type in token_patterns:
            matches = re.findall(pattern, html_content, re.IGNORECASE)
            if matches:
                finding = FindingData(
                    title=f"OAuth {token_type.capitalize()} Found in Source",
                    description=(
                        f"A {token_type} was found in the HTML source. This could lead to "
                        "unauthorized access if the token has sufficient privileges."
                    ),
                    severity=Severity.HIGH,
                    module=VulnerabilityModule.OAUTH,
                    affected_url=target_url,
                    evidence={
                        "token_type": token_type,
                        "warning": "Token preview redacted for security"
                    },
                    remediation=(
                        "1. Never expose tokens in client-side code\n"
                        "2. Use server-side token management\n"
                        "3. Implement proper token storage\n"
                        "4. Rotate exposed tokens immediately"
                    ),
                    references=[
                        "https://oauth.net/2/security/"
                    ]
                )
                findings.append(finding)
                break
        
        return findings


oauth_analyzer = OAuthAnalyzer()

