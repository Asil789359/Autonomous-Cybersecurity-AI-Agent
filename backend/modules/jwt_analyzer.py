"""
JWT Security Analyzer Module

Detects vulnerabilities in JWT implementation including:
- Algorithm confusion attacks (RS256 → HS256)
- None algorithm exploitation
- Key confusion detection
- Weak secret usage
"""
import re
import base64
import json
from typing import Dict, Any, List, Optional
from urllib.parse import urlparse

import jwt
from jwt import PyJWKClient, PyJWKClientError

from ..models.findings import FindingData
from ..models.schemas import Severity, VulnerabilityModule
from ..utils.http_client import http_client
from ..utils.logger import get_logger

logger = get_logger("jwt_analyzer")


class JWTAnalyzer:
    """JWT vulnerability analyzer"""
    
    # Known weak JWT secrets
    COMMON_SECRETS = [
        "secret", "key", "password", "123456", "admin", "root",
        "jwt", "token", "auth", "access", "test", "demo"
    ]
    
    def __init__(self):
        self.jwt_pattern = re.compile(
            r'eyJ[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*',
            re.IGNORECASE
        )
    
    async def analyze(self, target_url: str, cookies: Dict[str, str], headers: Dict[str, str]) -> List[FindingData]:
        """
        Analyze JWT implementation for vulnerabilities
        
        Args:
            target_url: Target URL to analyze
            cookies: Cookies from the target
            headers: Headers from the target
            
        Returns:
            List of findings
        """
        findings = []
        
        # Extract JWT tokens from cookies and headers
        tokens = self._extract_tokens(cookies, headers)
        
        if not tokens:
            logger.info(f"No JWT tokens found at {target_url}")
            return findings
        
        logger.info(f"Analyzing {len(tokens)} JWT token(s)")
        
        for token in tokens:
            # Analyze each token
            token_findings = await self._analyze_token(token, target_url)
            findings.extend(token_findings)
        
        return findings
    
    def _extract_tokens(self, cookies: Dict[str, str], headers: Dict[str, str]) -> List[str]:
        """Extract JWT tokens from cookies and headers"""
        tokens = []
        
        # Check cookies for JWT
        for name, value in cookies.items():
            if self.jwt_pattern.search(value):
                tokens.append(value)
                logger.debug(f"JWT found in cookie: {name}")
        
        # Check headers for JWT
        auth_header = headers.get("Authorization", "") or headers.get("authorization", "")
        if auth_header:
            # Bearer token
            if auth_header.lower().startswith("bearer "):
                token = auth_header[7:]
                if self.jwt_pattern.search(token):
                    tokens.append(token)
                    logger.debug("JWT found in Authorization header")
        
        return tokens
    
    async def _analyze_token(self, token: str, target_url: str) -> List[FindingData]:
        """Analyze a single JWT token for vulnerabilities"""
        findings = []
        
        try:
            # Decode header without verification
            header = jwt.get_unverified_header(token)
            algorithm = header.get("alg", "").upper()
            
            logger.debug(f"Token algorithm: {algorithm}")
            
            # Check for None algorithm
            if algorithm == "NONE" or algorithm == "none":
                finding = FindingData(
                    title="JWT None Algorithm Exploitation",
                    description=(
                        "The JWT token uses the 'none' algorithm, which allows attackers to "
                        "bypass signature verification entirely. This is a critical "
                        "vulnerability that can lead to complete authentication bypass."
                    ),
                    severity=Severity.CRITICAL,
                    module=VulnerabilityModule.JWT,
                    affected_url=target_url,
                    evidence={"algorithm": "NONE", "token_preview": token[:50] + "..."},
                    remediation=(
                        "1. Reject tokens with 'none' algorithm\n"
                        "2. Explicitly specify and validate the expected algorithm\n"
                        "3. Use strong algorithms like RS256 or ES256\n"
                        "4. Implement algorithm verification in JWT library"
                    ),
                    references=[
                        "https://auth0.com/blog/critical-vulnerabilities-in-json-web-token-libraries/",
                        "https://owasp.org/www-project-web-security-testing-guide/"
                    ],
                    cwe_id="CWE-347"
                )
                findings.append(finding)
            
            # Check for HS256 with weak secret potential
            if algorithm == "HS256":
                # Try to verify with common secrets
                for secret in self.COMMON_SECRETS:
                    try:
                        jwt.decode(token, secret, algorithms=["HS256"])
                        finding = FindingData(
                            title="JWT Weak Secret Detected",
                            description=(
                                f"The JWT token can be verified using the common secret '{secret}'. "
                                "This indicates the application is using a weak or default secret "
                                "that can be easily guessed or brute-forced."
                            ),
                            severity=Severity.HIGH,
                            module=VulnerabilityModule.JWT,
                            affected_url=target_url,
                            evidence={
                                "algorithm": "HS256",
                                "weak_secret_found": secret,
                                "token_preview": token[:50] + "..."
                            },
                            remediation=(
                                "1. Use a strong, randomly generated secret\n"
                                "2. Use RS256 or ES256 asymmetric algorithms\n"
                                "3. Store secrets securely in environment variables\n"
                                "4. Implement proper key management"
                            ),
                            references=[
                                "https://jwt.io/introduction/",
                                "https://owasp.org/www-project-top-ten/"
                            ],
                            cwe_id="CWE-798"
                        )
                        findings.append(finding)
                        break
                    except jwt.InvalidSignatureError:
                        continue
                    except Exception:
                        continue
            
            # Check for RS256 to HS256 confusion
            if algorithm == "RS256":
                finding = FindingData(
                    title="Potential JWT Algorithm Confusion (RS256→HS256)",
                    description=(
                        "The token uses RS256 algorithm which could potentially be exploited "
                        "via algorithm confusion attacks if the public key is mishandled. "
                        "An attacker could convert RS256 to HS256 and sign with the public key."
                    ),
                    severity=Severity.MEDIUM,
                    module=VulnerabilityModule.JWT,
                    affected_url=target_url,
                    evidence={
                        "algorithm": "RS256",
                        "warning": "Monitor for algorithm confusion attacks"
                    },
                    remediation=(
                        "1. Ensure public keys are not used as HMAC secrets\n"
                        "2. Use 'kid' (key ID) header to select correct key\n"
                        "3. Consider using ES256 for better security\n"
                        "4. Implement proper key validation"
                    ),
                    references=[
                        "https://auth0.com/blog/critical-vulnerabilities-in-json-web-token-libraries/"
                    ],
                    cwe_id="CWE-347"
                )
                findings.append(finding)
            
            # Check for missing expiration
            payload = jwt.decode(token, options={"verify_signature": False})
            if "exp" not in payload:
                finding = FindingData(
                    title="JWT Missing Expiration Claim",
                    description=(
                        "The JWT token does not have an expiration ('exp') claim. "
                        "This means tokens never expire, increasing the impact if they "
                        "are compromised."
                    ),
                    severity=Severity.MEDIUM,
                    module=VulnerabilityModule.JWT,
                    affected_url=target_url,
                    evidence={
                        "claims": list(payload.keys()),
                        "missing_claim": "exp"
                    },
                    remediation=(
                        "1. Always include 'exp' expiration claim\n"
                        "2. Set reasonable expiration times\n"
                        "3. Implement token refresh mechanisms\n"
                        "4. Store last-used timestamp for audit"
                    ),
                    references=["https://jwt.io/introduction/"],
                    cwe_id="CWE-613"
                )
                findings.append(finding)
            
            # Check for missing issuer/audience
            if "iss" not in payload or "aud" not in payload:
                finding = FindingData(
                    title="JWT Missing Issuer/Audience Claims",
                    description=(
                        "The JWT token lacks 'iss' (issuer) and/or 'aud' (audience) claims. "
                        "These claims help validate token origin and intended recipient."
                    ),
                    severity=Severity.LOW,
                    module=VulnerabilityModule.JWT,
                    affected_url=target_url,
                    evidence={"claims": list(payload.keys())},
                    remediation=(
                        "1. Include 'iss' claim to identify the issuer\n"
                        "2. Include 'aud' claim to specify intended recipient\n"
                        "3. Validate both claims during verification"
                    ),
                    references=["https://jwt.io/introduction/"]
                )
                findings.append(finding)
                
        except Exception as e:
            logger.error(f"Error analyzing JWT token: {e}")
        
        return findings


jwt_analyzer = JWTAnalyzer()

