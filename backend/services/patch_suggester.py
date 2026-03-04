"""
Patch Suggester Service

Provides remediation suggestions and secure code examples
"""
from typing import Dict, Any
from ..models.findings import FindingData
from ..models.schemas import VulnerabilityModule
from ..utils.logger import get_logger

logger = get_logger("patch_suggester")


class PatchSuggester:
    """Generate patch suggestions for vulnerabilities"""
    
    def suggest(self, finding: FindingData) -> str:
        """
        Generate patch suggestion for a finding
        
        Args:
            finding: The vulnerability finding
            
        Returns:
            Patch suggestion with code examples
        """
        module = finding.module.value if hasattr(finding.module, 'value') else finding.module
        
        if module == "jwt":
            return self._suggest_jwt_patch(finding)
        elif module == "oauth":
            return self._suggest_oauth_patch(finding)
        elif module == "ssrf":
            return self._suggest_ssrf_patch(finding)
        elif module == "cors":
            return self._suggest_cors_patch(finding)
        elif module == "graphql":
            return self._suggest_graphql_patch(finding)
        else:
            return self._suggest_generic_patch(finding)
    
    def _suggest_jwt_patch(self, finding: FindingData) -> str:
        """Suggest JWT patches"""
        title = finding.title.lower()
        
        if "none algorithm" in title:
            return '''# JWT None Algorithm Fix

## Problem
The application accepts JWT tokens with the "none" algorithm, allowing attackers to bypass signature verification.

## Solution

### 1. Reject None Algorithm (Recommended)
```python
import jwt

# Always specify allowed algorithms
ALLOWED_ALGORITHMS = ['RS256', 'ES256']

def verify_token(token: str) -> dict:
    try:
        # Explicitly specify and validate algorithm
        payload = jwt.decode(
            token,
            public_key,
            algorithms=ALLOWED_ALGORITHMS  # Never allow "none"
        )
        return payload
    except jwt.InvalidAlgorithmError:
        raise ValueError("Invalid algorithm specified")
```

### 2. Use Strong Algorithm Configuration
```python
# In your JWT library configuration
jwt_options = {
    "verify_signature": True,
    "verify_exp": True,
    "verify_nbf": True,
    "verify_iat": True,
    "verify_aud": False,
    "require_exp": True,
    "require_nbf": True,
    "require_iat": True,
    "require_aud": False,
    "algorithms": ["RS256", "ES256"]  # Only allow secure algorithms
}
```

## Best Practices
- Use RS256 (RSA) or ES256 (ECDSA) algorithms
- Never trust the algorithm specified in the token header
- Explicitly list allowed algorithms in decode()
- Implement proper key management'''
        
        elif "weak secret" in title:
            return '''# JWT Weak Secret Fix

## Problem
The JWT signing secret is weak or easily guessable.

## Solution

### 1. Use Strong Random Secret
```python
import secrets
import base64

# Generate a cryptographically secure secret
def generate_jwt_secret() -> str:
    return base64.b64encode(secrets.token_bytes(32)).decode()

# Store securely - use environment variables or secrets manager
JWT_SECRET = os.environ.get("JWT_SECRET")  # Must be at least 256 bits
```

### 2. Use Asymmetric Algorithms (Recommended)
```python
import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

# Generate key pair
private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
public_key = private_key.public_key()

# Sign with private key (RS256)
token = jwt.encode(payload, private_key, algorithm="RS256")

# Verify with public key
payload = jwt.decode(token, public_key, algorithms=["RS256"])
```

### 3. Store Secrets Securely
```python
# NEVER hardcode secrets
# Use environment variables or secrets manager
import os
import boto3

secrets_client = boto3.client('secretsmanager')
secret = secrets_client.get_secret_value(SecretId='jwt-secret')
JWT_SECRET = secret['SecretString']
```

## Best Practices
- Use at least 256-bit random secrets
- Prefer asymmetric algorithms (RS256, ES256)
- Rotate secrets regularly
- Never commit secrets to version control'''
        
        else:
            return self._suggest_generic_patch(finding)
    
    def _suggest_oauth_patch(self, finding: FindingData) -> str:
        """Suggest OAuth patches"""
        return '''# OAuth Security Fix

## Problem
OAuth implementation has security misconfigurations.

## Solution

### 1. Strict Redirect URI Validation
```python
def validate_redirect_uri(client_id: str, redirect_uri: str) -> bool:
    # Get registered redirect URIs from database
    registered_uris = get_client_redirect_uris(client_id)
    
    # Exact match validation (not prefix!)
    if redirect_uri not in registered_uris:
        return False
    
    # Additional checks
    uri = urlparse(redirect_uri)
    
    # Block dangerous schemes
    if uri.scheme in ['javascript', 'data', 'file']:
        return False
    
    # Block open redirects
    if uri.netloc and is_internal_domain(uri.netloc):
        return False
    
    return True
```

### 2. Require State Parameter
```python
import secrets
import hashlib

def generate_state() -> str:
    # Generate cryptographically random state
    state = secrets.token_urlsafe(32)
    # Store in session for verification
    session['oauth_state'] = hashlib.sha256(state.encode()).hexdigest()
    return state

def verify_state(state: str) -> bool:
    expected = session.get('oauth_state')
    if not expected:
        return False
    
    # Use constant-time comparison
    return secrets.compare_digest(
        hashlib.sha256(state.encode()).hexdigest(),
        expected
    )
```

### 3. Use PKCE (Proof Key for Code Exchange)
```python
import secrets
import hashlib
import base64

def generate_code_verifier() -> str:
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip('=')

def generate_code_challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode()).digest()
    return base64.urlsafe_b64encode(digest).decode().rstrip('=')

# In authorization request
code_verifier = generate_code_verifier()
code_challenge = generate_code_challenge(code_verifier)
session['code_verifier'] = code_verifier

# In token exchange
token_response = oauth_client.fetch_token(
    token_url,
    client_id=client_id,
    client_secret=client_secret,
    code=auth_code,
    code_verifier=session['code_verifier']  # Verify PKCE
)
```

## Best Practices
- Use exact string matching for redirect URIs
- Always require and validate state parameter
- Implement PKCE for all clients
- Use short-lived authorization codes
- Validate all redirect URIs server-side'''
    
    def _suggest_ssrf_patch(self, finding: FindingData) -> str:
        """Suggest SSRF patches"""
        return '''# SSRF (Server-Side Request Forgery) Fix

## Problem
The application makes requests to user-controlled URLs without proper validation.

## Solution

### 1. URL Validation with Allowlist
```python
from urllib.parse import urlparse
import ipaddress

ALLOWED_DOMAINS = ['trusted-api.example.com']
ALLOWED_SCHEMES = ['https']
BLOCKED_IPS = [
    ipaddress.ip_address('127.0.0.1'),
    ipaddress.ip_address('0.0.0.0'),
    ipaddress.ip_address('169.254.169.254'),  # AWS metadata
    ipaddress.ip_address('metadata.google.internal'),
]

def validate_url(url: str) -> bool:
    try:
        parsed = urlparse(url)
        
        # Only allow HTTPS
        if parsed.scheme not in ALLOWED_SCHEMES:
            return False
        
        # Check hostname
        hostname = parsed.hostname
        if not hostname:
            return False
        
        # Block internal/private IPs
        try:
            ip = ipaddress.ip_address(hostname)
            if ip in BLOCKED_IPS or ip.is_private:
                return False
        except ValueError:
            # It's a domain, check if it's in allowlist
            if hostname not in ALLOWED_DOMAINS:
                return False
        
        # Block dangerous ports
        if parsed.port and parsed.port in [22, 23, 25, 3306, 5432, 6379]:
            return False
        
        return True
    except Exception:
        return False
```

### 2. Safe Request Implementation
```python
import requests
from requests.structures import CaseInsensitiveDict

def make_safe_request(url: str, timeout: int = 5) -> requests.Response:
    if not validate_url(url):
        raise ValueError("URL validation failed")
    
    # Set timeout to prevent DoS
    # Disallow redirects to prevent open redirect
    response = requests.get(
        url,
        timeout=timeout,
        allow_redirects=False,
        headers={'User-Agent': 'SecureClient/1.0'},
        stream=False
    )
    
    # Limit response size
    if len(response.content) > 10 * 1024 * 1024:  # 10MB
        raise ValueError("Response too large")
    
    return response
```

### 3. Use Dedicated Fetch Service
```python
# Consider using a dedicated service for external requests
# This provides additional security controls
class ExternalRequestService:
    def __init__(self):
        self.allowed_domains = load_allowed_list()
        self.blocked_ips = load_blocked_ips()
    
    def fetch(self, url: str) -> dict:
        # Validate, then fetch with security controls
        validated = self._validate_url(url)
        return self._do_fetch(validated)
```

## Best Practices
- Use URL allowlists instead of blocklists
- Block all internal/private IP ranges
- Block cloud metadata endpoints
- Set request timeouts
- Limit response sizes
- Disable unnecessary redirects'''
    
    def _suggest_cors_patch(self, finding: FindingData) -> str:
        """Suggest CORS patches"""
        return '''# CORS Misconfiguration Fix

## Problem
CORS is misconfigured, allowing unauthorized cross-origin access.

## Solution

### 1. Proper Origin Validation
```python
# Store allowed origins in database/config
ALLOWED_ORIGINS = [
    'https://app.example.com',
    'https://dashboard.example.com',
]

def validate_origin(origin: str) -> bool:
    return origin in ALLOWED_ORIGINS
```

### 2. Secure CORS Headers
```python
def set_cors_headers(request_origin: str) -> dict:
    headers = {}
    
    # Validate origin
    if validate_origin(request_origin):
        headers['Access-Control-Allow-Origin'] = request_origin
    else:
        # Don't set ACAO for invalid origins
        # Or set to default origin
        headers['Access-Control-Allow-Origin'] = 'https://default.example.com'
    
    # Never use wildcard with credentials
    # headers['Access-Control-Allow-Origin'] = '*'  # WRONG!
    
    # Only set credentials header if needed
    if requires_credentials(request_origin):
        headers['Access-Control-Allow-Credentials'] = 'true'
    
    # Limit exposed headers
    headers['Access-Control-Expose-Headers'] = 'Content-Type, X-Request-ID'
    
    # Limit allowed methods
    headers['Access-Control-Allow-Methods'] = 'GET, POST, OPTIONS'
    
    # Set max age for preflight
    headers['Access-Control-Max-Age'] = '3600'
    
    return headers
```

### 3. Framework-Specific Configuration
```python
# Flask
from flask import Flask, jsonify, request

@app.after_request
def add_cors_headers(response):
    origin = request.headers.get('Origin')
    if validate_origin(origin):
        response.headers['Access-Control-Allow-Origin'] = origin
        response.headers['Access-Control-Allow-Credentials'] = 'true'
    return response

# Django
# In settings.py
CORS_ALLOWED_ORIGINS = [
    "https://app.example.com",
]
CORS_ALLOW_CREDENTIALS = True
# Never: CORS_ALLOW_ALL_ORIGINS = True
```

### 4. nginx Configuration
```nginx
# In nginx.conf
add_header Access-Control-Allow-Origin "https://app.example.com" always;
add_header Access-Control-Allow-Credentials "true" always;
add_header Access-Control-Allow-Methods "GET, POST, OPTIONS" always;
add_header Access-Control-Allow-Headers "Content-Type, Authorization" always;
```

## Best Practices
- Never use wildcard (*) with credentials
- Use explicit origin allowlist
- Validate Origin header server-side
- Only expose necessary headers
- Limit allowed HTTP methods
- Use appropriate max-age for preflight
- Consider CORS for API-only endpoints'''
    
    def _suggest_graphql_patch(self, finding: FindingData) -> str:
        """Suggest GraphQL patches"""
        return '''# GraphQL Security Fix

## Problem
GraphQL endpoint has security issues.

## Solution

### 1. Disable Introspection in Production
```python
# Apollo Server
const apolloServer = new ApolloServer({
  schema,
  introspection: process.env.NODE_ENV !== 'production',
});

# Graphene (Django)
GRAPHENE = {
    'SCHEMA_INSTRUMENTATION': True,
    'MIDDLEWARE': [SomeMiddleware],
}
# Disable via middleware
```

### 2. Query Complexity Analysis
```python
# Using graphql-analysis
import { createComplexityRule, simpleEstimator } from 'graphql-validation';

const complexityRule = createComplexityRule({
  maximumComplexity: 1000,
  estimators: [
    simpleEstimator({ defaultComplexity: 1 }),
  ],
});

const server = new ApolloServer({
  validationRules: [complexityRule],
});
```

### 3. Query Depth Limiting
```python
# Using graphql-depth-limit
import depthLimit from 'graphql-depth-limit';

const server = new ApolloServer({
  validationRules: [
    depthLimit(10),  // Max depth of 10
  ],
});
```

### 4. Batch Query Prevention
```python
# Disable array queries / batch queries
def resolve_field(self, info, **kwargs):
    # Check if this is part of a batch
    if hasattr(info, 'path') and isinstance(info.path, list):
        if len(info.path) > 1:
            raise GraphQLError('Batch queries not allowed')
    return super().resolve_field(info, **kwargs)
```

### 5. Field-Level Authorization
```python
# Use directives for authorization
type User @auth(requires: ADMIN) {
  id: ID!
  email: String @auth(requires: USER)
  secretData: String @auth(requires: ADMIN)
}

# Or in resolvers
def resolve_user_email(obj, info):
    if not info.context.user.has_permission('view_email'):
        raise GraphQLError('Not authorized')
    return obj.email
```

### 6. Disable Field Suggestions
```python
# In Apollo Server
const server = new ApolloServer({
  playground: false,  // Disable GraphQL Playground
  introspection: false,  // Disable introspection
});
```

## Best Practices
- Disable introspection in production
- Implement query complexity limits
- Set maximum depth limits
- Add rate limiting per query
- Use field-level authorization
- Disable or limit batch queries
- Use timeouts for expensive queries
- Consider using persisted queries'''
    
    def _suggest_generic_patch(self, finding: FindingData) -> str:
        """Suggest generic patches"""
        return f'''# Security Fix: {finding.title}

## Description
{finding.description}

## General Remediation Steps

1. **Understand the vulnerability**: Review the finding details and understand the attack vector.

2. **Implement proper validation**: Add input validation and sanitization.

3. **Follow security best practices**: 
   - Use secure defaults
   - Apply principle of least privilege
   - Implement proper authentication/authorization

4. **Test the fix**: Verify the vulnerability is resolved.

5. **Monitor and log**: Set up monitoring for similar issues.

## Additional Resources
- OWASP Top 10: https://owasp.org/www-project-top-ten/
- WSTG: https://owasp.org/www-project-web-security-testing-guide/

## References
''' + "\n".join(f"- {ref}" for ref in finding.references)


patch_suggester = PatchSuggester()

