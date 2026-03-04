"""
HTTP client wrapper for making requests
"""
import asyncio
from typing import Optional, Dict, Any, List
from urllib.parse import urljoin, urlparse
import httpx
from dataclasses import dataclass

from ..config import get_settings
from .logger import get_logger

logger = get_logger("http_client")


@dataclass
class HTTPResponse:
    """HTTP response wrapper"""
    status_code: int
    headers: Dict[str, str]
    text: str
    url: str
    elapsed: float
    
    @property
    def content(self) -> bytes:
        return self.text.encode() if isinstance(self.text, str) else b''
    
    @property
    def is_success(self) -> bool:
        return 200 <= self.status_code < 300


class HTTPClient:
    """Async HTTP client with rate limiting and error handling"""
    
    def __init__(self):
        self.settings = get_settings()
        self._client: Optional[httpx.AsyncClient] = None
        self._rate_limiter_delay = self.settings.rate_limit_delay
    
    async def _get_client(self) -> httpx.AsyncClient:
        """Get or create HTTP client"""
        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=httpx.Timeout(30.0, connect=10.0),
                follow_redirects=True,
                limits=httpx.Limits(max_keepalive_connections=20, max_connections=100),
                headers={
                    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
                }
            )
        return self._client
    
    async def close(self):
        """Close the HTTP client"""
        if self._client:
            await self._client.aclose()
            self._client = None
    
    async def get(
        self, 
        url: str, 
        params: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
        allow_redirects: bool = True,
        **kwargs
    ) -> HTTPResponse:
        """Perform GET request"""
        await asyncio.sleep(self._rate_limiter_delay)
        
        client = await self._get_client()
        start_time = asyncio.get_event_loop().time()
        
        try:
            response = await client.get(
                url,
                params=params,
                headers=headers,
                allow_redirects=allow_redirects,
                **kwargs
            )
            elapsed = asyncio.get_event_loop().time() - start_time
            
            return HTTPResponse(
                status_code=response.status_code,
                headers=dict(response.headers),
                text=response.text,
                url=str(response.url),
                elapsed=elapsed
            )
        except httpx.TimeoutException as e:
            logger.warning(f"Request timeout for {url}: {e}")
            raise
        except httpx.RequestError as e:
            logger.error(f"Request error for {url}: {e}")
            raise
    
    async def post(
        self,
        url: str,
        data: Optional[Dict[str, Any]] = None,
        json: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
        **kwargs
    ) -> HTTPResponse:
        """Perform POST request"""
        await asyncio.sleep(self._rate_limiter_delay)
        
        client = await self._get_client()
        start_time = asyncio.get_event_loop().time()
        
        try:
            response = await client.post(
                url,
                data=data,
                json=json,
                headers=headers,
                **kwargs
            )
            elapsed = asyncio.get_event_loop().time() - start_time
            
            return HTTPResponse(
                status_code=response.status_code,
                headers=dict(response.headers),
                text=response.text,
                url=str(response.url),
                elapsed=elapsed
            )
        except httpx.TimeoutException as e:
            logger.warning(f"Request timeout for {url}: {e}")
            raise
        except httpx.RequestError as e:
            logger.error(f"Request error for {url}: {e}")
            raise
    
    async def head(
        self,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        **kwargs
    ) -> HTTPResponse:
        """Perform HEAD request"""
        await asyncio.sleep(self._rate_limiter_delay)
        
        client = await self._get_client()
        start_time = asyncio.get_event_loop().time()
        
        try:
            response = await client.head(
                url,
                headers=headers,
                **kwargs
            )
            elapsed = asyncio.get_event_loop().time() - start_time
            
            return HTTPResponse(
                status_code=response.status_code,
                headers=dict(response.headers),
                text="",
                url=str(response.url),
                elapsed=elapsed
            )
        except httpx.RequestError as e:
            logger.error(f"Request error for {url}: {e}")
            raise
    
    async def options(
        self,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        **kwargs
    ) -> HTTPResponse:
        """Perform OPTIONS request"""
        await asyncio.sleep(self._rate_limiter_delay)
        
        client = await self._get_client()
        start_time = asyncio.get_event_loop().time()
        
        try:
            response = await client.options(
                url,
                headers=headers,
                **kwargs
            )
            elapsed = asyncio.get_event_loop().time() - start_time
            
            return HTTPResponse(
                status_code=response.status_code,
                headers=dict(response.headers),
                text=response.text,
                url=str(response.url),
                elapsed=elapsed
            )
        except httpx.RequestError as e:
            logger.error(f"Request error for {url}: {e}")
            raise
    
    async def discover_endpoints(self, base_url: str) -> List[str]:
        """Discover endpoints on a website"""
        endpoints = set()
        
        common_paths = [
            "", "admin", "api", "api/v1", "api/v2", "graphql", "graphiql",
            "login", "logout", "signup", "register", "password", "reset",
            "oauth", "auth", "user", "users", "dashboard", "settings",
            "profile", "search", "file", "files", "upload", "download",
            "images", "static", "js", "css", ".git", ".env", "config",
            "debug", "health", "status", "info", "actuator", "swagger",
            "swagger-ui", "openapi", "docs", "redoc",
        ]
        
        for path in common_paths:
            url = urljoin(base_url, path)
            try:
                response = await self.head(url)
                if response.status_code < 400:
                    endpoints.add(response.url)
            except Exception:
                pass
        
        return list(endpoints)


http_client = HTTPClient()

