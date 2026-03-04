"""
Web Crawler using Playwright for dynamic content discovery
"""
import asyncio
import re
from typing import Dict, Any, List, Set, Optional
from urllib.parse import urlparse, urljoin, parse_qs
from bs4 import BeautifulSoup
from playwright.async_api import async_playwright, Browser, Page, Playwright

from ..config import get_settings
from ..utils.http_client import http_client
from ..utils.logger import get_logger

logger = get_logger("crawler")


class CrawlerResult:
    """Crawler result container"""
    def __init__(self):
        self.urls: Set[str] = set()
        self.forms: List[Dict[str, Any]] = []
        self.javascript_urls: List[str] = []
        self.endpoints: List[str] = []
        self.secrets: List[Dict[str, str]] = []
        self.cookies: Dict[str, str] = {}
        self.headers: Dict[str, str] = {}
        self.html_content: str = ""
        self.title: str = ""
        self.scripts: List[str] = []


class WebCrawler:
    """Web crawler using Playwright for dynamic content"""
    
    def __init__(self):
        self.settings = get_settings()
        self._playwright: Optional[Playwright] = None
        self._browser: Optional[Browser] = None
        self._visited: Set[str] = set()
    
    async def initialize(self):
        """Initialize Playwright and browser"""
        try:
            self._playwright = await async_playwright().start()
            self._browser = await self._playwright.chromium.launch(
                headless=self.settings.headless,
                args=['--no-sandbox', '--disable-dev-shm-usage']
            )
            logger.info("Playwright browser initialized")
        except Exception as e:
            logger.error(f"Failed to initialize Playwright: {e}")
            raise
    
    async def close(self):
        """Close browser and Playwright"""
        if self._browser:
            await self._browser.close()
        if self._playwright:
            await self._playwright.stop()
        logger.info("Playwright browser closed")
    
    async def crawl(self, url: str, depth: int = 2) -> CrawlerResult:
        """
        Crawl a website starting from the given URL
        
        Args:
            url: Starting URL
            depth: Maximum crawl depth
            
        Returns:
            CrawlerResult with discovered information
        """
        result = CrawlerResult()
        
        if not self._browser:
            await self.initialize()
        
        # First, do a simple HTTP request to get initial content
        try:
            response = await http_client.get(url)
            result.html_content = response.text
            result.headers = response.headers
            result.cookies = {}  # Will be populated by browser
            
            # Parse initial page
            soup = BeautifulSoup(response.text, 'lxml')
            
            # Extract title
            title_tag = soup.find('title')
            if title_tag:
                result.title = title_tag.get_text().strip()
            
            # Extract forms
            result.forms = self._extract_forms(soup, url)
            
            # Extract links from static content
            for link in soup.find_all('a', href=True):
                href = link['href']
                full_url = urljoin(url, href)
                if self._is_valid_url(full_url):
                    result.urls.add(full_url)
            
            # Extract scripts for static analysis
            for script in soup.find_all('script', src=True):
                result.scripts.append(script['src'])
            
            # Extract JavaScript URLs
            js_patterns = re.findall(r'(?:fetch|axios|XMLHttpRequest)\s*\([\'"]([^\'"]+)[\'"]', response.text)
            result.javascript_urls.extend(js_patterns)
            
            # Search for secrets in static content
            secrets = self._search_secrets(response.text)
            result.secrets.extend(secrets)
            
            # Discover API endpoints
            result.endpoints = self._discover_endpoints(response.text, url)
            
        except Exception as e:
            logger.error(f"Error during initial crawl: {e}")
        
        # Now crawl with Playwright for dynamic content
        try:
            context = await self._browser.new_context(
                user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
            )
            
            page = await context.new_page()
            # Navigate to initial URL
            await page.goto(url, wait_until="networkidle", timeout=self.settings.browser_timeout)
            
            # Get cookies
            cookies = await context.cookies()
            result.cookies = {c['name']: c['value'] for c in cookies}
            
            # Get dynamic content
            result.html_content = await page.content()
            
            # Extract dynamic forms
            forms = await page.query_selector_all('form')
            for form in forms:
                form_data = await self._extract_dynamic_form(form, url)
                if form_data:
                    result.forms.append(form_data)
            
            # Extract dynamic links
            links = await page.query_selector_all('a[href]')
            for link in links:
                href = await link.get_attribute('href')
                if href:
                    full_url = urljoin(url, href)
                    if self._is_valid_url(full_url):
                        result.urls.add(full_url)
            
            # Extract JavaScript-loaded content
            await self._crawl_dynamic_content(page, url, result, depth - 1)
            
            await context.close()
            
        except Exception as e:
            logger.error(f"Error during Playwright crawl: {e}")
        
        # Convert sets to lists for serialization
        result.urls = list(result.urls)[:100]  # Limit to 100 URLs
        
        logger.info(f"Crawl completed: {len(result.urls)} URLs, {len(result.forms)} forms")
        
        return result
    
    async def _crawl_dynamic_content(self, page: Page, base_url: str, result: CrawlerResult, depth: int):
        """Crawl dynamic content loaded via JavaScript"""
        if depth <= 0:
            return
        
        try:
            # Wait for any lazy-loaded content
            await page.wait_for_timeout(2000)
            
            # Click on common interactive elements to reveal more content
            clickable_selectors = [
                'a[href]', 'button', '[role="button"]', '.load-more', '[data-load]'
            ]
            
            for selector in clickable_selectors:
                try:
                    elements = await page.query_selector_all(selector)
                    for elem in elements[:5]:  # Limit clicks
                        try:
                            await elem.click()
                            await page.wait_for_timeout(500)
                        except Exception:
                            pass
                except Exception:
                    pass
            
            # Get any new URLs
            links = await page.query_selector_all('a[href]')
            for link in links:
                href = await link.get_attribute('href')
                if href:
                    full_url = urljoin(base_url, href)
                    if self._is_valid_url(full_url):
                        result.urls.add(full_url)
            
        except Exception as e:
            logger.debug(f"Error in dynamic content crawl: {e}")
    
    def _extract_forms(self, soup: BeautifulSoup, base_url: str) -> List[Dict[str, Any]]:
        """Extract forms from BeautifulSoup"""
        forms = []
        
        for form in soup.find_all('form'):
            form_data = {
                "action": urljoin(base_url, form.get('action', '')),
                "method": form.get('method', 'get').upper(),
                "inputs": []
            }
            
            for input_elem in form.find_all(['input', 'textarea', 'select']):
                input_data = {
                    "name": input_elem.get('name', ''),
                    "type": input_elem.get('type', 'text'),
                    "value": input_elem.get('value', '')
                }
                form_data["inputs"].append(input_data)
            
            forms.append(form_data)
        
        return forms
    
    async def _extract_dynamic_form(self, form, base_url: str) -> Optional[Dict[str, Any]]:
        """Extract form data from Playwright element"""
        try:
            form_action = await form.get_attribute('action')
            form_method = await form.get_attribute('method')
            
            form_data = {
                "action": urljoin(base_url, form_action or ''),
                "method": (form_method or 'get').upper(),
                "inputs": []
            }
            
            inputs = await form.query_selector_all('input, textarea, select')
            for input_elem in inputs:
                input_data = {
                    "name": await input_elem.get_attribute('name') or '',
                    "type": await input_elem.get_attribute('type') or 'text',
                    "value": await input_elem.get_attribute('value') or ''
                }
                form_data["inputs"].append(input_data)
            
            return form_data
            
        except Exception as e:
            logger.debug(f"Error extracting dynamic form: {e}")
            return None
    
    def _search_secrets(self, content: str) -> List[Dict[str, str]]:
        """Search for hardcoded secrets in content"""
        secrets = []
        
        patterns = {
            "AWS Key": r'AKIA[0-9A-Z]{16}',
            "GitHub Token": r'gh[pousr]_[A-Za-z0-9_]{36,255}',
            "Google API": r'AIza[0-9A-Za-z-_]{35}',
            "Slack Token": r'xox[baprs]-([0-9a-zA-Z]{10,48})',
            "Private Key": r'-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----',
            "JWT Token": r'eyJ[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*',
            "Generic API Key": r'[aA][pP][iI][-_]?[kK][eE][yY][\s:=]+[a-zA-Z0-9]{20,}',
            "Generic Secret": r'[sS][eE][cC][rR][eE][tT][\s:=]+[a-zA-Z0-9]{8,}'
        }
        
        for secret_type, pattern in patterns.items():
            matches = re.findall(pattern, content)
            for match in matches:
                secrets.append({
                    "type": secret_type,
                    "value": match[:50] + "..." if len(match) > 50 else match
                })
        
        return secrets
    
    def _discover_endpoints(self, content: str, base_url: str) -> List[str]:
        """Discover API endpoints from JavaScript"""
        endpoints = []
        
        # Common API patterns
        patterns = [
            r'["\'](/api/[a-zA-Z0-9_/-]+)["\']',
            r'["\'](https?://[^/]+/api/[a-zA-Z0-9_/-]+)["\']',
            r'fetch\s*\(\s*["\']([^"\']+)["\']',
            r'axios\.[a-z]+\s*\(\s*["\']([^"\']+)["\']',
            r'endpoint\s*:\s*["\']([^"\']+)["\']',
            r'URL\s*:\s*["\']([^"\']+)["\']'
        ]
        
        parsed = urlparse(base_url)
        base = f"{parsed.scheme}://{parsed.netloc}"
        
        for pattern in patterns:
            matches = re.findall(pattern, content)
            for match in matches:
                if match.startswith('http'):
                    endpoints.append(match)
                else:
                    endpoints.append(urljoin(base, match))
        
        return list(set(endpoints))
    
    def _is_valid_url(self, url: str) -> bool:
        """Check if URL is valid for crawling"""
        try:
            parsed = urlparse(url)
            
            # Must have scheme and netloc
            if not parsed.scheme or not parsed.netloc:
                return False
            
            # Skip non-http(s) URLs
            if parsed.scheme not in ['http', 'https']:
                return False
            
            # Skip fragments
            if '#' in url:
                return False
            
            # Skip data URLs
            if parsed.scheme == 'data':
                return False
            
            return True
            
        except Exception:
            return False


web_crawler = WebCrawler()

