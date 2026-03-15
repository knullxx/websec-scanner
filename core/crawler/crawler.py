"""
WebSec Scanner — Crawler Engine

Performs breadth-first crawling of a web application, extracting:
  - URLs and endpoints
  - Query parameters
  - HTML forms and their fields
  - Hidden inputs
  - JavaScript references
  - Cookies and session tokens
  - robots.txt / sitemap.xml
"""
import asyncio
import re
from collections import deque
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set
from urllib.parse import urljoin, urlparse, parse_qs

from bs4 import BeautifulSoup

# Prefer lxml for speed; fall back to built-in html.parser (no C libs needed)
try:
    import lxml  # noqa: F401
    _HTML_PARSER = "lxml"
    _XML_PARSER  = "lxml-xml"
except ImportError:
    _HTML_PARSER = "html.parser"
    _XML_PARSER  = "html.parser"   # html.parser handles simple XML well enough

from core.crawler.normalizer import normalize_url, is_same_domain, is_excluded, extract_domain


@dataclass
class FormField:
    name: str
    field_type: str   # text, hidden, email, password, select, textarea, etc.
    value: str = ""
    options: List[str] = field(default_factory=list)


@dataclass
class Form:
    action: str
    method: str    # GET or POST
    fields: List[FormField] = field(default_factory=list)
    encoding: str = "application/x-www-form-urlencoded"


@dataclass
class Endpoint:
    url: str
    method: str = "GET"
    params: Dict[str, List[str]] = field(default_factory=dict)
    forms: List[Form] = field(default_factory=list)
    cookies: Dict[str, str] = field(default_factory=dict)
    headers: Dict[str, str] = field(default_factory=dict)
    depth: int = 0
    content_type: str = ""
    status_code: int = 0
    js_refs: List[str] = field(default_factory=list)


class CrawlerEngine:
    """
    BFS web crawler.
    
    Produces a list of Endpoint objects representing the full application map.
    """

    def __init__(self, config):
        self.config = config
        self.visited: Set[str] = set()
        self.endpoints: List[Endpoint] = []
        self.base_domain = extract_domain(config.target)
        self._queue: deque = deque()
        self._client = None  # urllib-based, set per-request

    async def crawl(self) -> List[Endpoint]:
        """Entry point: crawl the target and return discovered endpoints."""
        headers = {
            "User-Agent": self.config.user_agent,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
        }

        from core.engine.requester import RequestEngine
        async with RequestEngine(self.config) as client:
            self._client = client

            # Parse robots.txt and sitemap first
            await self._parse_robots_txt()
            await self._parse_sitemap()

            # Seed queue with the initial target
            self._queue.append((self.config.target, 0))

            # BFS crawl loop
            while self._queue:
                batch = []
                while self._queue and len(batch) < self.config.concurrency:
                    batch.append(self._queue.popleft())

                tasks = [self._crawl_url(url, depth) for url, depth in batch]
                await asyncio.gather(*tasks, return_exceptions=True)

                # Rate limiting
                if self._queue:
                    await asyncio.sleep(1.0 / self.config.rate_limit)

                if len(self.visited) >= self.config.max_urls:
                    break

        return self.endpoints

    async def _crawl_url(self, url: str, depth: int):
        """Fetch and process a single URL."""
        normalized = normalize_url(url)
        if not normalized or normalized in self.visited:
            return
        if not is_same_domain(normalized, self.base_domain):
            return
        if is_excluded(normalized, self.config.excluded_patterns):
            return
        if depth > self.config.max_depth:
            return

        self.visited.add(normalized)

        try:
            response = await self._client.get(normalized)
        except Exception:
            return

        # Parse query parameters
        parsed_url = urlparse(normalized)
        params = parse_qs(parsed_url.query)

        endpoint = Endpoint(
            url=normalized,
            method="GET",
            params=params,
            depth=depth,
            status_code=response.status_code,
            content_type=response.response_headers.get("content-type", ""),
            cookies=dict(response.cookies),
            headers=dict(response.response_headers),
        )

        content_type = response.response_headers.get("content-type", "")
        if "html" in content_type:
            soup = BeautifulSoup(response.response_body, _HTML_PARSER)

            # Extract forms
            endpoint.forms = self._extract_forms(soup, normalized)

            # Extract JS references
            endpoint.js_refs = self._extract_js_refs(soup, normalized)

            # Discover new URLs
            if depth < self.config.max_depth:
                new_urls = self._extract_links(soup, normalized)
                for new_url in new_urls:
                    if new_url not in self.visited:
                        self._queue.append((new_url, depth + 1))

        self.endpoints.append(endpoint)

    def _extract_links(self, soup: BeautifulSoup, base_url: str) -> List[str]:
        """Extract all href and src links from the page."""
        links = []

        # <a href>, <link href>
        for tag in soup.find_all(["a", "link"], href=True):
            href = tag["href"].strip()
            normalized = normalize_url(href, base_url)
            if normalized:
                links.append(normalized)

        # <form action>
        for form in soup.find_all("form", action=True):
            action = form["action"].strip()
            normalized = normalize_url(action, base_url)
            if normalized:
                links.append(normalized)

        # Inline JS: strings that look like paths
        scripts = soup.find_all("script")
        for script in scripts:
            if script.string:
                found = re.findall(r'["\'](/[a-zA-Z0-9/_\-\.?=&%]+)["\']', script.string)
                for path in found:
                    normalized = normalize_url(path, base_url)
                    if normalized:
                        links.append(normalized)

        return links

    def _extract_forms(self, soup: BeautifulSoup, base_url: str) -> List[Form]:
        """Extract all forms and their input fields."""
        forms = []
        for form_tag in soup.find_all("form"):
            action = form_tag.get("action", "")
            if action:
                action = normalize_url(action, base_url)
            else:
                action = base_url

            method = form_tag.get("method", "GET").upper()
            enctype = form_tag.get("enctype", "application/x-www-form-urlencoded")

            fields = []
            for inp in form_tag.find_all(["input", "textarea", "select"]):
                name = inp.get("name") or inp.get("id") or ""
                if not name:
                    continue
                field_type = inp.get("type", inp.name).lower()
                value = inp.get("value", "")

                options = []
                if field_type == "select":
                    options = [o.get("value", o.text) for o in inp.find_all("option")]

                fields.append(FormField(
                    name=name,
                    field_type=field_type,
                    value=value,
                    options=options,
                ))

            forms.append(Form(
                action=action,
                method=method,
                fields=fields,
                encoding=enctype,
            ))

        return forms

    def _extract_js_refs(self, soup: BeautifulSoup, base_url: str) -> List[str]:
        """Extract JavaScript file references."""
        refs = []
        for script in soup.find_all("script", src=True):
            src = script["src"].strip()
            normalized = normalize_url(src, base_url)
            if normalized and is_same_domain(normalized, self.base_domain):
                refs.append(normalized)
        return refs

    async def _parse_robots_txt(self):
        """Parse robots.txt and add discovered paths to the queue."""
        robots_url = normalize_url("/robots.txt", self.config.target)
        try:
            response = await self._client.get(robots_url)
            if response.status_code == 200:
                for line in response.response_body.splitlines():
                    line = line.strip()
                    if line.lower().startswith(("allow:", "disallow:", "sitemap:")):
                        parts = line.split(":", 1)
                        if len(parts) == 2:
                            path = parts[1].strip()
                            if path.startswith("http"):
                                self._queue.append((path, 1))
                            elif path.startswith("/"):
                                url = normalize_url(path, self.config.target)
                                if url:
                                    self._queue.append((url, 1))
        except Exception:
            pass

    async def _parse_sitemap(self):
        """Parse sitemap.xml and add URLs to the queue."""
        sitemap_url = normalize_url("/sitemap.xml", self.config.target)
        try:
            response = await self._client.get(sitemap_url)
            if response.status_code == 200:
                soup = BeautifulSoup(response.response_body, _XML_PARSER)
                for loc in soup.find_all("loc"):
                    url = loc.text.strip()
                    if url:
                        self._queue.append((url, 1))
        except Exception:
            pass


__all__ = ["CrawlerEngine", "Endpoint", "Form", "FormField"]
