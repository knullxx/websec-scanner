"""
URL Normalization utilities for the crawler.
"""
import re
from urllib.parse import urlparse, urlunparse, urljoin, urlencode, parse_qsl


def normalize_url(url: str, base: str = "") -> str:
    """Normalize a URL: resolve relative paths, strip fragments, lowercase scheme/host."""
    if base:
        url = urljoin(base, url)

    parsed = urlparse(url)

    # Only handle http/https
    if parsed.scheme not in ("http", "https"):
        return ""

    # Lowercase scheme and host
    scheme = parsed.scheme.lower()
    netloc = parsed.netloc.lower()

    # Remove default ports
    if netloc.endswith(":80") and scheme == "http":
        netloc = netloc[:-3]
    if netloc.endswith(":443") and scheme == "https":
        netloc = netloc[:-4]

    # Normalize path: remove double slashes, resolve dots
    path = re.sub(r"/+", "/", parsed.path) or "/"

    # Sort query params for deduplication
    if parsed.query:
        params = sorted(parse_qsl(parsed.query))
        query = urlencode(params)
    else:
        query = ""

    # Strip fragment
    return urlunparse((scheme, netloc, path, "", query, ""))


def is_same_domain(url: str, base_domain: str) -> bool:
    """Check if a URL belongs to the same domain or a subdomain."""
    host = urlparse(url).netloc.lower()
    # Strip port
    host = host.split(":")[0]
    base = base_domain.lower().split(":")[0]
    return host == base or host.endswith("." + base)


def extract_domain(url: str) -> str:
    return urlparse(url).netloc.lower()


def is_excluded(url: str, patterns: list) -> bool:
    url_lower = url.lower()
    return any(p.lower() in url_lower for p in patterns)
