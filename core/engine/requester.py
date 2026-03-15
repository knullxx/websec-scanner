"""
WebSec Scanner — HTTP Request Engine (stdlib only, Python 3.9+ compatible)

Uses asyncio + urllib.request in a thread pool — no httpx, no httpcore,
no compiled extensions. Works on Python 3.9 through 3.14+.
"""
import asyncio
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from http.cookiejar import CookieJar
from typing import Any, Dict, Optional


def _make_ssl_ctx(verify: bool) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


@dataclass
class RequestResult:
    url: str
    method: str
    status_code: int
    response_body: str
    response_headers: Dict[str, str]
    request_headers: Dict[str, str]
    cookies: Dict[str, str]
    elapsed_ms: float
    error: Optional[str] = None

    @property
    def ok(self) -> bool:
        return self.error is None and 100 <= self.status_code < 600


def _sync_request(
    method: str,
    url: str,
    params: Dict = None,
    data: Any = None,
    headers: Dict = None,
    cookies: Dict = None,
    encoding: str = "form",
    timeout: int = 10,
    verify_ssl: bool = False,
    follow_redirects: bool = True,
    proxy: Optional[str] = None,
) -> RequestResult:
    """Synchronous HTTP request using stdlib only."""
    merged_headers = dict(headers or {})
    t0 = time.time()

    # Append query params
    if params:
        qs = urllib.parse.urlencode({k: v for k, v in params.items()})
        url = url + ("&" if "?" in url else "?") + qs

    # Build body
    body = None
    if data is not None:
        if encoding == "json":
            import json
            body = json.dumps(data).encode()
            merged_headers.setdefault("Content-Type", "application/json")
        elif encoding == "form":
            body = urllib.parse.urlencode(data).encode()
            merged_headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
        elif isinstance(data, (bytes, bytearray)):
            body = data
        else:
            body = str(data).encode()

    # Inject cookies into header
    if cookies:
        cookie_str = "; ".join(f"{k}={v}" for k, v in cookies.items())
        merged_headers["Cookie"] = cookie_str

    req = urllib.request.Request(url, data=body, headers=merged_headers, method=method)

    # Proxy
    handlers = []
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))

    ssl_ctx = _make_ssl_ctx(verify_ssl)
    handlers.append(urllib.request.HTTPSHandler(context=ssl_ctx))

    if follow_redirects:
        handlers.append(urllib.request.HTTPRedirectHandler())
    else:
        # Block redirects
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **kw):
                return None
        handlers.append(NoRedirect())

    opener = urllib.request.build_opener(*handlers)

    try:
        with opener.open(req, timeout=timeout) as resp:
            elapsed = (time.time() - t0) * 1000
            raw = resp.read(50_000)
            try:
                body_str = raw.decode("utf-8", errors="replace")
            except Exception:
                body_str = ""

            resp_headers = {k.lower(): v for k, v in resp.headers.items()}

            # Parse Set-Cookie into dict
            resp_cookies = {}
            for hdr in resp.headers.get_all("Set-Cookie") or []:
                part = hdr.split(";")[0].strip()
                if "=" in part:
                    k, v = part.split("=", 1)
                    resp_cookies[k.strip()] = v.strip()

            return RequestResult(
                url=resp.url or url,
                method=method,
                status_code=resp.status,
                response_body=body_str,
                response_headers=resp_headers,
                request_headers=merged_headers,
                cookies=resp_cookies,
                elapsed_ms=elapsed,
            )

    except urllib.error.HTTPError as e:
        elapsed = (time.time() - t0) * 1000
        # HTTPError still has a response body — useful for detecting error messages
        try:
            raw = e.read(50_000)
            body_str = raw.decode("utf-8", errors="replace")
        except Exception:
            body_str = ""
        resp_headers = {k.lower(): v for k, v in e.headers.items()} if e.headers else {}
        return RequestResult(
            url=url, method=method,
            status_code=e.code,
            response_body=body_str,
            response_headers=resp_headers,
            request_headers=merged_headers,
            cookies={}, elapsed_ms=elapsed,
        )

    except urllib.error.URLError as e:
        return RequestResult(
            url=url, method=method, status_code=0, response_body="",
            response_headers={}, request_headers=merged_headers,
            cookies={}, elapsed_ms=(time.time() - t0) * 1000,
            error=str(e.reason),
        )

    except Exception as e:
        return RequestResult(
            url=url, method=method, status_code=0, response_body="",
            response_headers={}, request_headers=merged_headers,
            cookies={}, elapsed_ms=(time.time() - t0) * 1000,
            error=str(e),
        )


class RequestEngine:
    """
    Async HTTP engine using stdlib urllib in a thread pool.
    Drop-in replacement for the previous httpx-based engine.
    No external dependencies — works on Python 3.9 through 3.14+.
    """

    def __init__(self, config):
        self.config = config
        self._semaphore = asyncio.Semaphore(config.concurrency)
        self._base_headers = {
            "User-Agent": config.user_agent,
            "Accept": "*/*",
            "Accept-Language": "en-US,en;q=0.5",
            "Connection": "keep-alive",
        }
        self._loop: Optional[asyncio.AbstractEventLoop] = None

    async def __aenter__(self):
        self._loop = asyncio.get_event_loop()
        return self

    async def __aexit__(self, *args):
        pass

    async def get(self, url: str, params: Dict = None,
                  headers: Dict = None, cookies: Dict = None) -> RequestResult:
        return await self._request("GET", url, params=params,
                                   headers=headers, cookies=cookies)

    async def post(self, url: str, data: Dict = None, json: Any = None,
                   headers: Dict = None, cookies: Dict = None,
                   encoding: str = "form") -> RequestResult:
        return await self._request("POST", url, data=data or json,
                                   headers=headers, cookies=cookies,
                                   encoding="json" if json is not None else encoding)

    async def request(self, method: str, url: str, **kwargs) -> RequestResult:
        return await self._request(method.upper(), url, **kwargs)

    async def _request(self, method: str, url: str,
                       params: Dict = None, data: Any = None,
                       json: Any = None, headers: Dict = None,
                       cookies: Dict = None, encoding: str = "form",
                       retries: int = 2) -> RequestResult:
        merged = dict(self._base_headers)
        if headers:
            merged.update(headers)

        payload = data if data is not None else json
        enc     = "json" if json is not None else encoding

        async with self._semaphore:
            loop = asyncio.get_event_loop()
            for attempt in range(retries + 1):
                try:
                    result = await loop.run_in_executor(
                        None,
                        lambda: _sync_request(
                            method=method, url=url, params=params,
                            data=payload, headers=merged, cookies=cookies,
                            encoding=enc, timeout=self.config.timeout,
                            verify_ssl=self.config.verify_ssl,
                            follow_redirects=self.config.follow_redirects,
                            proxy=self.config.proxy,
                        )
                    )
                    if result.error and attempt < retries:
                        await asyncio.sleep(1.0 * (attempt + 1))
                        continue
                    # Rate limiting
                    await asyncio.sleep(1.0 / self.config.rate_limit)
                    return result
                except Exception as e:
                    if attempt == retries:
                        return RequestResult(
                            url=url, method=method, status_code=0,
                            response_body="", response_headers={},
                            request_headers=merged, cookies={},
                            elapsed_ms=0, error=str(e),
                        )
                    await asyncio.sleep(1.0 * (attempt + 1))


__all__ = ["RequestEngine", "RequestResult"]
