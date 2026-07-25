"""
discovery/endpoint_crawler.py -- PHASE 3.5 (endpoint auto-discovery)

WHY THIS EXISTS: every profile built so far (dvwa_example.json,
juiceshop_example.json) was written by hand -- you had to manually find
each vulnerable endpoint, read its form/API shape, and encode it into
JSON before VulnDetector could touch it. That's real manual labor on a
real engagement. This module closes that gap: point it at a base URL,
it crawls the site, finds every form and every query-string param, and
emits a profiles/*.json file in the exact TargetProfile schema
VulnDetector already consumes -- no code changes needed downstream,
just a new producer for a format that already existed.

WHAT THIS DOES NOT DO (documented limitation, not a hidden gap):
no JavaScript execution. This is a requests + BeautifulSoup crawler,
so anything rendered client-side or loaded via AJAX/fetch after page
load (SPA content, Angular/React apps like parts of Juice Shop's
frontend) is invisible to it. Real coverage of that needs a headless
browser (Selenium/Playwright) -- a much heavier dependency, tracked as
backlog rather than built here, same "flag it, don't fake it" pattern
already used for raw SYN scanning.

Field classification heuristic (this is the part doing real work):
  - text/email/password/textarea/number/search inputs -> test_params
    (these are what actually get payloads injected into)
  - submit/button inputs                              -> extra_static_params
    (DVWA's Submit=Submit problem, generalized: these must be present
    on every request but never get a payload)
  - hidden inputs                                      -> default_params only
    (CSRF tokens, session markers, etc. -- present so the request is
    well-formed, but never injected into; injecting into a CSRF token
    would just break the request rather than test anything meaningful)
  - checkbox/radio (checked)                           -> default_params only
    (same reasoning: these are state flags, not injectable input
    surfaces in the traditional SQLi/XSS/LFI sense)
"""

import re
import time
from urllib.parse import urljoin, urlparse, parse_qs

import requests
from bs4 import BeautifulSoup

from phantomstrike.core.config import HTTP_REQUEST_TIMEOUT
from phantomstrike.utils import logger

# Input types that are real injectable surfaces -- everything else
# (submit/button/hidden/checkbox/radio/file) is handled separately below.
TESTABLE_INPUT_TYPES = {"text", "email", "password", "search", "number", "tel", "url"}


class EndpointCrawler:
    def __init__(self, base_url: str, cookie: str = None, max_depth: int = 2,
                 max_pages: int = 50, rate_limit_ms: int = 100):
        self.base_url = self._normalize_directory_url(base_url)
        self.base_netloc = urlparse(self.base_url).netloc
        self.cookie = cookie
        self.max_depth = max_depth
        self.max_pages = max_pages
        self.rate_limit_ms = rate_limit_ms

        self.visited = set()
        # Dedup key: (url, method, tuple(sorted(test_params))) -- same
        # form/link shape seen twice (e.g. a nav link on every page)
        # should only produce one endpoint entry, not one per page it
        # appears on.
        self._seen_endpoint_keys = set()
        self.endpoints = []

    @staticmethod
    def _normalize_directory_url(url: str) -> str:
        """
        urljoin() has a sharp edge: it treats the LAST path segment of
        the base URL as a filename unless the URL ends in '/', and
        replaces that segment entirely when resolving a relative link.
        urljoin('http://host/dvwa', 'login.php') -> 'http://host/login.php'
        (drops 'dvwa'!) because 'dvwa' looks like a file to urljoin,
        not a directory. Confirmed as a real bug during Kali testing --
        a --target passed without a trailing slash silently produced
        endpoint URLs missing their whole path prefix.

        Fix: if the last path segment has no '.' in it (i.e. doesn't
        look like a file -- 'dvwa', 'app', 'admin'), treat it as a
        directory and force a trailing slash before it's ever used as
        a urljoin base. Segments that DO look like files ('login.php',
        'index.html') are left alone, since those really are the final
        resource, not a directory.
        """
        parsed = urlparse(url)
        path = parsed.path
        if not path or path.endswith("/"):
            return url if url.endswith("/") else url + "/"
        last_segment = path.rsplit("/", 1)[-1]
        if "." not in last_segment:
            return url + "/"
        return url

    # --- fetching -----------------------------------------------------------

    def _fetch(self, url: str):
        """
        Same graceful-degradation pattern as crt.sh/recon -- a single
        page failing to load (timeout, 404, connection reset) shouldn't
        kill the whole crawl, just skip that page and move on.
        """
        headers = {"Cookie": self.cookie} if self.cookie else None
        try:
            resp = requests.get(url, headers=headers, timeout=HTTP_REQUEST_TIMEOUT)
            content_type = resp.headers.get("Content-Type", "")
            if "text/html" not in content_type:
                return None
            return resp
        except requests.exceptions.RequestException as e:
            logger.warning(f"Could not fetch {url}: {e}")
            return None

    # --- extraction -----------------------------------------------------------

    def _extract_links(self, page_url: str, soup: BeautifulSoup) -> list:
        """
        Same-domain links only -- crawling off-site is out of scope
        (and rude) for a pentest tool aimed at one target.
        """
        links = []
        for a in soup.find_all("a", href=True):
            absolute = urljoin(page_url, a["href"])
            parsed = urlparse(absolute)
            if parsed.netloc != self.base_netloc:
                continue
            if parsed.scheme not in ("http", "https"):
                continue
            links.append(absolute)
        return links

    def _extract_query_endpoint(self, link: str) -> dict:
        """
        Turns a link like http://target/search?q=test&page=1 into an
        Endpoint-shaped dict, testing every query param found. Returns
        None if the link has no query string (nothing to test) or if
        we've already emitted the identical shape from another page.
        """
        parsed = urlparse(link)
        if not parsed.query:
            return None

        params = parse_qs(parsed.query)
        test_params = list(params.keys())
        if not test_params:
            return None

        default_params = {k: v[0] for k, v in params.items()}
        clean_url = parsed._replace(query="").geturl()

        key = ("GET", clean_url, tuple(sorted(test_params)))
        if key in self._seen_endpoint_keys:
            return None
        self._seen_endpoint_keys.add(key)

        return {
            "url": clean_url,
            "method": "GET",
            "body_type": "query",
            "test_params": test_params,
            "default_params": default_params,
            "extra_static_params": {},
        }

    def _extract_forms(self, page_url: str, soup: BeautifulSoup) -> list:
        """
        Parses every <form> on the page into one Endpoint-shaped dict
        each, applying the field-classification heuristic documented
        in the module docstring above.
        """
        found = []
        for form in soup.find_all("form"):
            method = form.get("method", "get").strip().upper()
            if method not in ("GET", "POST"):
                method = "GET"
            action = form.get("action") or page_url
            action_url = urljoin(page_url, action)
            if urlparse(action_url).netloc != self.base_netloc:
                continue

            test_params = []
            default_params = {}
            extra_static_params = {}

            for field in form.find_all(["input", "textarea", "select"]):
                name = field.get("name")
                if not name:
                    continue  # unnamed fields don't submit anywhere -- nothing to target

                if field.name in ("textarea", "select"):
                    default_params[name] = field.get_text(strip=True) or "test"
                    test_params.append(name)
                    continue

                itype = (field.get("type") or "text").lower()
                value = field.get("value", "")

                if itype in ("submit", "button"):
                    extra_static_params[name] = value or name
                elif itype == "hidden":
                    default_params[name] = value  # CSRF/session marker -- baseline only, never injected
                elif itype in ("checkbox", "radio"):
                    if field.get("checked") is not None:
                        default_params[name] = value or "on"
                elif itype == "file":
                    continue  # file uploads are out of scope for SQLi/XSS/LFI param testing
                elif itype in TESTABLE_INPUT_TYPES:
                    default_params[name] = value or "test"
                    test_params.append(name)
                else:
                    # Unknown/exotic input type (color, range, date, etc.) --
                    # keep as a baseline value so the request stays
                    # well-formed, but don't test it; these rarely reach a
                    # raw SQL query the way a text field does.
                    default_params[name] = value or "test"

            if not test_params:
                continue  # form has nothing worth injecting into -- skip it

            key = (method, action_url, tuple(sorted(test_params)))
            if key in self._seen_endpoint_keys:
                continue
            self._seen_endpoint_keys.add(key)

            found.append({
                "url": action_url,
                "method": method,
                "body_type": "query",  # HTML forms are always urlencoded/query-shaped,
                                        # never JSON -- JSON APIs (like Juice Shop's
                                        # /rest/user/login) aren't discoverable via HTML
                                        # form parsing at all; see module docstring
                "test_params": test_params,
                "default_params": default_params,
                "extra_static_params": extra_static_params,
            })

        return found

    # --- crawl orchestration ----------------------------------------------

    def crawl(self) -> list:
        """
        BFS crawl from self.base_url out to self.max_depth, capped at
        self.max_pages total fetches so a misconfigured target (or an
        accidentally huge site) can't run away with the engagement.
        Returns the accumulated list of discovered Endpoint-shaped dicts.
        """
        logger.info(f"Starting endpoint discovery crawl against {self.base_url}")

        queue = [(self.base_url, 0)]

        while queue and len(self.visited) < self.max_pages:
            url, depth = queue.pop(0)
            if url in self.visited:
                continue
            self.visited.add(url)

            if self.rate_limit_ms > 0:
                time.sleep(self.rate_limit_ms / 1000.0)

            resp = self._fetch(url)
            if resp is None:
                continue

            # Use resp.url (the final URL after any redirects) rather
            # than the queued url, and normalize it -- the same
            # trailing-slash urljoin trap applies here: a redirect
            # landing on e.g. '/dvwa/vulnerabilities/xss_r' (no slash)
            # would otherwise corrupt every relative link found on it.
            page_url = self._normalize_directory_url(resp.url)
            soup = BeautifulSoup(resp.text, "html.parser")

            form_endpoints = self._extract_forms(page_url, soup)
            self.endpoints.extend(form_endpoints)
            if form_endpoints:
                logger.success(f"{page_url} -- found {len(form_endpoints)} form(s)")

            query_endpoint = self._extract_query_endpoint(url)
            if query_endpoint:
                self.endpoints.append(query_endpoint)
                logger.success(f"{page_url} -- found query params: {query_endpoint['test_params']}")

            if depth < self.max_depth:
                for link in self._extract_links(page_url, soup):
                    if link not in self.visited:
                        queue.append((link, depth + 1))
                        # also queue the query-string variant standalone,
                        # in case it's never visited as a page itself
                        q_ep = self._extract_query_endpoint(link)
                        if q_ep:
                            self.endpoints.append(q_ep)

        logger.info(
            f"Crawl complete -- {len(self.visited)} page(s) visited, "
            f"{len(self.endpoints)} testable endpoint(s) found"
        )
        return self.endpoints

    def build_profile(self) -> dict:
        """
        Wraps discovered endpoints in the same top-level shape
        TargetProfile.from_file() expects.

        auth.cookie is carried over from whatever --cookie was used to
        CRAWL the site -- otherwise VulnDetector would run every request
        completely unauthenticated (profile.auth.cookie defaults to None
        when absent), silently hitting a login page instead of the real
        target on every single endpoint. Confirmed as a real bug during
        Kali testing: an 18-endpoint DVWA scan returned 0 confirmed
        findings across the board because the crawl's cookie never made
        it into the output profile.

        Everything else about auth (login_url, field_map, csrf_token,
        failure_string) is still left empty -- discovery has no way to
        infer your login flow or field names, that part still needs
        manual profile editing, or run --check-creds separately against
        a manually-described login endpoint.
        """
        return {
            "target": self.base_url,
            "rate_limit_ms": self.rate_limit_ms,
            "auth": {"cookie": self.cookie} if self.cookie else {},
            "endpoints": self.endpoints,
            "noise_patterns": [],
        }