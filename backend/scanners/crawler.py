"""
Lightweight same-origin crawler.

Collects pages, forms (with inputs), scripts, links and images so the
rest of the scanning engine has a map of the target site to work with.
Depth and page count are capped to keep scans fast and polite.
"""
import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse

DEFAULT_HEADERS = {"User-Agent": "WebVulnScanner/1.0 (authorized-security-testing)"}


class Crawler:
    def __init__(self, base_url, max_pages=15, timeout=6, log=None):
        self.base_url = base_url.rstrip("/")
        self.domain = urlparse(self.base_url).netloc
        self.max_pages = max_pages
        self.timeout = timeout
        self.visited = set()
        self.pages = []  # list of {url, status, forms, scripts, links, images, cookies, headers}
        self.log = log or (lambda msg: None)

    def _same_origin(self, url):
        return urlparse(url).netloc in ("", self.domain)

    def crawl(self):
        queue = [self.base_url]
        session = requests.Session()

        while queue and len(self.visited) < self.max_pages:
            url = queue.pop(0)
            if url in self.visited:
                continue
            self.visited.add(url)

            try:
                resp = session.get(url, headers=DEFAULT_HEADERS, timeout=self.timeout, allow_redirects=True)
            except requests.RequestException as exc:
                self.log(f"Failed to fetch {url}: {exc}")
                continue

            self.log(f"Crawled {url} -> {resp.status_code}")
            soup = BeautifulSoup(resp.text, "html.parser")

            forms = self._extract_forms(soup, url)
            scripts = [urljoin(url, s.get("src")) for s in soup.find_all("script") if s.get("src")]
            links = []
            for a in soup.find_all("a", href=True):
                full = urljoin(url, a["href"])
                links.append(full)
                if self._same_origin(full) and full not in self.visited and full not in queue:
                    if full.startswith(("http://", "https://")):
                        queue.append(full)
            images = [urljoin(url, img.get("src")) for img in soup.find_all("img") if img.get("src")]

            self.pages.append(
                {
                    "url": url,
                    "status_code": resp.status_code,
                    "forms": forms,
                    "scripts": scripts,
                    "links": links,
                    "images": images,
                    "headers": dict(resp.headers),
                    "cookies": requests.utils.dict_from_cookiejar(resp.cookies),
                    "html_len": len(resp.text),
                }
            )

        return self.pages

    def _extract_forms(self, soup, page_url):
        forms = []
        for form in soup.find_all("form"):
            action = urljoin(page_url, form.get("action") or page_url)
            method = (form.get("method") or "GET").upper()
            inputs = []
            for inp in form.find_all(["input", "textarea", "select"]):
                inputs.append(
                    {
                        "name": inp.get("name"),
                        "type": inp.get("type", "text"),
                    }
                )
            is_login = any(
                (i.get("type") == "password") for i in inputs
            )
            forms.append({"action": action, "method": method, "inputs": inputs, "is_login": is_login})
        return forms
