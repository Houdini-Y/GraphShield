"""Base extractor with HTTP session, rate limiting, and helper utilities."""

from __future__ import annotations

import re
import time
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from quality import ExclusionEntry
from schema import GraphShieldRecord

REPO_URL_PATTERN = re.compile(
    r"https?://(?:github\.com|gitlab\.com|bitbucket\.org)/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+",
    re.IGNORECASE,
)
COMMIT_URL_PATTERN = re.compile(
    r"https?://(?:github\.com|gitlab\.com)/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/commit/([0-9a-fA-F]{7,40})",
    re.IGNORECASE,
)
CWE_PATTERN = re.compile(r"CWE-\d+", re.IGNORECASE)


def build_http_session(headers: Optional[Dict[str, str]] = None) -> requests.Session:
    """Create a requests.Session with retry/backoff for transient HTTP errors."""
    session = requests.Session()
    retry = Retry(
        total=3,
        backoff_factor=1.0,
        status_forcelist=[429, 500, 502, 503, 504],
        allowed_methods=["GET", "POST"],
    )
    adapter = HTTPAdapter(max_retries=retry)
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    if headers:
        session.headers.update(headers)
    return session


def extract_repo_and_commit_from_urls(urls: List[str]) -> Tuple[str, str, str]:
    """Extract first plausible repository URL, commit hash, and patch URL from reference URLs.

    Note: Per specification, a reference URL is NOT assumed to be a code patch;
    commit hash is only extracted when the URL explicitly matches a /commit/<sha> path.
    """
    repo_url = ""
    fix_commit = ""
    patch_url = ""

    for url in urls:
        if not url:
            continue
        if not repo_url:
            repo_match = REPO_URL_PATTERN.search(url)
            if repo_match:
                repo_url = repo_match.group(0).rstrip("/")
        if not fix_commit:
            commit_match = COMMIT_URL_PATTERN.search(url)
            if commit_match:
                fix_commit = commit_match.group(1)
                patch_url = url
        if repo_url and fix_commit:
            break

    return repo_url, fix_commit, patch_url


def normalize_cwe(raw_cwe: str) -> str:
    """Extract canonical CWE-NNN identifier if present."""
    if not raw_cwe:
        return ""
    match = CWE_PATTERN.search(raw_cwe)
    return match.group(0).upper() if match else ""


def is_valid_url(url: str) -> bool:
    """Check if string has HTTP/HTTPS scheme and netloc."""
    try:
        parsed = urlparse(url)
        return parsed.scheme in ("http", "https") and bool(parsed.netloc)
    except ValueError:
        return False


class BaseExtractor(ABC):
    """Abstract base class for all GraphShield data source extractors."""

    source_name: str = ""

    def __init__(self, rate_limit_delay: float = 0.0) -> None:
        self.rate_limit_delay = rate_limit_delay
        self._last_request_ts = 0.0
        self.exclusions: List[ExclusionEntry] = []
        self.raw_records: List[Dict[str, Any]] = []
        self.population_size: Optional[int] = None

    def _throttle(self) -> None:
        if self.rate_limit_delay <= 0:
            return
        elapsed = time.monotonic() - self._last_request_ts
        if elapsed < self.rate_limit_delay:
            time.sleep(self.rate_limit_delay - elapsed)
        self._last_request_ts = time.monotonic()

    @abstractmethod
    def fetch_and_extract(self, limit: int = 50, **kwargs: Any) -> List[GraphShieldRecord]:
        """Fetch raw records from the source and map them to GraphShieldRecord."""
        raise NotImplementedError
