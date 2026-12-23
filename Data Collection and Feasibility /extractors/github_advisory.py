"""Extractor for GitHub Advisory Database REST API / local JSON."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

from extractors.base import (
    BaseExtractor,
    build_http_session,
    extract_repo_and_commit_from_urls,
    normalize_cwe,
)
from quality import ExclusionEntry
from schema import Availability, GraphShieldRecord


class GitHubAdvisoryExtractor(BaseExtractor):
    """Extract and map GitHub Advisory Database records (Section 1.C)."""

    source_name = "github_advisory"
    API_URL = "https://api.github.com/advisories"

    def __init__(self, token: Optional[str] = None) -> None:
        super().__init__(rate_limit_delay=0.25)
        tok = token or os.environ.get("GITHUB_TOKEN")
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if tok:
            headers["Authorization"] = f"Bearer {tok}"
        self.session = build_http_session(headers)

    def fetch_and_extract(
        self,
        limit: int = 50,
        local_path: Optional[str] = None,
        advisory_type: str = "reviewed",
        **kwargs: Any,
    ) -> List[GraphShieldRecord]:
        """Fetch GitHub advisories from local JSON/JSONL or GitHub REST API."""
        raw_items: List[Dict[str, Any]] = []

        if local_path:
            path = Path(local_path)
            if path.suffix == ".jsonl":
                with path.open("r", encoding="utf-8") as fh:
                    for line in fh:
                        if len(raw_items) >= limit:
                            break
                        if line.strip():
                            raw_items.append(json.loads(line))
            else:
                data = json.loads(path.read_text(encoding="utf-8"))
                raw_items = (data if isinstance(data, list) else [data])[:limit]
        else:
            url: Optional[str] = self.API_URL
            params: Optional[Dict[str, Any]] = {
                "type": advisory_type,
                "per_page": min(100, limit),
            }
            while url and len(raw_items) < limit:
                self._throttle()
                resp = self.session.get(url, params=params, timeout=30)
                resp.raise_for_status()
                batch = resp.json()
                if not batch:
                    break
                raw_items.extend(batch)
                # Follow pagination Link header if present
                url = resp.links.get("next", {}).get("url")
                params = None
            raw_items = raw_items[:limit]

        self.raw_records = raw_items
        if self.population_size is None:
            self.population_size = len(raw_items)

        records: List[GraphShieldRecord] = []
        for item in raw_items:
            rec = self.map_record(item)
            if rec is not None:
                records.append(rec)
        return records

    def map_record(self, raw: Dict[str, Any]) -> Optional[GraphShieldRecord]:
        """Map a GitHub Advisory record to GraphShieldRecord.

        Note (Section 1.C): Does NOT convert package.ecosystem into language,
        and does NOT treat first_patched_version as code-level fixed_patterns.
        """
        ghsa_id = (raw.get("ghsa_id") or "").strip()
        if not ghsa_id:
            self.exclusions.append(
                ExclusionEntry(
                    source=self.source_name,
                    source_record_id="<unknown>",
                    reason="Missing ghsa_id",
                )
            )
            return None

        cve_id = (raw.get("cve_id") or "").strip()

        # CWE extraction from cwes list
        cwe_id = ""
        for cwe in raw.get("cwes") or []:
            candidate = normalize_cwe(cwe.get("cwe_id") or "")
            if candidate:
                cwe_id = candidate
                break

        # Repository from source_code_location or references
        ref_urls = [r if isinstance(r, str) else r.get("url", "") for r in (raw.get("references") or [])]
        repo_url, fix_commit, patch_url = extract_repo_and_commit_from_urls(ref_urls)
        source_code_loc = (raw.get("source_code_location") or "").strip()
        if source_code_loc and not repo_url:
            repo_url = source_code_loc

        # Conditions from vulnerable_version_range
        conditions: List[str] = []
        for vuln in raw.get("vulnerabilities") or []:
            pkg = vuln.get("package") or {}
            pkg_name = pkg.get("name") or ""
            eco = pkg.get("ecosystem") or ""
            vrange = vuln.get("vulnerable_version_range") or ""
            if pkg_name or vrange:
                conditions.append(f"{eco}:{pkg_name} {vrange}".strip())

        advisory_desc = (raw.get("description") or raw.get("summary") or "").strip()

        availability = {
            "sample_id": Availability.DERIVED,
            "cve_id": Availability.PARTIAL if cve_id else Availability.MISSING,
            "cwe_id": Availability.PARTIAL if cwe_id else Availability.MISSING,
            # Specification 1.C: ecosystem is not always a programming language; do not auto-convert.
            "language": Availability.NOT_STANDARDIZED,
            "repository": Availability.PARTIAL if repo_url else Availability.MISSING,
            "source": Availability.NOT_STANDARDIZED,
            "sink": Availability.NOT_STANDARDIZED,
            "missing_guard": Availability.NOT_STANDARDIZED,
            "conditions": Availability.PARTIAL if conditions else Availability.MISSING,
            "fixed_patterns": Availability.NOT_STANDARDIZED,
            "vulnerable_code": Availability.MISSING,
            "fixed_code": Availability.MISSING,
            "fix_diff": Availability.MISSING,
            "vulnerable_commit": Availability.MISSING,
            "fix_commit": Availability.PARTIAL if fix_commit else Availability.MISSING,
            "root_cause_id": Availability.NOT_STANDARDIZED,
            "lineage_id": Availability.NOT_STANDARDIZED,
            "vulnerable_graph_path": Availability.NOT_STANDARDIZED,
            "fixed_graph_path": Availability.NOT_STANDARDIZED,
            "verification_status": Availability.DERIVED,
        }

        return GraphShieldRecord(
            sample_id=f"ghsa:{ghsa_id}",
            cve_id=cve_id,
            cwe_id=cwe_id,
            language="",
            repository=repo_url,
            conditions=conditions,
            fix_commit=fix_commit,
            source_database="GitHub Advisory Database",
            source_record_id=ghsa_id,
            source_url=(raw.get("html_url") or f"https://github.com/advisories/{ghsa_id}").strip(),
            published_date=(raw.get("published_at") or "").strip(),
            last_modified_date=(raw.get("updated_at") or "").strip(),
            advisory_description=advisory_desc,
            patch_url=patch_url,
            field_availability=availability,
        )
