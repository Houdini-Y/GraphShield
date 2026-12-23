"""Extractor for NVD Vulnerability API v2.0."""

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


class NVDExtractor(BaseExtractor):
    """Extract and map NVD CVE API v2.0 records to GraphShield schema (Section 1.B)."""

    source_name = "nvd"
    API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    def __init__(self, api_key: Optional[str] = None) -> None:
        key = api_key or os.environ.get("NVD_API_KEY")
        # NVD allows 50 req/30s with key (0.6s), 5 req/30s without key (6.0s)
        delay = 0.7 if key else 6.1
        super().__init__(rate_limit_delay=delay)
        headers = {"Accept": "application/json"}
        if key:
            headers["apiKey"] = key
        self.session = build_http_session(headers)

    def fetch_and_extract(
        self,
        limit: int = 50,
        local_path: Optional[str] = None,
        pub_start_date: Optional[str] = None,
        pub_end_date: Optional[str] = None,
        **kwargs: Any,
    ) -> List[GraphShieldRecord]:
        """Fetch NVD CVE records from local JSON or NVD REST API v2.0."""
        raw_items: List[Dict[str, Any]] = []

        if local_path:
            data = json.loads(Path(local_path).read_text(encoding="utf-8"))
            vulns = data.get("vulnerabilities", data if isinstance(data, list) else [])
            self.population_size = data.get("totalResults", len(vulns)) if isinstance(data, dict) else len(vulns)
            raw_items = vulns[:limit]
        else:
            start_index = 0
            while len(raw_items) < limit:
                page_size = min(2000, limit - len(raw_items))
                params: Dict[str, Any] = {
                    "startIndex": start_index,
                    "resultsPerPage": page_size,
                }
                if pub_start_date and pub_end_date:
                    params["pubStartDate"] = pub_start_date
                    params["pubEndDate"] = pub_end_date

                self._throttle()
                resp = self.session.get(self.API_URL, params=params, timeout=30)
                resp.raise_for_status()
                payload = resp.json()
                if self.population_size is None:
                    self.population_size = payload.get("totalResults")

                vulns = payload.get("vulnerabilities") or []
                if not vulns:
                    break
                raw_items.extend(vulns)
                start_index += len(vulns)
                if start_index >= (self.population_size or 0):
                    break
            raw_items = raw_items[:limit]

        self.raw_records = raw_items
        records: List[GraphShieldRecord] = []
        for item in raw_items:
            rec = self.map_record(item)
            if rec is not None:
                records.append(rec)
        return records

    def map_record(self, raw: Dict[str, Any]) -> Optional[GraphShieldRecord]:
        """Map an NVD vulnerability wrapper ({'cve': ...}) or cve dict."""
        cve = raw.get("cve") if "cve" in raw else raw
        cve_id = (cve.get("id") or "").strip()
        if not cve_id:
            self.exclusions.append(
                ExclusionEntry(
                    source=self.source_name,
                    source_record_id="<unknown>",
                    reason="Missing cve.id",
                )
            )
            return None

        # CWE extraction from cve.weaknesses
        cwe_id = ""
        for weakness in cve.get("weaknesses") or []:
            for desc in weakness.get("description") or []:
                candidate = normalize_cwe(desc.get("value") or "")
                if candidate:
                    cwe_id = candidate
                    break
            if cwe_id:
                break

        # Description (prefer English)
        descriptions = cve.get("descriptions") or []
        advisory_desc = ""
        for d in descriptions:
            if (d.get("lang") or "").lower() == "en" and d.get("value"):
                advisory_desc = d["value"].strip()
                break
        if not advisory_desc and descriptions:
            advisory_desc = (descriptions[0].get("value") or "").strip()

        # References -> repository, fix_commit, patch_url
        ref_urls = [r.get("url", "") for r in (cve.get("references") or []) if isinstance(r, dict)]
        repo_url, fix_commit, patch_url = extract_repo_and_commit_from_urls(ref_urls)

        # Conditions from CPE configurations
        conditions: List[str] = []
        for cfg in cve.get("configurations") or []:
            for node in cfg.get("nodes") or []:
                for cpe_match in node.get("cpeMatch") or []:
                    if cpe_match.get("vulnerable"):
                        crit = cpe_match.get("criteria") or ""
                        if crit:
                            conditions.append(crit)

        availability = {
            "sample_id": Availability.DERIVED,
            "cve_id": Availability.NATIVE,
            "cwe_id": Availability.PARTIAL if cwe_id else Availability.MISSING,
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
            sample_id=f"nvd:{cve_id}",
            cve_id=cve_id,
            cwe_id=cwe_id,
            language="",
            repository=repo_url,
            conditions=conditions,
            fix_commit=fix_commit,
            source_database="NVD",
            source_record_id=cve_id,
            source_url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            published_date=(cve.get("published") or "").strip(),
            last_modified_date=(cve.get("lastModified") or "").strip(),
            advisory_description=advisory_desc,
            patch_url=patch_url,
            field_availability=availability,
        )
