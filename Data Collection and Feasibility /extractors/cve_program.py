"""Extractor for CVE Program (CVE List V5 / CVE Services API)."""

from __future__ import annotations

import json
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


class CVEProgramExtractor(BaseExtractor):
    """Extract and map CVE List V5 records to GraphShield schema (Section 1.A)."""

    source_name = "cve_program"
    API_BASE = "https://cveawg.mitre.org/api/cve"
    DELTA_LOG_URL = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json"

    def __init__(self, rate_limit_delay: float = 0.1) -> None:
        super().__init__(rate_limit_delay=rate_limit_delay)
        self.session = build_http_session({"Accept": "application/json"})

    def fetch_and_extract(
        self,
        limit: int = 50,
        cve_ids: Optional[List[str]] = None,
        local_path: Optional[str] = None,
        **kwargs: Any,
    ) -> List[GraphShieldRecord]:
        """Fetch CVE V5 records from a local directory/file, CVE Services API, or cvelistV5 deltaLog."""
        raw_items: List[Dict[str, Any]] = []

        if local_path:
            raw_items = self._load_local(Path(local_path), limit=limit)
        elif cve_ids:
            for cve_id in cve_ids[:limit]:
                self._throttle()
                resp = self.session.get(f"{self.API_BASE}/{cve_id}", timeout=20)
                if resp.status_code == 200:
                    raw_items.append(resp.json())
                else:
                    self.exclusions.append(
                        ExclusionEntry(
                            source=self.source_name,
                            source_record_id=cve_id,
                            reason=f"HTTP {resp.status_code} from CVE Services API",
                        )
                    )
        else:
            raw_items = self._fetch_from_delta_log(limit=limit)

        self.raw_records = raw_items
        if self.population_size is None:
            self.population_size = len(raw_items)

        records: List[GraphShieldRecord] = []
        for raw in raw_items:
            rec = self.map_record(raw)
            if rec is not None:
                records.append(rec)
        return records

    def _fetch_from_delta_log(self, limit: int) -> List[Dict[str, Any]]:
        """Fetch latest CVE V5 records using cvelistV5 deltaLog.json."""
        resp = self.session.get(self.DELTA_LOG_URL, timeout=30)
        resp.raise_for_status()
        deltas = resp.json()

        seen_ids: set[str] = set()
        targets: List[tuple[str, str]] = []
        for entry in deltas:
            for bucket in ("new", "updated"):
                for item in entry.get(bucket) or []:
                    cid = item.get("cveId")
                    link = item.get("githubLink")
                    if cid and link and cid not in seen_ids:
                        seen_ids.add(cid)
                        targets.append((cid, link))
                        if len(targets) >= limit:
                            break
                if len(targets) >= limit:
                    break
            if len(targets) >= limit:
                break

        self.population_size = len(seen_ids)
        items: List[Dict[str, Any]] = []
        for cid, link in targets:
            self._throttle()
            r = self.session.get(link, timeout=20)
            if r.status_code == 200:
                items.append(r.json())
            else:
                self.exclusions.append(
                    ExclusionEntry(
                        source=self.source_name,
                        source_record_id=cid,
                        reason=f"HTTP {r.status_code} from cvelistV5",
                    )
                )
        return items

    def _load_local(self, path: Path, limit: int) -> List[Dict[str, Any]]:
        items: List[Dict[str, Any]] = []
        if path.is_file():
            if path.suffix == ".jsonl":
                with path.open("r", encoding="utf-8") as fh:
                    for line in fh:
                        if len(items) >= limit:
                            break
                        line = line.strip()
                        if line:
                            items.append(json.loads(line))
            else:
                data = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(data, list):
                    items = data[:limit]
                elif isinstance(data, dict):
                    items = [data]
        elif path.is_dir():
            for json_file in sorted(path.rglob("CVE-*.json")):
                if len(items) >= limit:
                    break
                items.append(json.loads(json_file.read_text(encoding="utf-8")))
        return items

    def map_record(self, raw: Dict[str, Any]) -> Optional[GraphShieldRecord]:
        """Map a single CVE V5 JSON record to GraphShieldRecord."""
        meta = raw.get("cveMetadata") or {}
        cve_id = (meta.get("cveId") or "").strip()
        if not cve_id:
            self.exclusions.append(
                ExclusionEntry(
                    source=self.source_name,
                    source_record_id="<unknown>",
                    reason="Missing cveMetadata.cveId",
                )
            )
            return None

        cna = (raw.get("containers") or {}).get("cna") or {}

        # CWE extraction from containers.cna.problemTypes
        cwe_id = ""
        for pt in cna.get("problemTypes") or []:
            for desc in pt.get("descriptions") or []:
                candidate = normalize_cwe(desc.get("cweId") or desc.get("description") or "")
                if candidate:
                    cwe_id = candidate
                    break
            if cwe_id:
                break

        # Description (prefer English)
        descriptions = cna.get("descriptions") or []
        advisory_desc = ""
        for d in descriptions:
            if (d.get("lang") or "").lower().startswith("en") and d.get("value"):
                advisory_desc = d["value"].strip()
                break
        if not advisory_desc and descriptions:
            advisory_desc = (descriptions[0].get("value") or "").strip()

        # References -> repository, fix_commit, patch_url
        ref_urls = [r.get("url", "") for r in (cna.get("references") or []) if isinstance(r, dict)]
        repo_url, fix_commit, patch_url = extract_repo_and_commit_from_urls(ref_urls)

        # Conditions from affected product/version metadata
        conditions: List[str] = []
        for aff in cna.get("affected") or []:
            product = aff.get("product") or ""
            vendor = aff.get("vendor") or ""
            versions = [
                v.get("version", "")
                for v in (aff.get("versions") or [])
                if v.get("status") == "affected" and v.get("version")
            ]
            if product or versions:
                label = f"{vendor}/{product}".strip("/")
                ver_str = ", ".join(versions) if versions else "unspecified"
                conditions.append(f"{label} ({ver_str})")

        # Solutions / workarounds (partial remediation info, not code-level fix pattern)
        fixed_patterns: List[str] = []
        for sol in (cna.get("solutions") or []) + (cna.get("workarounds") or []):
            val = (sol.get("value") or "").strip()
            if val:
                fixed_patterns.append(val)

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
            "fixed_patterns": Availability.PARTIAL if fixed_patterns else Availability.MISSING,
            "vulnerable_code": Availability.MISSING,
            "fixed_code": Availability.MISSING,
            "fix_diff": Availability.MISSING,
            "vulnerable_commit": Availability.NOT_STANDARDIZED,
            "fix_commit": Availability.PARTIAL if fix_commit else Availability.MISSING,
            "root_cause_id": Availability.NOT_STANDARDIZED,
            "lineage_id": Availability.NOT_STANDARDIZED,
            "vulnerable_graph_path": Availability.NOT_STANDARDIZED,
            "fixed_graph_path": Availability.NOT_STANDARDIZED,
            "verification_status": Availability.DERIVED,
        }

        return GraphShieldRecord(
            sample_id=f"cve_program:{cve_id}",
            cve_id=cve_id,
            cwe_id=cwe_id,
            language="",
            repository=repo_url,
            conditions=conditions,
            fixed_patterns=fixed_patterns,
            fix_commit=fix_commit,
            source_database="CVE Program",
            source_record_id=cve_id,
            source_url=f"https://www.cve.org/CVERecord?id={cve_id}",
            published_date=(meta.get("datePublished") or "").strip(),
            last_modified_date=(meta.get("dateUpdated") or "").strip(),
            advisory_description=advisory_desc,
            patch_url=patch_url,
            field_availability=availability,
        )
