"""Extractor for OSV (Open Source Vulnerabilities)."""

from __future__ import annotations

import io
import json
import zipfile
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


class OSVExtractor(BaseExtractor):
    """Extract and map OSV records to GraphShield schema (Section 1.D)."""

    source_name = "osv"
    API_VULN_URL = "https://api.osv.dev/v1/vulns"
    API_QUERY_URL = "https://api.osv.dev/v1/query"
    GCS_ZIP_TEMPLATE = "https://osv-vulnerabilities.storage.googleapis.com/{ecosystem}/all.zip"

    def __init__(self, rate_limit_delay: float = 0.2) -> None:
        super().__init__(rate_limit_delay=rate_limit_delay)
        self.session = build_http_session({"Accept": "application/json"})

    def fetch_and_extract(
        self,
        limit: int = 50,
        local_path: Optional[str] = None,
        osv_ids: Optional[List[str]] = None,
        package_name: Optional[str] = None,
        ecosystem: Optional[str] = None,
        **kwargs: Any,
    ) -> List[GraphShieldRecord]:
        """Fetch OSV records from local JSON/JSONL/dir, OSV REST API, or OSV GCS dump."""
        raw_items: List[Dict[str, Any]] = []

        if local_path:
            raw_items = self._load_local(Path(local_path), limit=limit)
        elif osv_ids:
            for oid in osv_ids[:limit]:
                self._throttle()
                resp = self.session.get(f"{self.API_VULN_URL}/{oid}", timeout=20)
                if resp.status_code == 200:
                    raw_items.append(resp.json())
                else:
                    self.exclusions.append(
                        ExclusionEntry(
                            source=self.source_name,
                            source_record_id=oid,
                            reason=f"HTTP {resp.status_code} from OSV API",
                        )
                    )
        elif package_name:
            payload: Dict[str, Any] = {"package": {"name": package_name}}
            if ecosystem:
                payload["package"]["ecosystem"] = ecosystem
            self._throttle()
            resp = self.session.post(self.API_QUERY_URL, json=payload, timeout=30)
            resp.raise_for_status()
            raw_items = (resp.json().get("vulns") or [])[:limit]
        else:
            raw_items = self._fetch_from_api_seed_packages(limit=limit, ecosystem=ecosystem)

        self.raw_records = raw_items
        if self.population_size is None:
            self.population_size = len(raw_items)

        records: List[GraphShieldRecord] = []
        for item in raw_items:
            rec = self.map_record(item)
            if rec is not None:
                records.append(rec)
        return records

    def _fetch_from_api_seed_packages(self, limit: int, ecosystem: Optional[str] = None) -> List[Dict[str, Any]]:
        """Query OSV /v1/query across well-known packages to collect up to `limit` unique vulns quickly."""
        seed_packages = [
            ("PyPI", "tensorflow"),
            ("PyPI", "django"),
            ("PyPI", "pillow"),
            ("PyPI", "cryptography"),
            ("Maven", "org.apache.logging.log4j:log4j-core"),
            ("npm", "lodash"),
            ("PyPI", "requests"),
            ("PyPI", "urllib3"),
            ("PyPI", "flask"),
            ("npm", "express"),
            ("npm", "axios"),
            ("PyPI", "aiohttp"),
            ("PyPI", "jinja2"),
            ("PyPI", "werkzeug"),
            ("PyPI", "numpy"),
            ("PyPI", "scipy"),
            ("PyPI", "tornado"),
            ("PyPI", "fastapi"),
            ("PyPI", "pydantic"),
            ("PyPI", "sqlalchemy"),
            ("npm", "minimist"),
            ("npm", "webpack"),
            ("npm", "serialize-javascript"),
            ("Go", "stdlib"),
        ]
        if ecosystem:
            seed_packages = [(ecosystem, pkg) for eco, pkg in seed_packages if eco.lower() == ecosystem.lower()]

        seen_ids: set[str] = set()
        items: List[Dict[str, Any]] = []
        for eco, pkg in seed_packages:
            if len(items) >= limit:
                break
            self._throttle()
            resp = self.session.post(
                self.API_QUERY_URL,
                json={"package": {"ecosystem": eco, "name": pkg}},
                timeout=30,
            )
            if resp.status_code != 200:
                continue
            for v in resp.json().get("vulns") or []:
                vid = v.get("id")
                if vid and vid not in seen_ids:
                    seen_ids.add(vid)
                    items.append(v)
                    if len(items) >= limit:
                        break
        return items

    def _load_local(self, path: Path, limit: int) -> List[Dict[str, Any]]:
        items: List[Dict[str, Any]] = []
        if path.is_file():
            if path.suffix == ".jsonl":
                with path.open("r", encoding="utf-8") as fh:
                    for line in fh:
                        if len(items) >= limit:
                            break
                        if line.strip():
                            items.append(json.loads(line))
            else:
                data = json.loads(path.read_text(encoding="utf-8"))
                items = (data if isinstance(data, list) else [data])[:limit]
        elif path.is_dir():
            for json_file in sorted(path.rglob("*.json")):
                if len(items) >= limit:
                    break
                items.append(json.loads(json_file.read_text(encoding="utf-8")))
        return items

    def map_record(self, raw: Dict[str, Any]) -> Optional[GraphShieldRecord]:
        """Map an OSV JSON record to GraphShieldRecord."""
        osv_id = (raw.get("id") or "").strip()
        if not osv_id:
            self.exclusions.append(
                ExclusionEntry(
                    source=self.source_name,
                    source_record_id="<unknown>",
                    reason="Missing OSV id",
                )
            )
            return None

        # CVE ID from aliases (or id itself if CVE-*)
        cve_id = osv_id if osv_id.upper().startswith("CVE-") else ""
        if not cve_id:
            for alias in raw.get("aliases") or []:
                if isinstance(alias, str) and alias.upper().startswith("CVE-"):
                    cve_id = alias.strip()
                    break

        # CWE ID from database_specific (source-dependent)
        cwe_id = ""
        db_spec = raw.get("database_specific") or {}
        if isinstance(db_spec, dict):
            cwe_candidates = db_spec.get("cwe_ids") or []
            if isinstance(cwe_candidates, list) and cwe_candidates:
                cwe_id = normalize_cwe(str(cwe_candidates[0]))
            elif db_spec.get("cwe_id"):
                cwe_id = normalize_cwe(str(db_spec.get("cwe_id")))

        # Affected ranges -> repo, conditions, and GIT-only commits
        repo_url = ""
        vulnerable_commit = ""
        fix_commit = ""
        conditions: List[str] = []

        for aff in raw.get("affected") or []:
            pkg = aff.get("package") or {}
            pkg_label = f"{pkg.get('ecosystem', '')}:{pkg.get('name', '')}".strip(":")
            for rng in aff.get("ranges") or []:
                rng_type = (rng.get("type") or "").upper()
                if not repo_url and rng.get("repo"):
                    repo_url = rng["repo"].strip()
                events = rng.get("events") or []
                for ev in events:
                    if not isinstance(ev, dict):
                        continue
                    if "introduced" in ev:
                        val = str(ev["introduced"]).strip()
                        if rng_type == "GIT" and val and val != "0" and not vulnerable_commit:
                            vulnerable_commit = val
                        conditions.append(f"{pkg_label} introduced={val}".strip())
                    if "fixed" in ev:
                        val = str(ev["fixed"]).strip()
                        if rng_type == "GIT" and val and not fix_commit:
                            fix_commit = val
                        conditions.append(f"{pkg_label} fixed={val}".strip())

        ref_urls = [r.get("url", "") for r in (raw.get("references") or []) if isinstance(r, dict)]
        ref_repo, ref_commit, patch_url = extract_repo_and_commit_from_urls(ref_urls)
        if not repo_url:
            repo_url = ref_repo
        if not fix_commit:
            fix_commit = ref_commit

        advisory_desc = (raw.get("details") or raw.get("summary") or "").strip()

        availability = {
            "sample_id": Availability.DERIVED,
            "cve_id": Availability.PARTIAL if cve_id else Availability.MISSING,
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
            "vulnerable_commit": Availability.PARTIAL if vulnerable_commit else Availability.MISSING,
            "fix_commit": Availability.PARTIAL if fix_commit else Availability.MISSING,
            "root_cause_id": Availability.NOT_STANDARDIZED,
            "lineage_id": Availability.NOT_STANDARDIZED,
            "vulnerable_graph_path": Availability.NOT_STANDARDIZED,
            "fixed_graph_path": Availability.NOT_STANDARDIZED,
            "verification_status": Availability.DERIVED,
        }

        return GraphShieldRecord(
            sample_id=f"osv:{osv_id}",
            cve_id=cve_id,
            cwe_id=cwe_id,
            language="",
            repository=repo_url,
            conditions=conditions,
            vulnerable_commit=vulnerable_commit,
            fix_commit=fix_commit,
            source_database="OSV",
            source_record_id=osv_id,
            source_url=f"https://osv.dev/vulnerability/{osv_id}",
            published_date=(raw.get("published") or "").strip(),
            last_modified_date=(raw.get("modified") or "").strip(),
            advisory_description=advisory_desc,
            patch_url=patch_url,
            field_availability=availability,
        )
