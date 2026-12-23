"""Extractor for JsVul JSONL dataset (Section 1.F)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from extractors.base import BaseExtractor, normalize_cwe
from quality import ExclusionEntry
from schema import Availability, GraphShieldRecord


class JsVulExtractor(BaseExtractor):
    """Extract and map released JsVul JSONL records without assuming undocumented fields."""

    source_name = "jsvul"

    def fetch_and_extract(
        self,
        limit: int = 50,
        local_path: Optional[str] = None,
        **kwargs: Any,
    ) -> List[GraphShieldRecord]:
        """Read released JsVul JSONL file(s) from local_path."""
        if not local_path:
            return []

        path = Path(local_path)
        if not path.exists():
            return []

        raw_items: List[Dict[str, Any]] = []
        files = [path] if path.is_file() else sorted(path.rglob("*.jsonl"))

        total_lines = 0
        for fpath in files:
            with fpath.open("r", encoding="utf-8") as fh:
                for line in fh:
                    if not line.strip():
                        continue
                    total_lines += 1
                    if len(raw_items) < limit:
                        raw_items.append(json.loads(line))

        self.population_size = total_lines
        self.raw_records = raw_items

        records: List[GraphShieldRecord] = []
        for idx, item in enumerate(raw_items):
            rec = self.map_record(item, idx=idx)
            if rec is not None:
                records.append(rec)
        return records

    @staticmethod
    def _first_present(raw: Dict[str, Any], keys: List[str]) -> str:
        for k in keys:
            val = raw.get(k)
            if val is not None and str(val).strip():
                return str(val).strip()
        return ""

    def map_record(self, raw: Dict[str, Any], idx: int = 0) -> Optional[GraphShieldRecord]:
        """Map an inspected JsVul JSONL record using only explicitly present fields."""
        record_id = self._first_present(raw, ["id", "sample_id", "commit_id", "cve_id"]) or str(idx)
        cve_id = self._first_present(raw, ["cve_id", "cve"])
        cwe_raw = self._first_present(raw, ["cwe_id", "cwe"])
        if not cwe_raw and isinstance(raw.get("cwe_ids"), list) and raw["cwe_ids"]:
            cwe_raw = str(raw["cwe_ids"][0])
        cwe_id = normalize_cwe(cwe_raw)

        language = self._first_present(raw, ["language", "lang"])
        repository = self._first_present(raw, ["repository", "repo_url", "repo"])
        vuln_code = self._first_present(raw, ["vulnerable_code", "func_before", "code_before"])
        fixed_code = self._first_present(raw, ["fixed_code", "func_after", "code_after"])
        fix_diff = self._first_present(raw, ["fix_diff", "diff"])
        vuln_commit = self._first_present(raw, ["vulnerable_commit", "parent_commit"])
        fix_commit = self._first_present(raw, ["fix_commit", "commit_id", "commit_hash"])

        if not vuln_code and not fixed_code and not cve_id:
            self.exclusions.append(
                ExclusionEntry(
                    source=self.source_name,
                    source_record_id=record_id,
                    reason="Record lacks both code pair and cve_id",
                )
            )
            return None

        availability = {
            "sample_id": Availability.DERIVED,
            "cve_id": Availability.NATIVE if cve_id else Availability.MISSING,
            "cwe_id": Availability.NATIVE if cwe_id else Availability.MISSING,
            "language": Availability.NATIVE if language else Availability.MISSING,
            "repository": Availability.NATIVE if repository else Availability.MISSING,
            "source": Availability.NOT_STANDARDIZED,
            "sink": Availability.NOT_STANDARDIZED,
            "missing_guard": Availability.NOT_STANDARDIZED,
            "conditions": Availability.NOT_STANDARDIZED,
            "fixed_patterns": Availability.NOT_STANDARDIZED,
            "vulnerable_code": Availability.NATIVE if vuln_code else Availability.MISSING,
            "fixed_code": Availability.NATIVE if fixed_code else Availability.MISSING,
            "fix_diff": Availability.NATIVE if fix_diff else Availability.MISSING,
            "vulnerable_commit": Availability.NATIVE if vuln_commit else Availability.MISSING,
            "fix_commit": Availability.NATIVE if fix_commit else Availability.MISSING,
            "root_cause_id": Availability.NOT_STANDARDIZED,
            "lineage_id": Availability.NOT_STANDARDIZED,
            "vulnerable_graph_path": Availability.NOT_STANDARDIZED,
            "fixed_graph_path": Availability.NOT_STANDARDIZED,
            "verification_status": Availability.DERIVED,
        }

        return GraphShieldRecord(
            sample_id=f"jsvul:{record_id}",
            cve_id=cve_id,
            cwe_id=cwe_id,
            language=language,
            repository=repository,
            vulnerable_code=vuln_code,
            fixed_code=fixed_code,
            fix_diff=fix_diff,
            vulnerable_commit=vuln_commit,
            fix_commit=fix_commit,
            source_database="JsVul",
            source_record_id=record_id,
            source_url=repository,
            published_date=self._first_present(raw, ["publish_time", "published_date"]),
            advisory_description=self._first_present(raw, ["description", "summary"]),
            fix_commit_message=self._first_present(raw, ["commit_message", "fix_commit_message"]),
            file_path=self._first_present(raw, ["file_path", "filename"]),
            function_name=self._first_present(raw, ["function_name", "func_name"]),
            code_granularity="function" if (vuln_code or fixed_code) else "",
            field_availability=availability,
        )
