"""Extractor for CVEfixes relational SQLite database (Section 1.E)."""

from __future__ import annotations

import ast
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional

from extractors.base import BaseExtractor, normalize_cwe
from quality import ExclusionEntry
from schema import Availability, GraphShieldRecord


class CVEfixesExtractor(BaseExtractor):
    """Extract and map CVEfixes SQLite records to GraphShield schema (Section 1.E).

    Respects all 5 specification caveats:
    1. fixes.hash is fix_commit, never assumed to be vulnerable_commit.
    2. vulnerable_commit is only derived when commits.parents has a single verified parent.
    3. file_change.code_before / code_after are file-level.
    4. method_change rows preserve their link to file_change and before_change flag.
    5. File-level code pairs are never mislabeled as function-level.
    """

    source_name = "cvefixes"

    def fetch_and_extract(
        self,
        limit: int = 50,
        local_path: Optional[str] = None,
        granularity: str = "auto",
        **kwargs: Any,
    ) -> List[GraphShieldRecord]:
        """Query CVEfixes SQLite DB at local_path."""
        if not local_path or not Path(local_path).exists():
            return []

        conn = sqlite3.connect(local_path)
        conn.row_factory = sqlite3.Row
        try:
            total_row = conn.execute("SELECT COUNT(*) AS cnt FROM file_change").fetchone()
            self.population_size = int(total_row["cnt"]) if total_row else 0

            query = """
                SELECT
                    c.cve_id,
                    c.published_date,
                    c.last_modified_date,
                    c.description AS cve_description,
                    f.hash AS fix_hash,
                    f.repo_url AS fixes_repo_url,
                    r.repo_url AS repo_table_url,
                    r.repo_language,
                    cm.msg AS commit_msg,
                    cm.parents AS commit_parents,
                    fc.file_change_id,
                    fc.filename,
                    fc.old_path,
                    fc.new_path,
                    fc.diff,
                    fc.code_before,
                    fc.code_after,
                    fc.programming_language,
                    (
                        SELECT cw.cwe_id
                        FROM cwe_classification cw
                        WHERE cw.cve_id = c.cve_id
                        LIMIT 1
                    ) AS cwe_id
                FROM file_change fc
                JOIN commits cm ON cm.hash = fc.hash
                JOIN fixes f ON f.hash = fc.hash
                JOIN cve c ON c.cve_id = f.cve_id
                LEFT JOIN repository r ON r.repo_url = f.repo_url
                LIMIT ?
            """
            rows = conn.execute(query, (limit,)).fetchall()

            records: List[GraphShieldRecord] = []
            raw_items: List[Dict[str, Any]] = []

            for row in rows:
                row_dict = dict(row)
                raw_items.append(row_dict)

                if granularity in ("auto", "function"):
                    methods = conn.execute(
                        """
                        SELECT method_change_id, name, start_line, end_line, code, before_change
                        FROM method_change
                        WHERE file_change_id = ?
                        """,
                        (row_dict["file_change_id"],),
                    ).fetchall()
                    if methods and granularity in ("auto", "function"):
                        method_recs = self._map_method_changes(row_dict, [dict(m) for m in methods])
                        if method_recs:
                            records.extend(method_recs)
                            continue
                        if granularity == "function":
                            self.exclusions.append(
                                ExclusionEntry(
                                    source=self.source_name,
                                    source_record_id=f"{row_dict['cve_id']}:{row_dict['file_change_id']}",
                                    reason="No paired before/after method_change rows",
                                )
                            )
                            continue

                rec = self._map_file_change(row_dict)
                records.append(rec)

            self.raw_records = raw_items
            return records
        finally:
            conn.close()

    @staticmethod
    def _derive_single_parent_commit(parents_raw: Any) -> str:
        """Return parent hash only if commits.parents unambiguously identifies one parent."""
        if not parents_raw:
            return ""
        text = str(parents_raw).strip()
        if text.startswith("["):
            try:
                parsed = ast.literal_eval(text)
                if isinstance(parsed, list) and len(parsed) == 1 and isinstance(parsed[0], str):
                    return parsed[0].strip()
                return ""
            except (ValueError, SyntaxError):
                return ""
        parts = [p.strip() for p in text.split(",") if p.strip()]
        return parts[0] if len(parts) == 1 else ""

    def _build_common_fields(self, row: Dict[str, Any]) -> Dict[str, Any]:
        cve_id = (row.get("cve_id") or "").strip()
        cwe_id = normalize_cwe(row.get("cwe_id") or "")
        lang = (row.get("programming_language") or row.get("repo_language") or "").strip()
        repo = (row.get("fixes_repo_url") or row.get("repo_table_url") or "").strip()
        fix_commit = (row.get("fix_hash") or "").strip()
        vuln_commit = self._derive_single_parent_commit(row.get("commit_parents"))
        file_path = (row.get("new_path") or row.get("old_path") or row.get("filename") or "").strip()
        return {
            "cve_id": cve_id,
            "cwe_id": cwe_id,
            "language": lang,
            "repository": repo,
            "fix_commit": fix_commit,
            "vulnerable_commit": vuln_commit,
            "file_path": file_path,
        }

    def _map_file_change(self, row: Dict[str, Any]) -> GraphShieldRecord:
        common = self._build_common_fields(row)
        fc_id = row["file_change_id"]
        vuln_code = row.get("code_before") or ""
        fixed_code = row.get("code_after") or ""
        fix_diff = row.get("diff") or ""

        availability = {
            "sample_id": Availability.DERIVED,
            "cve_id": Availability.NATIVE if common["cve_id"] else Availability.MISSING,
            "cwe_id": Availability.NATIVE if common["cwe_id"] else Availability.MISSING,
            "language": Availability.NATIVE if common["language"] else Availability.MISSING,
            "repository": Availability.NATIVE if common["repository"] else Availability.MISSING,
            "source": Availability.NOT_STANDARDIZED,
            "sink": Availability.NOT_STANDARDIZED,
            "missing_guard": Availability.NOT_STANDARDIZED,
            "conditions": Availability.NOT_STANDARDIZED,
            "fixed_patterns": Availability.NOT_STANDARDIZED,
            "vulnerable_code": Availability.NATIVE if vuln_code else Availability.MISSING,
            "fixed_code": Availability.NATIVE if fixed_code else Availability.MISSING,
            "fix_diff": Availability.NATIVE if fix_diff else Availability.MISSING,
            "vulnerable_commit": Availability.DERIVED if common["vulnerable_commit"] else Availability.MISSING,
            "fix_commit": Availability.NATIVE if common["fix_commit"] else Availability.MISSING,
            "root_cause_id": Availability.NOT_STANDARDIZED,
            "lineage_id": Availability.NOT_STANDARDIZED,
            "vulnerable_graph_path": Availability.NOT_STANDARDIZED,
            "fixed_graph_path": Availability.NOT_STANDARDIZED,
            "verification_status": Availability.DERIVED,
        }

        return GraphShieldRecord(
            sample_id=f"cvefixes:fc:{fc_id}",
            cve_id=common["cve_id"],
            cwe_id=common["cwe_id"],
            language=common["language"],
            repository=common["repository"],
            vulnerable_code=vuln_code,
            fixed_code=fixed_code,
            fix_diff=fix_diff,
            vulnerable_commit=common["vulnerable_commit"],
            fix_commit=common["fix_commit"],
            source_database="CVEfixes",
            source_record_id=f"{common['cve_id']}:fc:{fc_id}",
            source_url=common["repository"],
            published_date=str(row.get("published_date") or ""),
            last_modified_date=str(row.get("last_modified_date") or ""),
            advisory_description=str(row.get("cve_description") or ""),
            fix_commit_message=str(row.get("commit_msg") or ""),
            file_path=common["file_path"],
            code_granularity="file",
            field_availability=availability,
        )

    def _map_method_changes(
        self, row: Dict[str, Any], methods: List[Dict[str, Any]]
    ) -> List[GraphShieldRecord]:
        """Pair method_change rows by function name using before_change flag."""
        common = self._build_common_fields(row)
        fc_id = row["file_change_id"]
        by_name: Dict[str, Dict[str, Dict[str, Any]]] = {}

        for m in methods:
            name = (m.get("name") or "").strip()
            if not name:
                continue
            bucket = by_name.setdefault(name, {})
            is_before = str(m.get("before_change")).lower() in ("1", "true")
            bucket["before" if is_before else "after"] = m

        records: List[GraphShieldRecord] = []
        for name, pair in by_name.items():
            before_m = pair.get("before")
            after_m = pair.get("after")
            vuln_code = (before_m.get("code") or "") if before_m else ""
            fixed_code = (after_m.get("code") or "") if after_m else ""
            ref_m = before_m or after_m
            if not ref_m:
                continue

            availability = {
                "sample_id": Availability.DERIVED,
                "cve_id": Availability.NATIVE if common["cve_id"] else Availability.MISSING,
                "cwe_id": Availability.NATIVE if common["cwe_id"] else Availability.MISSING,
                "language": Availability.NATIVE if common["language"] else Availability.MISSING,
                "repository": Availability.NATIVE if common["repository"] else Availability.MISSING,
                "source": Availability.NOT_STANDARDIZED,
                "sink": Availability.NOT_STANDARDIZED,
                "missing_guard": Availability.NOT_STANDARDIZED,
                "conditions": Availability.NOT_STANDARDIZED,
                "fixed_patterns": Availability.NOT_STANDARDIZED,
                "vulnerable_code": Availability.NATIVE if vuln_code else Availability.MISSING,
                "fixed_code": Availability.NATIVE if fixed_code else Availability.MISSING,
                "fix_diff": Availability.NATIVE if row.get("diff") else Availability.MISSING,
                "vulnerable_commit": Availability.DERIVED if common["vulnerable_commit"] else Availability.MISSING,
                "fix_commit": Availability.NATIVE if common["fix_commit"] else Availability.MISSING,
                "root_cause_id": Availability.NOT_STANDARDIZED,
                "lineage_id": Availability.NOT_STANDARDIZED,
                "vulnerable_graph_path": Availability.NOT_STANDARDIZED,
                "fixed_graph_path": Availability.NOT_STANDARDIZED,
                "verification_status": Availability.DERIVED,
            }

            records.append(
                GraphShieldRecord(
                    sample_id=f"cvefixes:mc:{fc_id}:{name}",
                    cve_id=common["cve_id"],
                    cwe_id=common["cwe_id"],
                    language=common["language"],
                    repository=common["repository"],
                    vulnerable_code=vuln_code,
                    fixed_code=fixed_code,
                    fix_diff=row.get("diff") or "",
                    vulnerable_commit=common["vulnerable_commit"],
                    fix_commit=common["fix_commit"],
                    source_database="CVEfixes",
                    source_record_id=f"{common['cve_id']}:mc:{ref_m['method_change_id']}",
                    source_url=common["repository"],
                    published_date=str(row.get("published_date") or ""),
                    last_modified_date=str(row.get("last_modified_date") or ""),
                    advisory_description=str(row.get("cve_description") or ""),
                    fix_commit_message=str(row.get("commit_msg") or ""),
                    file_path=common["file_path"],
                    function_name=name,
                    start_line=ref_m.get("start_line"),
                    end_line=ref_m.get("end_line"),
                    code_granularity="function",
                    field_availability=availability,
                )
            )
        return records
