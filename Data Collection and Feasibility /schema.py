"""GraphShield target schema, provenance fields, availability labels, and Data Dictionary."""

from __future__ import annotations

import json
import math
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


class Availability:
    """Field availability classification categories (Specification Section 4)."""

    NATIVE = "NATIVE"
    PARTIAL = "PARTIAL"
    DERIVED = "DERIVED"
    NOT_STANDARDIZED = "NOT STANDARDIZED"
    MISSING = "MISSING"
    NOT_APPLICABLE = "NOT APPLICABLE"


TARGET_FIELDS: List[str] = [
    "sample_id",
    "cve_id",
    "cwe_id",
    "language",
    "repository",
    # signature
    "source",
    "sink",
    "missing_guard",
    "conditions",
    "fixed_patterns",
    # code_pair
    "vulnerable_code",
    "fixed_code",
    "fix_diff",
    "vulnerable_commit",
    "fix_commit",
    # training_metadata
    "root_cause_id",
    "lineage_id",
    "vulnerable_graph_path",
    "fixed_graph_path",
    "verification_status",
]

PROVENANCE_FIELDS: List[str] = [
    "source_database",
    "source_record_id",
    "source_url",
    "published_date",
    "last_modified_date",
    "advisory_description",
    "fix_commit_message",
    "file_path",
    "function_name",
    "start_line",
    "end_line",
    "patch_url",
    "license",
]

EXTRA_METADATA_FIELDS: List[str] = [
    "code_granularity",
    "field_availability_json",
]

CSV_COLUMNS: List[str] = TARGET_FIELDS + PROVENANCE_FIELDS + EXTRA_METADATA_FIELDS

# Baseline required-field set for Record Completeness (Section 5B & Section 7).
# Represents the core fields needed for a usable GraphShield vulnerability code-pair sample.
REQUIRED_TARGET_FIELDS: List[str] = [
    "sample_id",
    "cve_id",
    "cwe_id",
    "language",
    "repository",
    "vulnerable_code",
    "fixed_code",
]


@dataclass(frozen=True)
class FieldSpec:
    """Data Dictionary specification for a single target schema field (Section 5)."""

    name: str
    dtype: str
    mandatory: bool = False
    empty_list_is_valid: bool = False
    description: str = ""


DATA_DICTIONARY: Dict[str, FieldSpec] = {
    "sample_id": FieldSpec("sample_id", "str", mandatory=True, description="Unique sample identifier"),
    "cve_id": FieldSpec("cve_id", "str", mandatory=True, description="CVE identifier (e.g. CVE-2024-1234)"),
    "cwe_id": FieldSpec("cwe_id", "str", mandatory=True, description="CWE identifier (e.g. CWE-79)"),
    "language": FieldSpec("language", "str", mandatory=True, description="Programming language"),
    "repository": FieldSpec("repository", "str", mandatory=True, description="Source repository URL or identifier"),
    "source": FieldSpec("source", "str", mandatory=False, description="Taint source"),
    "sink": FieldSpec("sink", "str", mandatory=False, description="Taint sink"),
    "missing_guard": FieldSpec("missing_guard", "str", mandatory=False, description="Missing security guard"),
    "conditions": FieldSpec("conditions", "list", mandatory=False, empty_list_is_valid=False, description="Trigger conditions"),
    "fixed_patterns": FieldSpec("fixed_patterns", "list", mandatory=False, empty_list_is_valid=False, description="Code-level fix patterns"),
    "vulnerable_code": FieldSpec("vulnerable_code", "str", mandatory=True, description="Vulnerable source code"),
    "fixed_code": FieldSpec("fixed_code", "str", mandatory=True, description="Fixed source code"),
    "fix_diff": FieldSpec("fix_diff", "str", mandatory=False, description="Unified diff of the fix"),
    "vulnerable_commit": FieldSpec("vulnerable_commit", "str", mandatory=False, description="Commit hash before fix"),
    "fix_commit": FieldSpec("fix_commit", "str", mandatory=False, description="Commit hash of fix"),
    "root_cause_id": FieldSpec("root_cause_id", "str", mandatory=False, description="Root cause cluster ID"),
    "lineage_id": FieldSpec("lineage_id", "str", mandatory=False, description="Lineage identifier"),
    "vulnerable_graph_path": FieldSpec("vulnerable_graph_path", "str", mandatory=False, description="Path to vulnerable graph"),
    "fixed_graph_path": FieldSpec("fixed_graph_path", "str", mandatory=False, description="Path to fixed graph"),
    "verification_status": FieldSpec("verification_status", "str", mandatory=False, description="Verification status"),
}


def is_missing_value(value: Any, field_name: Optional[str] = None) -> bool:
    """Apply Section 5 missing-value rules consistently across all sources.

    - None, NaN, empty string, whitespace-only string -> missing
    - Empty list -> missing unless empty_list_is_valid is True in DATA_DICTIONARY
    - 0 and False -> valid (not missing)
    """
    if value is None:
        return True
    if isinstance(value, float) and math.isnan(value):
        return True
    if isinstance(value, str):
        return len(value.strip()) == 0
    if isinstance(value, list):
        if len(value) == 0:
            spec = DATA_DICTIONARY.get(field_name or "")
            return not (spec.empty_list_is_valid if spec else False)
        return False
    return False


@dataclass
class GraphShieldRecord:
    """Normalized GraphShield record with provenance and per-field availability."""

    # Target schema
    sample_id: str = ""
    cve_id: str = ""
    cwe_id: str = ""
    language: str = ""
    repository: str = ""

    source: Optional[str] = None
    sink: Optional[str] = None
    missing_guard: Optional[str] = None
    conditions: List[str] = field(default_factory=list)
    fixed_patterns: List[str] = field(default_factory=list)

    vulnerable_code: str = ""
    fixed_code: str = ""
    fix_diff: str = ""
    vulnerable_commit: str = ""
    fix_commit: str = ""

    root_cause_id: Optional[str] = None
    lineage_id: Optional[str] = None
    vulnerable_graph_path: Optional[str] = None
    fixed_graph_path: Optional[str] = None
    verification_status: str = "pending"

    # Section 3 provenance fields
    source_database: str = ""
    source_record_id: str = ""
    source_url: str = ""
    published_date: str = ""
    last_modified_date: str = ""
    advisory_description: str = ""
    fix_commit_message: str = ""
    file_path: str = ""
    function_name: str = ""
    start_line: Optional[int] = None
    end_line: Optional[int] = None
    patch_url: str = ""
    license: str = ""

    # Additional tracking
    code_granularity: str = ""  # "", "file", or "function"
    field_availability: Dict[str, str] = field(default_factory=dict)

    def to_target_dict(self) -> Dict[str, Any]:
        """Return nested dictionary matching Section 2 Unified GraphShield Target Schema."""
        return {
            "sample_id": self.sample_id,
            "cve_id": self.cve_id,
            "cwe_id": self.cwe_id,
            "language": self.language,
            "repository": self.repository,
            "signature": {
                "source": self.source,
                "sink": self.sink,
                "missing_guard": self.missing_guard,
                "conditions": self.conditions,
                "fixed_patterns": self.fixed_patterns,
            },
            "code_pair": {
                "vulnerable_code": self.vulnerable_code,
                "fixed_code": self.fixed_code,
                "fix_diff": self.fix_diff,
                "vulnerable_commit": self.vulnerable_commit,
                "fix_commit": self.fix_commit,
            },
            "training_metadata": {
                "root_cause_id": self.root_cause_id,
                "lineage_id": self.lineage_id,
                "vulnerable_graph_path": self.vulnerable_graph_path,
                "fixed_graph_path": self.fixed_graph_path,
                "verification_status": self.verification_status,
            },
        }

    def to_csv_row(self) -> Dict[str, Any]:
        """Flatten record into a single CSV row preserving provenance and availability."""
        return {
            "sample_id": self.sample_id,
            "cve_id": self.cve_id,
            "cwe_id": self.cwe_id,
            "language": self.language,
            "repository": self.repository,
            "source": self.source if self.source is not None else "",
            "sink": self.sink if self.sink is not None else "",
            "missing_guard": self.missing_guard if self.missing_guard is not None else "",
            "conditions": json.dumps(self.conditions, ensure_ascii=False) if self.conditions else "",
            "fixed_patterns": json.dumps(self.fixed_patterns, ensure_ascii=False) if self.fixed_patterns else "",
            "vulnerable_code": self.vulnerable_code,
            "fixed_code": self.fixed_code,
            "fix_diff": self.fix_diff,
            "vulnerable_commit": self.vulnerable_commit,
            "fix_commit": self.fix_commit,
            "root_cause_id": self.root_cause_id if self.root_cause_id is not None else "",
            "lineage_id": self.lineage_id if self.lineage_id is not None else "",
            "vulnerable_graph_path": self.vulnerable_graph_path if self.vulnerable_graph_path is not None else "",
            "fixed_graph_path": self.fixed_graph_path if self.fixed_graph_path is not None else "",
            "verification_status": self.verification_status,
            "source_database": self.source_database,
            "source_record_id": self.source_record_id,
            "source_url": self.source_url,
            "published_date": self.published_date,
            "last_modified_date": self.last_modified_date,
            "advisory_description": self.advisory_description,
            "fix_commit_message": self.fix_commit_message,
            "file_path": self.file_path,
            "function_name": self.function_name,
            "start_line": self.start_line if self.start_line is not None else "",
            "end_line": self.end_line if self.end_line is not None else "",
            "patch_url": self.patch_url,
            "license": self.license,
            "code_granularity": self.code_granularity,
            "field_availability_json": json.dumps(self.field_availability, ensure_ascii=False, sort_keys=True),
        }

    def get_target_field_value(self, field_name: str) -> Any:
        """Retrieve a target field value by its flat name."""
        return getattr(self, field_name)
