"""Data quality assessment & reporting (Specification Sections 5 & 6)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List

import pandas as pd

from schema import (
    Availability,
    GraphShieldRecord,
    REQUIRED_TARGET_FIELDS,
    TARGET_FIELDS,
    is_missing_value,
)


@dataclass
class ExclusionEntry:
    """Record excluded from measurement with explicit reason (Section 6.8)."""

    source: str
    source_record_id: str
    reason: str


def compute_field_availability_report(
    source_name: str,
    records: List[GraphShieldRecord],
    population_size: int | None = None,
) -> pd.DataFrame:
    """Compute Section 6 field-level availability table for a single source.

    Columns:
    Source | Population | Sample Size | Field | Applicable Records |
    Valid Native Values | Native Coverage | Missing Count | Missing Rate
    """
    sample_size = len(records)
    pop = population_size if population_size is not None else sample_size
    rows: List[Dict[str, object]] = []

    for field_name in TARGET_FIELDS:
        applicable = 0
        valid_native = 0
        missing_count = 0

        for rec in records:
            avail = rec.field_availability.get(field_name, Availability.MISSING)
            if avail == Availability.NOT_APPLICABLE:
                continue

            applicable += 1
            val = rec.get_target_field_value(field_name)
            missing = is_missing_value(val, field_name)

            if missing:
                missing_count += 1
            elif avail in (Availability.NATIVE, Availability.PARTIAL):
                # PARTIAL means source-native in structure, present on some records
                valid_native += 1

        native_coverage = (valid_native / applicable) if applicable > 0 else 0.0
        missing_rate = (missing_count / applicable) if applicable > 0 else 0.0

        rows.append(
            {
                "Source": source_name,
                "Population": pop,
                "Sample Size": sample_size,
                "Field": field_name,
                "Applicable Records": applicable,
                "Valid Native Values": valid_native,
                "Native Coverage": round(native_coverage, 4),
                "Missing Count": missing_count,
                "Missing Rate": round(missing_rate, 4),
            }
        )

    return pd.DataFrame(rows)


def compute_record_completeness_report(
    source_name: str,
    records: List[GraphShieldRecord],
    excluded_count: int = 0,
    required_fields: List[str] | None = None,
) -> pd.DataFrame:
    """Compute Section 6 record-level completeness table for a single source.

    Columns:
    Source | Sampled Records | Complete Records | Incomplete Records |
    Record Completeness | Excluded Records
    """
    req = required_fields if required_fields is not None else REQUIRED_TARGET_FIELDS
    sampled = len(records)
    complete = 0

    for rec in records:
        if all(not is_missing_value(rec.get_target_field_value(f), f) for f in req):
            complete += 1

    incomplete = sampled - complete
    completeness = (complete / sampled) if sampled > 0 else 0.0

    return pd.DataFrame(
        [
            {
                "Source": source_name,
                "Sampled Records": sampled,
                "Complete Records": complete,
                "Incomplete Records": incomplete,
                "Record Completeness": round(completeness, 4),
                "Excluded Records": excluded_count,
            }
        ]
    )
