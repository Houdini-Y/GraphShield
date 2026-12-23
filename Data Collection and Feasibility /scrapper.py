"""GraphShield multi-source vulnerability data scrapper and feasibility analyzer.

Extracts records from:
- CVE Program (cve_program)
- NVD (nvd)
- GitHub Advisory Database (github_advisory)
- OSV (osv)
- CVEfixes (cvefixes)
- JsVul (jsvul)

Writes each source's normalized data to a separate CSV file alongside raw
snapshots, normalized JSONL, and Section 6 data quality reports.
"""

from __future__ import annotations

import argparse
import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import pandas as pd

from extractors import (
    CVEProgramExtractor,
    CVEfixesExtractor,
    GitHubAdvisoryExtractor,
    JsVulExtractor,
    NVDExtractor,
    OSVExtractor,
)
from extractors.base import BaseExtractor
from quality import (
    ExclusionEntry,
    compute_field_availability_report,
    compute_record_completeness_report,
)
from schema import CSV_COLUMNS, GraphShieldRecord

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("graphshield.scrapper")

DEFAULT_OUTPUT_DIR = Path(__file__).resolve().parent / "output"

EXTRACTOR_REGISTRY: Dict[str, type[BaseExtractor]] = {
    "cve_program": CVEProgramExtractor,
    "nvd": NVDExtractor,
    "github_advisory": GitHubAdvisoryExtractor,
    "osv": OSVExtractor,
    "cvefixes": CVEfixesExtractor,
    "jsvul": JsVulExtractor,
}


def write_jsonl(path: Path, items: List[Dict[str, Any]]) -> None:
    """Write a list of dictionaries to a JSONL file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        for item in items:
            fh.write(json.dumps(item, ensure_ascii=False, default=str) + "\n")


def write_source_csv(path: Path, records: List[GraphShieldRecord]) -> None:
    """Write normalized GraphShield records for a single source to its own CSV file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    rows = [rec.to_csv_row() for rec in records]
    df = pd.DataFrame(rows, columns=CSV_COLUMNS)
    df.to_csv(path, index=False, encoding="utf-8")


def run_pipeline(
    sources: List[str],
    output_dir: Path = DEFAULT_OUTPUT_DIR,
    limit: int = 50,
    source_kwargs: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Dict[str, Path]:
    """Run extraction for the specified sources and emit per-source CSVs and reports.

    Returns a mapping of source name -> output CSV path.
    """
    source_kwargs = source_kwargs or {}
    output_dir.mkdir(parents=True, exist_ok=True)

    csv_paths: Dict[str, Path] = {}
    availability_frames: List[pd.DataFrame] = []
    completeness_frames: List[pd.DataFrame] = []
    all_exclusions: List[ExclusionEntry] = []
    transform_logs: List[Dict[str, Any]] = []

    for source_name in sources:
        extractor_cls = EXTRACTOR_REGISTRY.get(source_name)
        if extractor_cls is None:
            raise ValueError(f"Unknown source '{source_name}'. Valid: {list(EXTRACTOR_REGISTRY)}")

        extractor = extractor_cls()
        kwargs = source_kwargs.get(source_name, {})
        logger.info("Extracting from '%s' (limit=%d)...", source_name, limit)

        records = extractor.fetch_and_extract(limit=limit, **kwargs)
        logger.info("Extracted %d records from '%s' (%d excluded).", len(records), source_name, len(extractor.exclusions))

        # 1. Immutable raw snapshot
        raw_path = output_dir / "raw" / f"{source_name}.jsonl"
        write_jsonl(raw_path, extractor.raw_records)

        # 2. Per-source CSV file
        csv_path = output_dir / "csv" / f"{source_name}.csv"
        write_source_csv(csv_path, records)
        csv_paths[source_name] = csv_path

        # 3. Normalized target-schema JSONL
        norm_path = output_dir / "normalized" / f"{source_name}.jsonl"
        write_jsonl(norm_path, [rec.to_target_dict() for rec in records])

        # 4 & 5. Availability and completeness reports
        avail_df = compute_field_availability_report(
            source_name=source_name,
            records=records,
            population_size=extractor.population_size,
        )
        comp_df = compute_record_completeness_report(
            source_name=source_name,
            records=records,
            excluded_count=len(extractor.exclusions),
        )
        availability_frames.append(avail_df)
        completeness_frames.append(comp_df)
        all_exclusions.extend(extractor.exclusions)

        transform_logs.append(
            {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "source": source_name,
                "population_size": extractor.population_size,
                "sampled_records": len(records),
                "excluded_records": len(extractor.exclusions),
                "raw_snapshot": str(raw_path),
                "csv_output": str(csv_path),
                "normalized_output": str(norm_path),
            }
        )

    reports_dir = output_dir / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)

    if availability_frames:
        pd.concat(availability_frames, ignore_index=True).to_csv(
            reports_dir / "field_availability.csv", index=False, encoding="utf-8"
        )
    if completeness_frames:
        pd.concat(completeness_frames, ignore_index=True).to_csv(
            reports_dir / "record_completeness.csv", index=False, encoding="utf-8"
        )

    excl_rows = [
        {"source": e.source, "source_record_id": e.source_record_id, "reason": e.reason}
        for e in all_exclusions
    ]
    pd.DataFrame(excl_rows, columns=["source", "source_record_id", "reason"]).to_csv(
        reports_dir / "exclusions.csv", index=False, encoding="utf-8"
    )
    write_jsonl(reports_dir / "transformation_log.jsonl", transform_logs)

    return csv_paths


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="GraphShield multi-source vulnerability scrapper -> separate CSVs per source."
    )
    parser.add_argument(
        "--sources",
        nargs="+",
        default=list(EXTRACTOR_REGISTRY.keys()),
        choices=list(EXTRACTOR_REGISTRY.keys()),
        help="Data sources to extract from (default: all).",
    )
    parser.add_argument("--limit", type=int, default=50, help="Max records per source (default: 50).")
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR, help="Output directory.")

    # Source-specific optional inputs
    parser.add_argument("--cve-program-path", type=str, default=None, help="Local CVE V5 JSON/dir/JSONL.")
    parser.add_argument("--cve-ids", nargs="*", default=None, help="Explicit CVE IDs for CVE Program API.")
    parser.add_argument("--nvd-path", type=str, default=None, help="Local NVD JSON file.")
    parser.add_argument("--github-path", type=str, default=None, help="Local GitHub Advisory JSON/JSONL.")
    parser.add_argument("--osv-path", type=str, default=None, help="Local OSV JSON/dir/JSONL.")
    parser.add_argument("--osv-ids", nargs="*", default=None, help="Explicit OSV IDs for OSV API.")
    parser.add_argument("--osv-ecosystem", type=str, default=None, help="OSV ecosystem query (e.g. npm, PyPI).")
    parser.add_argument("--osv-package", type=str, default=None, help="OSV package name query.")
    parser.add_argument("--cvefixes-db", type=str, default=None, help="Path to CVEfixes SQLite database.")
    parser.add_argument("--cvefixes-granularity", type=str, default="auto", choices=["auto", "file", "function"])
    parser.add_argument("--jsvul-path", type=str, default=None, help="Path to JsVul JSONL file or directory.")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    source_kwargs: Dict[str, Dict[str, Any]] = {
        "cve_program": {"local_path": args.cve_program_path, "cve_ids": args.cve_ids},
        "nvd": {"local_path": args.nvd_path},
        "github_advisory": {"local_path": args.github_path},
        "osv": {
            "local_path": args.osv_path,
            "osv_ids": args.osv_ids,
            "ecosystem": args.osv_ecosystem,
            "package_name": args.osv_package,
        },
        "cvefixes": {"local_path": args.cvefixes_db, "granularity": args.cvefixes_granularity},
        "jsvul": {"local_path": args.jsvul_path},
    }
    csv_paths = run_pipeline(
        sources=args.sources,
        output_dir=args.output_dir,
        limit=args.limit,
        source_kwargs=source_kwargs,
    )
    for src, path in csv_paths.items():
        print(f"{src}: {path}")


if __name__ == "__main__":
    main()
