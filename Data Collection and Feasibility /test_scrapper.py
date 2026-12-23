"""Unit and integration tests for GraphShield multi-source scrapper."""

from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

import pandas as pd

from schema import Availability, CSV_COLUMNS
from scrapper import run_pipeline


class TestGraphShieldScrapper(unittest.TestCase):
    """Verify all 6 source extractors, CSV outputs, and quality reports."""

    def setUp(self) -> None:
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="graphshield_test_"))
        self.fixtures_dir = self.tmp_dir / "fixtures"
        self.fixtures_dir.mkdir(parents=True, exist_ok=True)
        self.output_dir = self.tmp_dir / "output"

    def _write_json(self, name: str, data: object) -> str:
        path = self.fixtures_dir / name
        path.write_text(json.dumps(data), encoding="utf-8")
        return str(path)

    def _create_cvefixes_db(self) -> str:
        db_path = self.fixtures_dir / "cvefixes_sample.db"
        conn = sqlite3.connect(str(db_path))
        conn.executescript(
            """
            CREATE TABLE cve (
                cve_id TEXT PRIMARY KEY,
                published_date TEXT,
                last_modified_date TEXT,
                description TEXT
            );
            CREATE TABLE fixes (
                cve_id TEXT,
                hash TEXT,
                repo_url TEXT
            );
            CREATE TABLE repository (
                repo_url TEXT PRIMARY KEY,
                repo_language TEXT
            );
            CREATE TABLE commits (
                hash TEXT PRIMARY KEY,
                msg TEXT,
                parents TEXT
            );
            CREATE TABLE file_change (
                file_change_id INTEGER PRIMARY KEY,
                hash TEXT,
                filename TEXT,
                old_path TEXT,
                new_path TEXT,
                diff TEXT,
                code_before TEXT,
                code_after TEXT,
                programming_language TEXT
            );
            CREATE TABLE method_change (
                method_change_id INTEGER PRIMARY KEY,
                file_change_id INTEGER,
                name TEXT,
                start_line INTEGER,
                end_line INTEGER,
                code TEXT,
                before_change INTEGER
            );
            CREATE TABLE cwe_classification (
                cve_id TEXT,
                cwe_id TEXT
            );

            INSERT INTO cve VALUES ('CVE-2023-0001', '2023-01-01', '2023-01-02', 'SQL injection');
            INSERT INTO cve VALUES ('CVE-2023-0002', '2023-02-01', '2023-02-02', 'Path traversal');
            INSERT INTO cwe_classification VALUES ('CVE-2023-0001', 'CWE-89');
            INSERT INTO cwe_classification VALUES ('CVE-2023-0002', 'CWE-22');

            INSERT INTO repository VALUES ('https://github.com/org/repo1', 'Python');
            INSERT INTO commits VALUES ('fixhash1', 'Fix SQLi', '["parent1"]');
            INSERT INTO commits VALUES ('fixhash2', 'Fix path', '["parent2a", "parent2b"]');
            INSERT INTO fixes VALUES ('CVE-2023-0001', 'fixhash1', 'https://github.com/org/repo1');
            INSERT INTO fixes VALUES ('CVE-2023-0002', 'fixhash2', 'https://github.com/org/repo1');

            INSERT INTO file_change VALUES (
                1, 'fixhash1', 'app.py', 'src/app.py', 'src/app.py',
                '@@ -1 +1 @@', 'def q(x): return x', 'def q(x): return safe(x)', 'Python'
            );
            INSERT INTO method_change VALUES (10, 1, 'q', 1, 2, 'def q(x): return x', 1);
            INSERT INTO method_change VALUES (11, 1, 'q', 1, 2, 'def q(x): return safe(x)', 0);

            -- Second file_change has no method_change -> stays file-level
            INSERT INTO file_change VALUES (
                2, 'fixhash2', 'files.py', 'src/files.py', 'src/files.py',
                '@@ -1 +1 @@', 'open(p)', 'open(clean(p))', 'Python'
            );
            """
        )
        conn.commit()
        conn.close()
        return str(db_path)

    def test_end_to_end_six_sources_separate_csvs(self) -> None:
        cve_prog_path = self._write_json(
            "cve_program.json",
            {
                "cveMetadata": {
                    "cveId": "CVE-2024-1111",
                    "datePublished": "2024-03-01T00:00:00Z",
                    "dateUpdated": "2024-03-02T00:00:00Z",
                },
                "containers": {
                    "cna": {
                        "descriptions": [{"lang": "en", "value": "XSS in widget"}],
                        "problemTypes": [{"descriptions": [{"cweId": "CWE-79"}]}],
                        "references": [{"url": "https://github.com/acme/widget/commit/abcdef1234567"}],
                        "affected": [{"vendor": "acme", "product": "widget", "versions": [{"version": "1.0", "status": "affected"}]}],
                    }
                },
            },
        )

        nvd_path = self._write_json(
            "nvd.json",
            {
                "totalResults": 1,
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2024-2222",
                            "published": "2024-04-01T00:00:00",
                            "lastModified": "2024-04-02T00:00:00",
                            "descriptions": [{"lang": "en", "value": "Buffer overflow"}],
                            "weaknesses": [{"description": [{"value": "CWE-120"}]}],
                            "references": [{"url": "https://github.com/acme/lib/commit/12345678"}],
                        }
                    }
                ],
            },
        )

        gh_path = self._write_json(
            "github.json",
            [
                {
                    "ghsa_id": "GHSA-xxxx-yyyy-zzzz",
                    "cve_id": "CVE-2024-3333",
                    "summary": "Prototype pollution",
                    "cwes": [{"cwe_id": "CWE-1321"}],
                    "source_code_location": "https://github.com/acme/jslib",
                    "vulnerabilities": [
                        {
                            "package": {"name": "jslib", "ecosystem": "npm"},
                            "vulnerable_version_range": "< 2.0.0",
                            "first_patched_version": "2.0.0",
                        }
                    ],
                }
            ],
        )

        osv_path = self._write_json(
            "osv.json",
            [
                {
                    "id": "GHSA-aaaa-bbbb-cccc",
                    "aliases": ["CVE-2024-4444"],
                    "summary": "Command injection",
                    "database_specific": {"cwe_ids": ["CWE-78"]},
                    "affected": [
                        {
                            "package": {"name": "pkg", "ecosystem": "PyPI"},
                            "ranges": [
                                {
                                    "type": "GIT",
                                    "repo": "https://github.com/acme/pkg",
                                    "events": [
                                        {"introduced": "00001111"},
                                        {"fixed": "22223333"},
                                    ],
                                }
                            ],
                        }
                    ],
                }
            ],
        )

        cvefixes_db = self._create_cvefixes_db()

        jsvul_path = self.fixtures_dir / "jsvul.jsonl"
        jsvul_path.write_text(
            json.dumps(
                {
                    "id": "jsvul-1",
                    "cve_id": "CVE-2024-5555",
                    "cwe_id": "CWE-79",
                    "language": "JavaScript",
                    "repository": "https://github.com/acme/web",
                    "vulnerable_code": "el.innerHTML = input;",
                    "fixed_code": "el.textContent = input;",
                    "fix_commit": "deadbeef",
                    "function_name": "render",
                }
            )
            + "\n",
            encoding="utf-8",
        )

        csv_paths = run_pipeline(
            sources=["cve_program", "nvd", "github_advisory", "osv", "cvefixes", "jsvul"],
            output_dir=self.output_dir,
            limit=10,
            source_kwargs={
                "cve_program": {"local_path": cve_prog_path},
                "nvd": {"local_path": nvd_path},
                "github_advisory": {"local_path": gh_path},
                "osv": {"local_path": osv_path},
                "cvefixes": {"local_path": cvefixes_db, "granularity": "auto"},
                "jsvul": {"local_path": str(jsvul_path)},
            },
        )

        # Verify 6 separate CSV files exist with exact expected columns
        self.assertEqual(len(csv_paths), 6)
        for src, path in csv_paths.items():
            self.assertTrue(path.exists(), f"Missing CSV for {src}")
            df = pd.read_csv(path, keep_default_na=False)
            self.assertEqual(list(df.columns), CSV_COLUMNS)

        # GitHub Advisory must NOT convert ecosystem 'npm' into language
        gh_df = pd.read_csv(csv_paths["github_advisory"], dtype=str, keep_default_na=False)
        self.assertEqual(gh_df.loc[0, "language"], "")
        self.assertEqual(gh_df.loc[0, "fixed_patterns"], "")

        # OSV GIT range extracts introduced/fixed commits
        osv_df = pd.read_csv(csv_paths["osv"], dtype=str, keep_default_na=False)
        self.assertEqual(osv_df.loc[0, "cve_id"], "CVE-2024-4444")
        self.assertEqual(osv_df.loc[0, "vulnerable_commit"], "00001111")
        self.assertEqual(osv_df.loc[0, "fix_commit"], "22223333")

        # CVEfixes respects function vs file granularity and single-parent derivation
        cf_df = pd.read_csv(csv_paths["cvefixes"], dtype=str, keep_default_na=False)
        self.assertEqual(len(cf_df), 2)
        self.assertEqual(cf_df.loc[0, "code_granularity"], "function")
        self.assertEqual(cf_df.loc[0, "vulnerable_commit"], "parent1")
        self.assertEqual(cf_df.loc[1, "code_granularity"], "file")
        self.assertEqual(cf_df.loc[1, "vulnerable_commit"], "")  # 2 parents -> not assumed

        # Verify reports exist
        avail_report = pd.read_csv(self.output_dir / "reports" / "field_availability.csv")
        comp_report = pd.read_csv(self.output_dir / "reports" / "record_completeness.csv")
        self.assertEqual(set(comp_report["Source"]), set(csv_paths.keys()))
        self.assertGreater(len(avail_report), 0)

        # JsVul sample has all 7 required fields -> 100% record completeness
        jsvul_comp = comp_report[comp_report["Source"] == "jsvul"].iloc[0]
        self.assertEqual(jsvul_comp["Complete Records"], 1)
        self.assertEqual(jsvul_comp["Record Completeness"], 1.0)


if __name__ == "__main__":
    unittest.main()
