"""Build Joern graphs for the fixed side of the contrastive pairs.

Each of the 8,713 pairs in DataHandoff/contrastive/contrastive_train.parquet has a
sample_id that joins to DataHandoff/dataset/metadata.parquet, which names the
project, the fix commit, the file and the function. This module pulls the file at
that commit out of a local clone, cuts the function out of it, parses the function
on its own with Joern, and writes one row per function in the same layout as
DataHandoff/graphs/shards/*.parquet.

Run it from the repo root:

    python training/build_fixed_graphs.py \
        --handoff DataHandoff \
        --qemu-git /path/to/qemu.git \
        --ffmpeg-git /path/to/FFmpeg.git \
        --joern /path/to/joern-cli \
        --java-home /path/to/jdk-17 \
        --out training/artifacts/graphs_fixed

Nothing here touches the network: the clones are read with `git cat-file`.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pandas as pd

from graphs.cextract import extract_candidates

# ---------------------------------------------------------------- graph schema
# Same order as DataHandoff/graphs/settings.json; the exporter writes these as
# int8 indices, so the loader can keep a single code path.
NODE_TYPES = [
    "METHOD", "METHOD_PARAMETER_IN", "METHOD_PARAMETER_OUT", "METHOD_RETURN", "BLOCK", "CALL",
    "IDENTIFIER", "FIELD_IDENTIFIER", "LITERAL", "LOCAL", "CONTROL_STRUCTURE", "RETURN",
    "JUMP_TARGET", "JUMP_LABEL", "MODIFIER", "TYPE_REF", "METHOD_REF", "TYPE_DECL", "UNKNOWN", "OTHER",
]
EDGE_TYPES = ["AST", "CFG", "CDG", "DDG"]

LIST_COLUMNS = ["node_type", "node_line", "node_name", "node_code", "node_data_type",
                "edge_source", "edge_target", "edge_type"]
SCALAR_COLUMNS = ["sample_id", "side", "split", "label", "project", "quality", "error",
                  "methods_found", "name_matches", "reaches_end", "unknown_nodes", "code_lines",
                  "line_coverage", "edges_AST", "edges_CFG", "edges_CDG", "edges_DDG"]

DTYPES = {
    "methods_found": "int32", "name_matches": "bool", "reaches_end": "bool", "unknown_nodes": "int32",
    "code_lines": "int32", "line_coverage": "float32", "edges_AST": "int32", "edges_CFG": "int32",
    "edges_CDG": "int32", "edges_DDG": "int32", "label": "bool",
}


# ------------------------------------------------------------------ git access
class GitReader:
    """Reads blobs out of a bare clone with one long-lived `git cat-file --batch`."""

    def __init__(self, git_dir: str):
        self.git_dir = str(git_dir)
        self.proc = subprocess.Popen(
            ["git", "--git-dir", self.git_dir, "cat-file", "--batch"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        )

    def get(self, commit: str, path: str):
        """Return the file text at `commit:path`, or None if it is not there."""
        if not commit:
            return None
        self.proc.stdin.write(f"{commit}:{path}\n".encode())
        self.proc.stdin.flush()
        header = self.proc.stdout.readline()
        if not header:
            return None
        parts = header.split()
        if len(parts) < 3 or parts[-1] == b"missing":
            # a missing object prints "<spec> missing" with no body
            return None
        size = int(parts[2])
        body = self.proc.stdout.read(size)
        self.proc.stdout.read(1)  # trailing newline
        return body.decode("utf-8", errors="replace")

    def parent(self, commit: str):
        out = subprocess.run(["git", "--git-dir", self.git_dir, "rev-parse", commit + "^"],
                             capture_output=True, text=True)
        return out.stdout.strip() if out.returncode == 0 else None

    def close(self):
        try:
            self.proc.stdin.close()
            self.proc.wait(timeout=5)
        except Exception:
            self.proc.kill()


# ----------------------------------------------------------------- extraction
def pick_function(text: str, fname: str, reference: str | None):
    """Cut the function `fname` out of `text`.

    Several definitions can share a name (RENAME(x) templates), so when a reference
    text is available the candidate closest to it wins. Returns (code, reason).
    """
    cands = extract_candidates(text, fname)
    if not cands:
        return None, "not_found"
    if len(cands) == 1:
        return cands[0], "ok"
    if reference:
        import difflib
        best = max(cands, key=lambda c: difflib.SequenceMatcher(None, c, reference).ratio())
        ratio = difflib.SequenceMatcher(None, best, reference).ratio()
        if ratio >= 0.5:
            return best, "ok_multi_candidate"
    return cands[0], "ok_multi_candidate_first"


def code_line_numbers(code: str):
    """Line numbers that hold code: not blank, not comment-only."""
    out, in_block = [], False
    for i, line in enumerate(code.split("\n"), start=1):
        s = line.strip()
        if in_block:
            if "*/" in s:
                in_block = False
            continue
        if s.startswith("/*"):
            if "*/" not in s:
                in_block = True
            continue
        if s.startswith("//") or not s:
            continue
        out.append(i)
    return out


def quality_fields(rec: dict, code: str) -> dict:
    """Same quality columns the shipped shards carry, computed the same way."""
    code_lines = code_line_numbers(code)
    node_lines = set(int(x) for x in rec.get("node_line", []) if int(x) > 0)
    covered = len([n for n in code_lines if n in node_lines])
    cov = (covered / len(code_lines)) if code_lines else 0.0
    name_ok = bool(rec.get("name_matches"))
    reaches = bool(node_lines) and max(node_lines) >= (max(code_lines) if code_lines else 0)
    if cov >= 0.9 and name_ok:
        quality = "good"
    elif cov >= 0.5:
        quality = "usable_with_gaps"
    else:
        quality = "poor"
    return {
        "quality": quality,
        "reaches_end": reaches,
        "code_lines": len(code_lines),
        "line_coverage": round(cov, 4),
        "unknown_nodes": int(rec.get("unknown_nodes", 0)),
    }


# ------------------------------------------------------------------- joern run
def run_joern(batch: list[dict], workdir: Path, joern_dir: str, java_home: str, defines: list[str]):
    """Parse one batch of staged functions and return the exported rows."""
    src = workdir / "src"
    src.mkdir(parents=True, exist_ok=True)
    manifest = workdir / "manifest.tsv"
    with open(manifest, "w") as fh:
        for r in batch:
            fh.write(f"{r['file']}\t{r['sample_id']}\t{r['function_name']}\tvuln\t{r['code_lines']}\n")
    (workdir / "defines.txt").write_text("\n".join(defines) + "\n")

    env = dict(os.environ)
    env["JAVA_HOME"] = java_home
    env["PATH"] = f"{java_home}/bin:" + env.get("PATH", "")

    cpg = workdir / "cpg.bin"
    define_args = [f"--define={d}" for d in defines if " " not in d.strip()]
    parse = subprocess.run([f"{joern_dir}/c2cpg.sh", str(src), "-o", str(cpg)] + define_args,
                           capture_output=True, text=True, env=env)
    if parse.returncode != 0:
        raise RuntimeError("c2cpg failed: " + parse.stderr[-800:])

    out = workdir / "graphs.jsonl"
    script = Path(__file__).resolve().parent / "export_graphs.scala"
    export = subprocess.run([f"{joern_dir}/joern", "--script", str(script),
                             "--param", f"inputDir={cpg}", "--param", f"out={out}",
                             "--param", f"manifest={manifest}", "--param", f"definesFile={workdir}/defines.txt"],
                            capture_output=True, text=True, env=env)
    if export.returncode != 0 or not out.exists():
        raise RuntimeError("joern export failed: " + (export.stdout + export.stderr)[-800:])
    rows = []
    for line in out.read_text().splitlines():
        if line.strip():
            rows.append(json.loads(line))
    return rows


# ----------------------------------------------------------------------- main
def build(args):
    handoff = Path(args.handoff)
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    state_path = out_dir / "state.json"
    state = json.loads(state_path.read_text()) if state_path.exists() else {"done": [], "failed": [], "shards": []}
    done = set(state["done"])

    pairs = pd.read_parquet(handoff / "contrastive/contrastive_train.parquet")
    meta = pd.read_parquet(handoff / "dataset/metadata.parquet").set_index("sample_id")
    settings = json.loads((handoff / "graphs/settings.json").read_text())
    defines = settings.get("defines", [])

    todo = pairs[~pairs.sample_id.isin(done)]
    if args.project:
        todo = todo[todo.sample_id.map(meta.project) == args.project]
    if args.limit:
        todo = todo.head(args.limit)
    print(f"{len(pairs)} pairs, {len(done)} already done, {len(todo)} in this run")

    readers = {"qemu": GitReader(args.qemu_git), "FFmpeg": GitReader(args.ffmpeg_git)}
    staging = Path(tempfile.mkdtemp(prefix="fixgraphs-"))
    t0 = time.time()
    n_ok = n_fail = 0
    try:
        for start in range(0, len(todo), args.batch_size):
            chunk = todo.iloc[start:start + args.batch_size]
            batch = []
            for _, row in chunk.iterrows():
                r = meta.loc[row.sample_id]
                reader = readers[r.project]
                text = reader.get(r.commit_id, r.file_path)
                if text is None:
                    state["failed"].append({"sample_id": row.sample_id, "reason": "file_missing_at_commit"})
                    n_fail += 1
                    continue
                code, why = pick_function(text, r.function_name, row.fixed_code)
                if code is None:
                    state["failed"].append({"sample_id": row.sample_id, "reason": why})
                    n_fail += 1
                    continue
                fname = f"{row.sample_id}.c"
                (staging / "src").mkdir(parents=True, exist_ok=True)
                (staging / "src" / fname).write_text(code)
                batch.append({"sample_id": row.sample_id, "file": fname, "function_name": r.function_name,
                              "code": code, "code_lines": len(code_line_numbers(code)),
                              "project": r.project, "split": r.split, "label": bool(r.suspect_label),
                              "extract": why})
            if not batch:
                continue
            rows = run_joern(batch, staging, args.joern, args.java_home, defines)
            by_id = {r["sample_id"]: r for r in rows}
            recs = []
            for b in batch:
                rec = by_id.get(b["sample_id"], {})
                q = quality_fields(rec, b["code"])
                recs.append({
                    "sample_id": b["sample_id"], "side": "fixed", "split": b["split"],
                    "label": False, "project": b["project"],
                    "quality": q["quality"], "error": rec.get("error", ""),
                    "methods_found": rec.get("methods_found", 0),
                    "name_matches": rec.get("name_matches", False),
                    "reaches_end": q["reaches_end"], "unknown_nodes": q["unknown_nodes"],
                    "code_lines": q["code_lines"], "line_coverage": q["line_coverage"],
                    "edges_AST": rec.get("edges_AST", 0), "edges_CFG": rec.get("edges_CFG", 0),
                    "edges_CDG": rec.get("edges_CDG", 0), "edges_DDG": rec.get("edges_DDG", 0),
                    "node_type": rec.get("node_type", []), "node_line": rec.get("node_line", []),
                    "node_name": rec.get("node_name", []), "node_code": rec.get("node_code", []),
                    "node_data_type": rec.get("node_data_type", []),
                    "edge_source": rec.get("edge_source", []), "edge_target": rec.get("edge_target", []),
                    "edge_type": rec.get("edge_type", []),
                })
            df = pd.DataFrame(recs)[SCALAR_COLUMNS + LIST_COLUMNS]
            for col, dt in DTYPES.items():
                df[col] = df[col].astype(dt)
            # name shards by a running counter, not by position in this run's queue,
            # so a resumed run can never overwrite a shard that is already written
            shard = out_dir / f"fixed_graphs_{len(state['shards']):04d}.parquet"
            import pyarrow as pa
            schema = pa.schema([
                ("sample_id", pa.string()), ("side", pa.string()), ("split", pa.string()),
                ("label", pa.bool_()), ("project", pa.string()), ("quality", pa.string()),
                ("error", pa.string()), ("methods_found", pa.int32()), ("name_matches", pa.bool_()),
                ("reaches_end", pa.bool_()), ("unknown_nodes", pa.int32()), ("code_lines", pa.int32()),
                ("line_coverage", pa.float32()), ("edges_AST", pa.int32()), ("edges_CFG", pa.int32()),
                ("edges_CDG", pa.int32()), ("edges_DDG", pa.int32()),
                ("node_type", pa.list_(pa.int8())), ("node_line", pa.list_(pa.int32())),
                ("node_name", pa.list_(pa.string())), ("node_code", pa.list_(pa.string())),
                ("node_data_type", pa.list_(pa.string())), ("edge_source", pa.list_(pa.int32())),
                ("edge_target", pa.list_(pa.int32())), ("edge_type", pa.list_(pa.int8())),
            ])
            import pyarrow.parquet as pq
            pq.write_table(pa.Table.from_pandas(df, schema=schema, preserve_index=False), shard)
            done.update(df.sample_id.tolist())
            state["done"] = sorted(done)
            state["shards"].append(shard.name)
            state_path.write_text(json.dumps(state, indent=1))
            n_ok += len(df)
            shutil.rmtree(staging / "src", ignore_errors=True)
            for f in ("cpg.bin", "graphs.jsonl", "manifest.tsv"):
                (staging / f).unlink(missing_ok=True)
            el = time.time() - t0
            rate = n_ok / el if el else 0
            print(f"  batch {start // args.batch_size}: {n_ok} graphs, {rate:.1f}/s, "
                  f"eta {(len(todo) - n_ok - n_fail) / rate / 60:.1f} min" if rate else "")
    finally:
        for r in readers.values():
            r.close()
        shutil.rmtree(staging, ignore_errors=True)

    print(f"done: {n_ok} graphs written, {n_fail} failed, {time.time() - t0:.1f}s")
    return n_ok, n_fail


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--handoff", default="DataHandoff")
    ap.add_argument("--qemu-git", required=True, help="path to a clone of qemu")
    ap.add_argument("--ffmpeg-git", required=True, help="path to a clone of FFmpeg")
    ap.add_argument("--joern", required=True, help="path to joern-cli (4.0.722)")
    ap.add_argument("--java-home", required=True, help="JDK 17 home, Joern 4 needs it")
    ap.add_argument("--out", default="training/artifacts/graphs_fixed")
    ap.add_argument("--batch-size", type=int, default=250)
    ap.add_argument("--limit", type=int, default=0, help="only the first N pending pairs")
    ap.add_argument("--project", default="", help="qemu or FFmpeg, to build one project only")
    args = ap.parse_args(argv)
    build(args)


if __name__ == "__main__":
    main()
