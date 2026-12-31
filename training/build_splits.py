"""Build the splits artifact and print the checks.

Usage:
    python training/build_splits.py --handoff DataHandoff --out training/artifacts/splits.parquet
"""

import argparse
from pathlib import Path

import pandas as pd

import splits


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--handoff", default="DataHandoff", help="folder holding dataset/ and contrastive/")
    ap.add_argument("--out", default="training/artifacts/splits.parquet")
    ap.add_argument("--val-fraction", type=float, default=splits.VAL_FRACTION)
    args = ap.parse_args()

    df = splits.build_splits(args.handoff, fraction=args.val_fraction)
    report = splits.check(df)
    table = splits.print_summary(df, report)

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    cols = [
        "sample_id", "project", "group_id", "commit_id", "label", "suspect_label",
        "split_a", "split_b_qemu", "split_b_ffmpeg",
        "is_pair", "pair_split_a", "pair_split_b_qemu", "pair_split_b_ffmpeg",
    ]
    df[cols].to_parquet(out, index=False)

    table.to_csv(out.with_suffix(".counts.csv"), index=False)
    print(f"\nwrote {out}  rows={len(df)}  columns={len(cols)}")


if __name__ == "__main__":
    main()
