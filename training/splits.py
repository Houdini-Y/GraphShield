"""Split definitions for the GraphShield dataset.

One artifact that every later stage reads, so no training script invents its
own split.

Two schemes:
  A  the split that ships with the data (`metadata.split`), reused as is
  B  leave-one-project-out: two folds, each testing on one project and
     training on the other, with validation carved out of the training
     project by group_id

Groups are the unit of every split, never samples. In this data every commit
sits inside exactly one group, so a group-level split is commit-disjoint too.

Artifact: one row per sample_id, 27,315 rows.
  sample_id, project, group_id, commit_id, label, suspect_label
  split_a               train / validation / test                (scheme A)
  split_b_qemu          role in the fold that tests on qemu      (train on FFmpeg)
  split_b_ffmpeg        role in the fold that tests on FFmpeg    (train on qemu)
  is_pair               True for the 8,713 contrastive samples
  pair_split_a          split_a inherited by the pair            (scheme A)
  pair_split_b_qemu     role inherited by the pair, qemu fold    (scheme B)
  pair_split_b_ffmpeg   role inherited by the pair, FFmpeg fold  (scheme B)

project, group_id and commit_id are here for grouping and checking, not as
model input.
"""

import hashlib
from pathlib import Path

import pandas as pd

PROJECTS = ("qemu", "FFmpeg")
SPLIT_ORDER = ("train", "validation", "test")

# Share of the training project held back for validation in each fold.
VAL_FRACTION = 0.15
# How far past the target a group may push the validation set.
VAL_TOLERANCE = 0.05
# How far the validation label rate may sit from the project's own rate.
VAL_LABEL_BAND = 0.02


def load_dataset(handoff):
    """Read the three split files plus metadata and join them on sample_id."""
    handoff = Path(handoff)
    parts = []
    for name in SPLIT_ORDER:
        f = pd.read_parquet(handoff / "dataset" / f"{name}.parquet")
        parts.append(f[["sample_id", "label"]].assign(split_a=name))
    labels = pd.concat(parts, ignore_index=True)

    meta = pd.read_parquet(handoff / "dataset" / "metadata.parquet")
    meta = meta[["sample_id", "split", "group_id", "project", "commit_id", "suspect_label"]]
    df = meta.merge(labels, on="sample_id", how="left", validate="one_to_one")

    if df.label.isna().any():
        raise ValueError("metadata has sample_ids that are in no split file")
    if len(df) != 27315:
        raise ValueError(f"expected 27315 samples, got {len(df)}")
    if not (df.split == df.split_a).all():
        raise ValueError("metadata.split and the split files disagree")
    df = df.drop(columns="split")

    # keep label a plain bool whatever the three files store
    df["label"] = df.label.astype(bool)
    return df


def _group_order(groups, salt):
    """Fixed group order, derived from the salt so a rerun picks the same groups."""
    def key(g):
        return hashlib.md5(f"{salt}:{g}".encode()).hexdigest()
    return sorted(groups, key=key)


def carve_validation(pool, salt, fraction=VAL_FRACTION, tolerance=VAL_TOLERANCE,
                     band=VAL_LABEL_BAND):
    """Choose whole groups from one project to hold back for validation.

    Groups are walked in a fixed hashed order and taken while they fit under
    the target plus tolerance and keep the validation label rate within the
    band of the project's rate. A group is never split, so one large group can
    only stay in train.
    """
    sizes = pool.groupby("group_id").size()
    vuln = pool.groupby("group_id").label.sum()
    target = fraction * len(pool)
    limit = target * (1 + tolerance)
    rate = float(pool.label.mean())

    chosen, taken, taken_vuln = set(), 0, 0
    for g in _group_order(sizes.index, salt):
        size, vuln_in_group = int(sizes[g]), int(vuln[g])
        if taken + size > limit:
            continue
        new_rate = (taken_vuln + vuln_in_group) / (taken + size)
        if abs(new_rate - rate) <= band:
            chosen.add(g)
            taken += size
            taken_vuln += vuln_in_group
        if taken >= target:
            break
    return chosen


def assign_scheme_b(df, fraction=VAL_FRACTION, tolerance=VAL_TOLERANCE, band=VAL_LABEL_BAND):
    """Two leave-one-project-out folds, each with a validation set from its train project."""
    out = df.copy()
    for test_project in PROJECTS:
        train_project = [p for p in PROJECTS if p != test_project][0]
        col = f"split_b_{test_project.lower()}"

        out[col] = "test"
        out.loc[out.project == train_project, col] = "train"

        pool = out[out.project == train_project]
        val_groups = carve_validation(pool, f"scheme_b|{test_project}", fraction, tolerance, band)
        is_val = (out.project == train_project) & out.group_id.isin(val_groups)
        out.loc[is_val, col] = "validation"
    return out


def attach_pairs(df, handoff):
    """Mark the contrastive pairs and copy their sample's role into the pair columns."""
    pairs = pd.read_parquet(Path(handoff) / "contrastive" / "contrastive_train.parquet")
    ids = set(pairs.sample_id)

    missing = ids - set(df.sample_id)
    if missing:
        raise ValueError(f"{len(missing)} contrastive sample_ids are not in metadata")

    df["is_pair"] = df.sample_id.isin(ids)
    for src, dst in (
        ("split_a", "pair_split_a"),
        ("split_b_qemu", "pair_split_b_qemu"),
        ("split_b_ffmpeg", "pair_split_b_ffmpeg"),
    ):
        df[dst] = df[src].where(df.is_pair)
    return df


def build_splits(handoff, fraction=VAL_FRACTION, tolerance=VAL_TOLERANCE, band=VAL_LABEL_BAND):
    """Full pipeline: labels, scheme A, scheme B, pairs."""
    df = load_dataset(handoff)
    df = assign_scheme_b(df, fraction, tolerance, band)
    df = attach_pairs(df, handoff)
    return df


def _overlap(df, split_col, key):
    """Number of keys shared between every pair of splits in one scheme or fold."""
    sets = {s: set(df.loc[df[split_col] == s, key]) for s in SPLIT_ORDER}
    return {
        "train/validation": len(sets["train"] & sets["validation"]),
        "train/test": len(sets["train"] & sets["test"]),
        "validation/test": len(sets["validation"] & sets["test"]),
    }


def check(df):
    """Every disjointness rule the two schemes are supposed to keep."""
    report = {}
    for col in ("split_a", "split_b_qemu", "split_b_ffmpeg"):
        values = set(df[col].dropna().unique())
        if values != set(SPLIT_ORDER):
            raise ValueError(f"{col} has unexpected values: {sorted(values)}")
        if df[col].isna().any():
            raise ValueError(f"{col} has unassigned rows")
        report[col] = {
            "group": _overlap(df, col, "group_id"),
            "commit": _overlap(df, col, "commit_id"),
        }
    return report


def summary_rows(df):
    """One row per scheme, fold and split: samples, labels, pairs."""
    rows = []
    plans = [
        ("A", "split_a"),
        ("B", "split_b_qemu"),
        ("B", "split_b_ffmpeg"),
    ]
    for scheme, col in plans:
        fold = "shipped split" if scheme == "A" else (
            "test qemu, train FFmpeg" if col.endswith("qemu") else "test FFmpeg, train qemu"
        )
        for split in SPLIT_ORDER:
            part = df[df[col] == split]
            if part.empty:
                continue
            pairs = part[part.is_pair]
            rows.append({
                "scheme": scheme,
                "fold": fold,
                "split": split,
                "samples": len(part),
                "vulnerable": int(part.label.sum()),
                "vuln_frac": round(float(part.label.mean()), 4),
                "qemu": int((part.project == "qemu").sum()),
                "ffmpeg": int((part.project == "FFmpeg").sum()),
                "groups": part.group_id.nunique(),
                "commits": part.commit_id.nunique(),
                "pairs": len(pairs),
                "pair_qemu": int((pairs.project == "qemu").sum()),
                "pair_ffmpeg": int((pairs.project == "FFmpeg").sum()),
            })
    return pd.DataFrame(rows)


def print_summary(df, report):
    table = summary_rows(df)
    with pd.option_context("display.width", 200, "display.max_columns", 20):
        print(table.to_string(index=False))

    print("\noverlap across splits (count of shared group_id / commit_id)")
    for col, kinds in report.items():
        print(f"  {col}")
        for kind, pairs in kinds.items():
            line = ", ".join(f"{k}={v}" for k, v in pairs.items())
            print(f"    {kind}: {line}")

    bad = [(c, k, p, v) for c, kinds in report.items()
           for k, pairs in kinds.items() for p, v in pairs.items() if v]
    print("\nnon-zero overlaps:", bad if bad else "none")
    return table
