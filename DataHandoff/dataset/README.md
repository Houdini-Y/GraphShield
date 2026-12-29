# GraphShield Dataset V1.0 (frozen 29 December 2026)

C functions from qemu and FFmpeg, labelled vulnerable or safe. The labels come from the Devign dataset and were not changed. The code of 1,085 vulnerable functions was repaired from Git history.

**Do not edit these files.** `MANIFEST.json` holds their checksums. A change needs a new version.

## Training and testing files

Each has three columns: `sample_id`, `code`, `label` (true = vulnerable).

| File | Rows | Vulnerable |
|---|---:|---:|
| `train.parquet` | 21,840 | 45.6% |
| `validation.parquet` | 2,733 | 45.6% |
| `test.parquet` | 2,742 | 45.6% |

These never appear in two files: functions from the same commit, versions of the same function, and identical code. A function is recognised by project, file name and function name, so a function that was renamed or moved to a file with another name can be missed.

About 35% of all rows are linked in one large group. That group had to go into train, so validation and test hold functions that are changed less often. Results may differ a little for heavily edited functions.

## Other files

| File | Use |
|---|---|
| `metadata.parquet` | Commit, file, group and other facts for each `sample_id`. **Never use it as model input.** It also keeps the descriptions for later |
| `contrastive_candidates.parquet` | 11,029 vulnerable functions with the same function after the fix. For the later contrastive experiment. Keep each pair in its `split` |
| `external_c.parquet` | 2,026 C pairs (4,052 functions) from 304 other repositories, for external evaluation only. **Never train on it** |

## Points to remember

- **Suspect labels:** 2,114 vulnerable rows have `suspect_label = true` in the metadata, because their commit looks like a feature or a clean-up. They are kept. Report results with and without them.
- **The external set has not been reviewed by people yet.** `human_review` says `not_reviewed` for all 2,026 pairs. 20 of them are in `pair_recovery/results/review_sample.csv`, waiting for reviewers. Until then, call the results preliminary.
- **Label 0 differs:** in the main files it is an ordinary safe function; in the external set it is the fixed version of a vulnerable one. External scores are therefore a harder test and not directly comparable.
- **Contrastive pairs are candidates.** They show what the commit changed, not that every change is a security fix.

## Rebuild and check

In `devign_clean/`: `python make_dataset_v1.py GIT_DIR`, then `python verify_dataset_v1.py`.
