# Files derived from Dataset V1.0

`contrastive_train.parquet` holds 8,713 pairs for the later contrastive experiment: `sample_id`, `vulnerable_code`, `fixed_code`, `suspect_label`.

**Use this file for contrastive training, not `dataset_v1/contrastive_candidates.parquet`**, which also has pairs from validation and test.

Both sides of every pair belong to train. We started from the 8,720 train pairs and removed 7 whose code also appears in validation or test, or in the fixed version of a function from there. No commit or function is shared with validation or test either.

The pairs show what a fix commit changed. Nobody has confirmed that every change is a security fix.

Rebuild: `python make_contrastive_train.py`.
