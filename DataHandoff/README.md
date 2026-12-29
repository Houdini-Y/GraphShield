# GraphShield data handoff (Dataset V1.0)

C functions from qemu and FFmpeg, labelled vulnerable or safe, with a graph for each function.

**Start here**

| I want to | Open |
|---|---|
| Review the 100 external pairs | `external_review/external_review_100.xlsx`, in Excel or Google Sheets. The first sheet explains how |
| Train or test on code | `dataset/train.parquet`, `validation.parquet`, `test.parquet` |
| Train on graphs | `graphs/shards/` |
| Run the later contrastive experiment | `contrastive/contrastive_train.parquet` |
| Know how good the graphs are | `graphs/REPORT.md` |

**What is in each folder**

| Folder | Content |
|---|---|
| `dataset/` | 27,315 functions: 21,840 train, 2,733 validation, 2,742 test. Columns: `sample_id`, `code`, `label` (true = vulnerable). `metadata.parquet` has facts about each function, and `external_c.parquet` has pairs from other projects for final testing |
| `graphs/` | The same functions as graphs. 110 files with up to 250 functions each. `settings.json` explains the numbers in `node_type` and `edge_type`; `quality.parquet` scores every graph |
| `contrastive/` | 8,713 functions before and after their fix, all from train |
| `external_review/` | 100 random external pairs, waiting for two reviewers |

`sample_id` links the same function across `dataset/`, `graphs/` and `contrastive/`.

**Rules**

1. Never train on validation, test or `external_c.parquet`.
2. Never give the model `metadata.parquet` or the graph scores. They can reveal the answer.
3. The labels come from the Devign dataset. The external pairs have not been reviewed by people yet.
4. 13 functions have no graph because Joern could not read them. They are marked `failed`.

**Read the files in Python** (`pip install pandas pyarrow`)

```python
import pandas as pd
from pathlib import Path

train = pd.read_parquet("dataset/train.parquet")
print(train.shape)                       # (21840, 3)

graphs = pd.concat(pd.read_parquet(f) for f in sorted(Path("graphs/shards").glob("*.parquet"))[:4])
print(graphs[["sample_id", "split", "label", "quality"]].head())
```

This folder is a copy. The original files and the scripts that built them are in the project folder. `contrastive_candidates.parquet`, which some notes mention, was left out on purpose because it also contains validation and test pairs.
