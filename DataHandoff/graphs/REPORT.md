# Dataset V1.0 as graphs

| Metric | Result |
|---|---|
| Total processed | 27,315 |
| Successful graphs | 26,203 (95.9%) |
| Weak graphs, label 0 | 577 of 14,858 (3.9%) |
| Weak graphs, label 1 | 522 of 12,457 (4.2%) |
| Failed conversions | 13 (label 0: 8, label 1: 5) |
| Total processing time | 36 minutes |
| Compressed storage size | 105 MB |
| External review sample | 100 pairs |

Successful graphs are the 24,928 good ones plus 1,275 with small gaps. The checks are the same as in the pilot (`joern_pilot/REPORT.md`): "weak" means that large parts of the code are missing from the graph.

## Where the weak graphs are

| Split | Functions | Weak | Failed |
|---|---:|---:|---:|
| train | 21,840 | 4.3% | 0.03% |
| validation | 2,733 | 2.9% | 0.07% |
| test | 2,742 | 3.1% | 0.15% |

| Project | Weak, label 0 | Weak, label 1 |
|---|---:|---:|
| qemu | 2.9% | 2.9% |
| FFmpeg | 6.0% | 6.1% |

## Size

A typical graph has 104 nodes and 458 edges. The largest has 16,592 nodes and 140,078 edges. 25 graphs have more than 5,000 nodes and may need special handling on a small graphics card.

9 graphs of more than 20 nodes have no data-flow edges, because Joern skips that analysis for very complex functions.

## How to use the graphs

- `shards/graphs_*.parquet` has one row per function. Node 0 is the function itself. `settings.json` lists what the numbers in `node_type` and `edge_type` mean.
- `quality.parquet` has the score of every graph.
- Most weak graphs come from code inside `#if` for a setting that is off, and from assembly. Joern does not see that code.
- Keep weak graphs in the data, and report results with and without them. Failed functions have no graph.
- Never use `quality`, `line_coverage` or the other scores as model input.

## Checks

All graphs were checked for missing or repeated rows, labels, splits and broken edges: no problems found. 96 of 100 pilot functions gave a graph of the same size as in the pilot. One of the others now includes a statement that was missing. The rest have the same nodes and up to about 5% more or fewer data-flow edges.

To rebuild or continue: `bash run.sh`, then `python report.py`.
