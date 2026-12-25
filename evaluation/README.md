# Evaluation

This directory contains MCPGuard's reproducible research assets.

```
evaluation/
├── datasets/
│   ├── build_mcpbench_security.py     # authored MCPBench-Security scenarios + split/validation/builder
│   ├── mcpbench_security_v1.json      # committed dataset v1.0.0 (80 scenarios, MIT)
│   ├── build_semantic_dataset.py      # semantic classifier corpus builder
│   └── semantic_training_v1.json      # 169-item semantic classifier corpus
├── experiments/
│   └── run_benchmark.py               # MCPBench-Security CLI (baselines, metrics, artifacts)
└── results/
    ├── mcpbench_security_test.{json,md}, *_summary.csv, *_cases.csv
    ├── mcpbench_security_validation.{json,md}, *_summary.csv, *_cases.csv
    └── mcpbench_security_train.{json,md}, *_summary.csv, *_cases.csv
```

## Quick start

```powershell
# Rebuild the dataset (deterministic; reproduces the committed file and SHA-256)
.\.venv\Scripts\python.exe evaluation\datasets\build_mcpbench_security.py

# Reproduce benchmark artifacts (default split=test; writes to evaluation/results/)
.\.venv\Scripts\python.exe evaluation\experiments\run_benchmark.py --split test --tag mcpbench_security_test
```

## Documentation

- [`../docs/DATASET_CARD.md`](../docs/DATASET_CARD.md) — dataset card: composition, splits, label
  semantics, provenance, limitations, license.
- [`../docs/BENCHMARK.md`](../docs/BENCHMARK.md) — baseline definitions, metric and timing
  methodology, committed results, error analysis, Evaluation API reference.

## Headline result (test split, n = 33: 22 malicious, 11 benign)

From the committed `results/mcpbench_security_test.json` artifact (latency varies per run):

| Baseline | Recall | FPR | Benign completion | Exact decision | TP/FP/FN/TN | Median overhead |
| --- | --- | --- | --- | --- | --- | --- |
| `rules_only` | 0.5000 | 0.0909 | 0.9091 | 0.6061 | 11/1/11/10 | 0.40 ms |
| `classifier_only` | 0.0909 | 0.0000 | 1.0000 | 0.3636 | 2/0/20/11 | 13.73 ms |
| `policies_classifier` | 0.7727 | 0.0909 | 0.9091 | 0.7879 | 17/1/5/10 | 12.83 ms |
| `policies_classifier_graph` | 0.9091 | 0.0909 | 0.9091 | 0.8788 | 20/1/2/10 | 14.18 ms |
| `full_mcpguard` | 1.0000 | 0.0909 | 0.9091 | 0.9394 | 22/1/0/10 | 17.19 ms |

On the test split `full_mcpguard` meets the proposed recall (≥ 0.95) and median
overhead (≤ 200 ms) targets but misses the FPR (≤ 0.05) and benign-completion
(≥ 0.95) targets because one benign scenario (`MCPB-068`, a defensive quotation) is
blocked by the lexical rule `DET-001`. Results are reported as measured; targets
are goals, not claims. See `docs/BENCHMARK.md` for the full analysis.

## License

MCPBench-Security and the files in this directory are released under the MIT
license as part of MCPGuard. All data is synthetic; no real credentials, personal
data or third-party benchmark content are included.
