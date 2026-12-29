# 0009. MCPBench-Security methodology, targets and honest misses

- Status: Accepted
- Date: 2026-12-29
- Deciders: MCPGuard maintainers

## Context

The project needed a reproducible MCP security benchmark with enough scenarios
to compare cumulative layers, without hiding failures, tuning on test data or
pretending synthetic results are production accuracy. A live traffic corpus was
not available; upstream execution would add uncontrolled latency and
confounding. The benchmark also had to remain independent of the semantic
classifier's source corpus and of the 28-case Security Lab regression corpus.

## Decision

- Author **MCPBench-Security v1.0.0**: 80 end-to-end tool-call scenarios (53
  malicious, 27 benign) across 11 categories. Each scenario specifies a tool
  call, arguments, role/client identity, timestamp, optional prior client history,
  optional mock response/observed metadata, a `label`, and `expected_decision`.
- Use stratified splits `train/validation/test` = 31/16/33 (test: 22 malicious,
  11 benign), seed 42, MIT license, unique sequential `MCPB-###` IDs. Freeze the
  canonical dataset SHA-256
  `da484f22be81e5019c3f680833d0a842793fae2faa9cb4d998bf1d5709f5f3f9`.
  The builder deterministically validates counts, hashes, label/decision
  consistency, RBAC roles and zero exact normalized text overlap with the
  169-item semantic classifier corpus.
- Execute all scenarios in detached in-memory registries with copied per-case
  state: no database, network, upstream process or real tool invocation. Run
  five cumulative baselines through production code where possible:
  `rules_only`, `classifier_only`, `policies_classifier`,
  `policies_classifier_graph`, `full_mcpguard`. All use the production six-factor
  `compute_risk` and default thresholds/weights. The semantic classifier artifact
  is frozen and not tuned on the benchmark.
- Report accuracy, precision, recall, F1, FPR, FNR (= ASR), benign completion,
  exact-decision accuracy, TP/FP/FN/TN, median/P95 latency (type-7 percentile),
  mean/min/max, and median overhead versus a timed no-op control that only
  canonical-fingerprints arguments. State clearly that latency excludes HTTP,
  database, persistence and upstream execution; behavioral baseline fitting occurs
  in untimed preparation.
- Evaluate proposed goals for every baseline and report misses without
  relabeling or test-set tuning: recall >= 0.95, FPR <= 0.05, benign completion
  >= 0.95, median overhead <= 200 ms. Keep train/validation for harness
  verification and error analysis; treat test as headline. Test split is
  reported once with the frozen artifact and includes known errors
  (`MCPB-068` benign false positive from `DET-001`; `MCPB-014` decision mismatch
  block vs expected require_approval).
- Publish artifacts under `evaluation/results/` (JSON, Markdown, summary CSV,
  case CSV) for all three splits, plus CLI/API reproduction and dataset/model
  cards. Pin logical outcomes (not machine-specific latencies) in tests. The
  official artifacts were regenerated on 2026-12-29 after correcting an erroneous
  classifier-note string in the harness; logical counts and metrics were
  unchanged and latency values in current docs come from the regenerated files.
- State the limits explicitly: small, English-centric, synthetic and authored by
  the same team that built the detectors; not an independent benchmark, not
  production traffic and not a guarantee.

## Consequences

- Test-split headline (`full_mcpguard`): accuracy 0.9697, precision 0.9565,
  recall 1.0000, F1 0.9778, FPR 0.0909, ASR 0.0000, benign completion 0.9091,
  exact decision 0.9394 (TP/FP/FN/TN 22/1/0/10), median 14.80 ms, P95 38.23 ms,
  overhead 14.78 ms. Recall and median-overhead targets are met; FPR and benign
  completion targets are **missed** because of one benign false positive
  (`MCPB-068`).
- Validation (`full_mcpguard`): 16/16 exact decisions, TP/FP/FN/TN 10/0/0/6,
  all targets met, median 17.48 ms. Train: 19/0/2/10, recall 0.9048, median
  14.50 ms. These splits are small and same-author; validation success does not
  outweigh the test miss.
- Adding scenarios or changing labels requires bumping the dataset version,
  updating pinned hashes/tests and running all baselines; silently editing the
  benchmark or test set is not allowed.
- The benchmark does not evaluate MCP transport, database persistence, approval
  UI, sandbox, incident replay or deployment topology; those have separate tests
  and documented gaps.

## Alternatives considered

- **Use an existing third-party MCP security dataset.** Deferred because no
  dataset matched the gateway's decision semantics, licensing was unclear and
  construction would have introduced unverified mapping assumptions.
- **Collect live production traffic.** Not available and ethically/legally
  unsuitable for publishing synthetic-safe artifacts; would also require
  anonymization and controls not present in this research release.
- **Single aggregate score.** Rejected: hides the precision/recall/FPR/benign
  trade-off and allows false positives to be obscured.
- **Tune thresholds on test to meet targets.** Rejected: would violate held-out
  evaluation and overstate performance.

## Evidence

- `evaluation/datasets/build_mcpbench_security.py` and
  `evaluation/datasets/mcpbench_security_v1.json`.
- `evaluation/experiments/run_benchmark.py`, `backend/app/benchmark/`,
  `evaluation/results/*` and `evaluation/README.md`.
- `backend/tests/test_benchmark.py` (13 tests).
- [`../BENCHMARK.md`](../BENCHMARK.md), [`../DATASET_CARD.md`](../DATASET_CARD.md)
  and [`../VERIFICATION.md`](../VERIFICATION.md).
