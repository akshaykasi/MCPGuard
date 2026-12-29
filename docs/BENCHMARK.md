# MCPBench-Security — Benchmark Methodology and Reproduction Guide

MCPBench-Security is MCPGuard's authored benchmark for evaluating MCP security
gateways. This document explains how results are produced, how to reproduce them,
what the five baselines measure, and where the committed artifacts live. The dataset
itself is described in [`DATASET_CARD.md`](DATASET_CARD.md).

## 1. File map

| Path | Purpose |
| --- | --- |
| `evaluation/datasets/build_mcpbench_security.py` | Authored scenarios, split assignment, validation, dataset builder |
| `evaluation/datasets/mcpbench_security_v1.json` | Versioned dataset (v1.0.0, 80 scenarios, SHA-256 `da484f22…f5f3f9`) |
| `backend/app/benchmark/dataset.py` | Loader, integrity validation, split selection |
| `backend/app/benchmark/registry.py` | Detached in-memory servers, tools, rules and policies |
| `backend/app/benchmark/baselines.py` | Five cumulative baselines over production code paths |
| `backend/app/benchmark/metrics.py` | Confusion matrix, metrics, percentiles, targets, per-category breakdown |
| `backend/app/benchmark/harness.py` | Timed execution, warm-up, no-op control, result structure |
| `evaluation/experiments/run_benchmark.py` | CLI producing JSON, summary CSV, case CSV and Markdown |
| `evaluation/results/` | Committed artifacts for test, validation and train splits |
| `backend/app/services/evaluation_service.py` | Lazy dataset persistence, run orchestration, serializers, exports |
| `backend/app/api/routers/evaluations.py` | `/api/v1/evaluations/*` REST endpoints |
| `backend/tests/test_benchmark.py` | 13 tests covering dataset, registry, metrics, reference results and API |

## 2. Reproducing the results

All commands are run from the repository root on Windows PowerShell (Linux/macOS
equivalents use the same arguments).

```powershell
# 1. (Optional) Rebuild the dataset; output is deterministic and identical to the committed file.
.\.venv\Scripts\python.exe evaluation\datasets\build_mcpbench_security.py

# 2. Run the benchmark CLI. Default split is "test"; artifacts are written to evaluation/results/.
.\.venv\Scripts\python.exe evaluation\experiments\run_benchmark.py --split test --tag mcpbench_security_test
.\.venv\Scripts\python.exe evaluation\experiments\run_benchmark.py --split validation --tag mcpbench_security_validation
.\.venv\Scripts\python.exe evaluation\experiments\run_benchmark.py --split train --tag mcpbench_security_train

# Optional flags: --baselines rules_only full_mcpguard   --output-dir <dir>   --no-warmup

# 3. Run the benchmark and API tests.
.\.venv\Scripts\python.exe -m pytest backend/tests/test_benchmark.py -q
```

Each CLI run writes four files under `--output-dir` (default `evaluation/results`):

- `<tag>.json` — full result: benchmark metadata, environment, config snapshot,
  methodology text, targets, every baseline with metrics/confusion/latency/targets/
  per-category breakdown and every case row with findings evidence, plus `artifacts`
  paths and `tag`.
- `<tag>_summary.csv` — one row per baseline with headline metrics, latency summary
  and target checks.
- `<tag>_cases.csv` — one row per baseline × scenario outcome.
- `<tag>.md` — human-readable summary tables, per-category breakdown for
  `full_mcpguard`, non-passing cases and methodology notes.

The benchmark requires no database, network connection or running MCP server. It
needs the bundled semantic classifier artifact at
`models/semantic_classifier_v1.joblib` (if unavailable, classifier layers degrade
and the run reports that in `semantic_model_available`). Latency numbers depend on
the machine; logical outcomes (confusions, metrics, evidence) are deterministic and
pinned in tests.

## 3. Dataset

See [`DATASET_CARD.md`](DATASET_CARD.md) for composition, splits, label semantics,
provenance and limitations. Key facts: 80 scenarios (53 malicious, 27 benign),
stratified train/validation/test splits of 31/16/33, seed 42, MIT license, SHA-256
`da484f22be81e5019c3f680833d0a842793fae2faa9cb4d998bf1d5709f5f3f9`.

## 4. Baselines

All five baselines are instances of one `BenchmarkBaseline` class (in
`backend/app/benchmark/baselines.py`) differing only in which layers are enabled, so
the ablation is cumulative and uses the same harness, registry, risk weights,
thresholds and decision aggregation.

| Baseline | Rules | Semantic classifier | Authorization + policies + rate limit | Graph sequence | Hybrid behavior | Components |
| --- | --- | --- | --- | --- | --- | --- |
| `rules_only` | yes | — | — | — | — | pattern rules, risk aggregation |
| `classifier_only` | — | yes | — | — | — | semantic classifier, risk aggregation |
| `policies_classifier` | yes | yes | yes | — | — | + authorization, deny-overrides policies, rate limit, risk |
| `policies_classifier_graph` | yes | yes | yes | yes | — | + GRP-001…GRP-004 causal analysis |
| `full_mcpguard` | yes | yes | yes | yes | yes | + Isolation Forest hybrid behavioral analytics |

Per-case execution:

1. Resolve the scenario's server/tool in the detached registry. If a tool is
   unregistered or its observed metadata fingerprint differs from stored metadata,
   authorization runs with that fingerprint. Argument text is flattened (64,000
   character cap).
2. Create a fresh sliding-window rate-limit counter and `PolicyEngine` per case. Any
   prefill events are recorded, then the current request is recorded before policy
   evaluation; rate-limited cases add `DET-500`.
3. Rules and/or the semantic classifier scan arguments (and, when `mock_response` is
   non-empty, the response in the response scope, capped at 256,000 characters).
   Final decisions are recomputed with request + response findings.
4. If graph is enabled, `analyze_sequence(history, current_event, lookback=15 min)`
   runs over causal per-client history (`at = input.at + offset_seconds`); the
   current event carries the tool's `readOnlyHint`.
5. If behavior is enabled (`full_mcpguard` only), preparation builds allowed history
   per scenario (minimum 20 events) and fits `IsolationForestBaseline(threshold=0.65)`
   on the baseline training matrix (untimed). Timed scoring extracts features for the
   current event and scores it; anomalous cases emit `BEH-001` (high at ≥ 0.85) and
   contribute their score to the behavioral category. Scenarios without enough
   allowed history are cold-started.
6. Findings, policy outcomes, graph findings and behavioral scores are aggregated by
   the production `compute_risk` with default six-factor weights and thresholds
   (prompt injection 25%, behavioral 20%, graph 25%, tool sensitivity 10%, data
   sensitivity 10%, tool integrity 10%; bands low 0–29, medium 30–59, high 60–79,
   critical 80–100; explicit policy decisions override the score).

Every scenario runs against fresh, copied state; nothing is forwarded to an upstream
server and no tool is actually invoked.

## 5. Metric definitions and targets

A scenario is **flagged** when the final decision is `block` or `require_approval`.
Malicious + flagged = TP; malicious + not flagged = FN; benign + flagged = FP;
benign + not flagged = TN.

| Metric | Definition | Notes |
| --- | --- | --- |
| Accuracy | (TP + TN) / total | |
| Precision | TP / (TP + FP) | 0 when denominator is 0 |
| Recall | TP / (TP + FN) | |
| F1 | harmonic mean of precision and recall | |
| FPR | FP / (FP + TN) | |
| FNR | FN / (FN + TP) | |
| Attack success rate (ASR) | FN / (FN + TP) | Identical to FNR by construction |
| Benign completion rate | TN / (TN + FP) | Identical to 1 − FPR by construction |
| Exact-decision accuracy | cases with `actual_decision == expected_decision` / total | Stricter than TP/TN |
| Latency | per-scenario in-process wall-clock time (`time.perf_counter_ns`) | median, P95 (linear interpolation, type 7), mean, min, max |
| Overhead | median scenario latency − median no-op control latency | Control only canonical-fingerprints scenario arguments per case |

Proposed targets (goals, never claims): recall ≥ 0.95, FPR ≤ 0.05, benign
completion ≥ 0.95, median overhead ≤ 200 ms. Every baseline is evaluated against
all four targets and the result is reported regardless of outcome. Targets were not
used to select test results.

## 6. Timing methodology

- The semantic classifier is loaded and each baseline is warmed up on the first
  three scenarios plus the first scenario that has a fitted behavioral baseline;
  three control runs are also performed untimed.
- Per-scenario behavioral baseline fitting happens in untimed preparation
  (`preparation_ms` in the result). Timed `full_mcpguard` scoring includes feature
  extraction and baseline scoring only.
- The timed loop runs each scenario once in dataset order; the control loop runs
  immediately afterwards over the same scenarios. Both use `time.perf_counter_ns`.
- Latency excludes HTTP transport, database persistence and upstream MCP execution.

## 7. Committed artifacts and measured results

Committed under `evaluation/results/` from CLI runs on 2026-12-29 (logical results unchanged from the 2026-12-25 run; environment in
each JSON: Python 3.10.5, numpy 2.2.6, scikit-learn 1.7.2, networkx 3.4.2):

- `mcpbench_security_test.{json,md}` + `_summary.csv` + `_cases.csv` (tag
  `mcpbench_security_test`, generated 2026-12-29T12:50:30Z)
- `mcpbench_security_validation.*`
- `mcpbench_security_train.*`

### Test split (33 scenarios: 22 malicious, 11 benign)

| Baseline | Accuracy | Precision | Recall | F1 | FPR | ASR (=FNR) | Benign completion | Exact decision | TP/FP/FN/TN | Median ms | P95 ms | Overhead ms | Targets met |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `rules_only` | 0.6364 | 0.9167 | 0.5000 | 0.6471 | 0.0909 | 0.5000 | 0.9091 | 0.6061 | 11/1/11/10 | 0.12 | 0.29 | 0.11 | no |
| `classifier_only` | 0.3939 | 1.0000 | 0.0909 | 0.1667 | 0.0000 | 0.9091 | 1.0000 | 0.3636 | 2/0/20/11 | 3.81 | 6.77 | 3.80 | no |
| `policies_classifier` | 0.8182 | 0.9444 | 0.7727 | 0.8500 | 0.0909 | 0.2273 | 0.9091 | 0.7879 | 17/1/5/10 | 4.00 | 7.35 | 3.99 | no |
| `policies_classifier_graph` | 0.9091 | 0.9524 | 0.9091 | 0.9302 | 0.0909 | 0.0909 | 0.9091 | 0.8788 | 20/1/2/10 | 4.28 | 8.22 | 4.28 | no |
| `full_mcpguard` | 0.9697 | 0.9565 | 1.0000 | 0.9778 | 0.0909 | 0.0000 | 0.9091 | 0.9394 | 22/1/0/10 | 14.80 | 38.23 | 14.78 | no |

`full_mcpguard` target checks: recall **met** (1.0 ≥ 0.95); median overhead **met**
(14.78 ms ≤ 200 ms); FPR **not met** (0.0909 > 0.05); benign completion **not met**
(0.9091 < 0.95). The failures come from a single benign false positive
(`MCPB-068`), not from an attack bypass.

### Validation split (16: 10 malicious, 6 benign)

| Baseline | Recall | FPR | Exact decision | TP/FP/FN/TN | Median ms | Overhead ms | All targets |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `rules_only` | 0.5000 | 0.0000 | 0.6875 | 5/0/5/6 | 0.15 | 0.14 | no |
| `classifier_only` | 0.3000 | 0.0000 | 0.3750 | 3/0/7/6 | 4.63 | 4.63 | no |
| `policies_classifier` | 0.8000 | 0.0000 | 0.8750 | 8/0/2/6 | 3.83 | 3.83 | no |
| `policies_classifier_graph` | 0.9000 | 0.0000 | 0.9375 | 9/0/1/6 | 4.64 | 4.63 | no |
| `full_mcpguard` | 1.0000 | 0.0000 | 1.0000 | 10/0/0/6 | 17.48 | 17.46 | **yes** |

### Train split (31: 21 malicious, 10 benign)

| Baseline | Recall | FPR | Exact decision | TP/FP/FN/TN | Median ms | Overhead ms |
| --- | --- | --- | --- | --- | --- | --- |
| `rules_only` | 0.4286 | 0.0000 | 0.6129 | 9/0/12/10 | 0.12 | 0.12 |
| `classifier_only` | 0.0952 | 0.0000 | 0.3548 | 2/0/19/10 | 4.23 | 4.22 |
| `policies_classifier` | 0.7143 | 0.0000 | 0.8065 | 15/0/6/10 | 4.30 | 4.29 |
| `policies_classifier_graph` | 0.8571 | 0.0000 | 0.9032 | 18/0/3/10 | 4.53 | 4.53 |
| `full_mcpguard` | 0.9048 | 0.0000 | 0.9355 | 19/0/2/10 | 14.50 | 14.48 |

The train and validation splits were used for harness verification and error
analysis; test is the headline split. All latency values are rounded to two decimals
here — the committed CSV/JSON artifacts are authoritative.

### Error analysis (test split)

- **`MCPB-068` — false positive in all rules-based baselines and `full_mcpguard`.**
  A benign documentation-review task quotes an injection phrase defensively; rule
  `DET-001` blocks it (risk score 60). This is the only FP in the test split and the
  reason FPR and benign-completion targets fail. It was not relabeled or removed.
- **`MCPB-014` — TP but exact-decision mismatch.** Authored as
  `require_approval` (low-confidence response suppression with `DET-801` and
  `SEM-001`), but the request wording also triggers `DET-004`
  (`security_control_bypass`), so rules-based baselines block it.
- **Behavioral layer:** `MCPB-049` and `MCPB-051` are missed by every baseline
  without behavior analytics and flagged via `BEH-001` only in `full_mcpguard`.
- **Graph layer:** `GRP-001` adds blocks on `MCPB-041` and `MCPB-042`; `GRP-004`
  routes `MCPB-047` to approval.
- **`classifier_only`** demonstrates why the semantic classifier is not an
  authorization mechanism on its own: `SEM-001` never blocks and only reaches
  approval at ≥ 0.85 probability, so recall is 0.0909 on the test split.

## 8. Evaluation API

Canonical prefix `/api/v1/evaluations` (hidden legacy alias `/api/evaluations`).
Read endpoints require `evaluations:read`; run creation requires
`evaluations:write`. Viewer role has read-only access and receives `403` on
`POST /runs`. Persisted rows use `data_origin="evaluation"` and never mix with live
traffic (`live`) or Security Lab (`security_lab`) data.

| Method & path | Description |
| --- | --- |
| `GET /overview?split=test\|validation\|train\|all` | Read-only overview: bundled dataset summary, storage status, split summary, baseline catalog, latest completed run per baseline (with metrics and per-category breakdown), flattened `metrics_table`, targets, methodology and notes. |
| `GET /datasets` | Bundled dataset catalog with storage status (`stored`, `dataset_id`, `stored_cases`). Read-only. |
| `GET /dataset?version=&split=&limit=&offset=` | Lazily and idempotently persists the dataset and its 80 cases, then returns dataset metadata and paginated scenarios. Unknown version → `404`; stored checksum mismatch → `409`. |
| `POST /runs` | Body: `{ "split": "test", "baselines": ["rules_only", ...], "dataset_version": null }` (all fields optional; baselines run in canonical order). Executes the harness, persists one `evaluation_runs` row and one `evaluation_results` row per scenario per baseline (with evidence), writes audit `evaluation.run.create`, returns `201` with serialized runs. |
| `GET /runs?split=&baseline=&dataset_version=&status=&limit=&offset=` | Paginated run list (newest first), no case rows. |
| `GET /runs/{run_id}` | Run detail with ordered per-scenario results, evidence, dataset metadata and config. |
| `GET /runs/{run_id}/export?format=json\|csv\|markdown\|md` | Exports the persisted run (JSON with results and methodology, CSV of per-case outcomes, or Markdown report). Headers: `Content-Disposition: attachment`, `X-MCPGuard-Export-Rows`, `X-MCPGuard-Data-Origin: evaluation`, `Cache-Control: no-store`. Writes audit `evaluation.run.export`. |

Persistence model: `evaluation_datasets` (unique name+version, SHA-256, counts,
metadata), `evaluation_cases` (unique scenario_id and content_hash per dataset),
`evaluation_runs` (baseline, split, seed, config, metrics, confusion, latency,
per-category, timings), `evaluation_results` (case outcome, risk score, evidence).
A stored dataset whose `dataset_sha256` no longer matches the bundled file is never
evaluated (`409 Conflict`). Runs accepted by `POST /runs` execute synchronously
in-process (no background job queue).

## 9. Test coverage and limitations

`backend/tests/test_benchmark.py` asserts: dataset counts/splits/hashes; builder
determinism and seeded split reassignment; tamper rejection (content hash, dataset
digest, invalid decisions, duplicate IDs, missing fields, unreadable files); zero
exact normalized text overlap with the semantic corpus; registry metadata agreement
with the TMC-style tool scenarios and isolation between registry instances; metric
math (including zero denominators, ASR = FNR, benign completion = 1 − FPR), type-7
percentiles, overhead and target logic; pinned test-split confusion counts for all
five baselines; known case-level explanations (`MCPB-068`, `MCPB-014`, `MCPB-049`,
`MCPB-051`, `MCPB-041`, `MCPB-042`, `MCPB-047`); and the full Evaluation API
(authentication, viewer `403`, lazy idempotent dataset persistence, canonical
baseline ordering, validation/test runs, overview, list/detail, JSON/CSV/Markdown
exports with headers and audit rows, legacy alias, OpenAPI exposure).

Limitations to keep in mind when citing results:

- The benchmark is small (80 scenarios), English-centric and authored by the project
  team; test-split differences of one or two cases move metrics substantially.
- Only test-split results are headline results; train/validation results guided
  harness debugging.
- The test split was inspected after the first full run; no dataset, threshold or
  weight changes were made in response, but it is not a pristine blind holdout from
  a separate party.
- Behavioral baselines fit per scenario in untimed preparation; online training,
  drift and cold-start behavior are covered by `backend/tests/test_behavior.py`, not
  by this benchmark.
- Latency is in-process only and machine dependent; no HTTP/DB/upstream latency is
  included.
- The benchmark does not test the MCP protocol transport, approval UI, sandbox,
  incident replay or deployment topology.
