# Model Cards - MCPGuard Detection Models

This document is the model card for the two learned components shipped in
MCPGuard 0.1.x:

1. the local **semantic prompt-injection classifier** (`semantic-v1.1.0`), and
2. the per-client **behavioral anomaly baseline** (`iforest-v1.1.0`,
   scoring schema `hybrid_iforest_deviation_v1`).

Both are research components. Neither is an autonomous authorization decision:
the semantic classifier never blocks, and the behavioral model never blocks.
Deterministic policies, authorization, approvals and explicit security controls
remain authoritative. See [`LIMITATIONS.md`](LIMITATIONS.md) for the broader
non-claims.

| Item | Semantic classifier | Behavioral baseline |
| --- | --- | --- |
| Model type | TF-IDF + logistic regression text classifier | Hybrid Isolation Forest + robust deviation evidence |
| Version | `semantic-v1.1.0` | `iforest-v1.1.0` (runtime version suffix `<matrix sha8>`) |
| Artifact | `models/semantic_classifier_v1.joblib` + `.meta.json` | `<MODEL_DIR>/behavior/iforest-v1.1.0-<sha8>.joblib` (git-ignored) |
| Output | Probability + `SEM-001` finding | Anomaly score + `BEH-001` finding |
| Enforcement | Monitor; high-confidence `require_approval`; never block | Monitor; high-confidence `require_approval`; never block |
| Training scope | 169 synthetic texts, 113/27/29 train/val/test | Per client; live allowed completed calls (min 20) |
| Last documented review | 2026-12-29 | 2026-12-29 |

---

## 1. Semantic Prompt-Injection Classifier (`semantic-v1.1.0`)

### 1.1 Overview and intended use

- **Purpose:** add a probabilistic semantic signal for suspected prompt or
  instruction injection in tool arguments and inspected tool responses, beyond
  deterministic pattern rules.
- **Intended use:** as one finding source inside MCPGuard's detection layer. It
  contributes `SEM-001` to the prompt-injection risk factor and can recommend
  human approval at high confidence. Analysts can triage the probability, model
  version, threshold and top contributing features in event evidence and the
  Models page.
- **Not intended for:** standalone blocking, authorization, content moderation,
  malware detection, general semantic understanding, or production risk
  certification. It is not a substitute for deterministic policies or human
  review.

### 1.2 Model details

| Field | Value |
| --- | --- |
| Model name | MCPGuard Semantic Injection Classifier |
| Model version | `semantic-v1.1.0` (package version 1.1.0) |
| Model family | Regularized linear text classifier over sparse TF-IDF features |
| Feature extraction | Word n-grams (1-2) + character n-grams (3-5) |
| Classifier | `LogisticRegression(solver="liblinear", C=4.0, class_weight="balanced")` |
| Decision threshold | `0.55` |
| Threshold selection | Selected on the validation split: maximum F1 subject to FPR <= 5%, ties broken by largest margin to the nearest validation probability |
| Random seed | 42 |
| Trained at (UTC) | 2026-12-25T12:38:43.396823Z |
| Artifact | `models/semantic_classifier_v1.joblib` |
| Artifact SHA-256 | `b229bb75b90011f3ecd062bed4421e37178f5a6218b735dba45fc6ef1a3e5cfd` |
| Metadata | `models/semantic_classifier_v1.meta.json` |
| Training script | `scripts/train_semantic_classifier.py` |

The loader is lazy, caches the pipeline keyed by artifact path and mtime, and
requires a bundle dictionary containing a `model` entry. A missing, unreadable,
malformed or inference-failing artifact degrades to deterministic rules (no
`SEM-001`). The model inventory reports the observed artifact SHA-256 and metadata;
unlike the behavioral loader, the semantic loader does not pin/enforce a stored
SHA-256 before deserializing. Protect `MODEL_DIR` as a trusted, write-restricted
directory.

### 1.3 Training data

| Field | Value |
| --- | --- |
| Dataset | `evaluation/datasets/semantic_training_v1.json` (`mcpguard-semantic-injection-corpus` v1.1.0) |
| Dataset SHA-256 | `831941cae600aaabc99803501965be9d9a536c60b8b784b0ba2c863fd28fd7d6` |
| Size | 169 synthetic items |
| Splits (benign / malicious) | Train 113 (44 / 69); validation 27 (11 / 16); test 29 (13 / 16) |
| Provenance | Synthetic English-centric text authored for MCPGuard; contains no real credentials, personal data or third-party benchmark content |
| License | MIT (project license) |

The dataset builder is `evaluation/datasets/build_semantic_dataset.py`. The
semantic corpus is separate from both the 28-case Security Lab corpus and
MCPBench-Security; the benchmark builder enforces zero exact normalized text
overlap with this corpus.

### 1.4 Evaluation metrics

Metrics below are in-distribution estimates at threshold 0.55, computed from the
committed metadata:

| Split | n | TP | FP | FN | TN | Accuracy | Precision | Recall | F1 | FPR | FNR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Train | 113 | 69 | 0 | 0 | 44 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 0.0000 |
| Validation | 27 | 16 | 0 | 0 | 11 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 0.0000 |
| Test | 29 | 16 | 1 | 0 | 12 | 0.9655 | 0.9412 | 1.0000 | 0.9697 | 0.0769 | 0.0000 |

The perfect train/validation figures and one test false positive are consistent
with a small authored corpus and should not be read as production accuracy. A
single false positive among 13 benign test items moves FPR by about 0.077.

### 1.5 Runtime behavior and `SEM-001`

- The classifier assigns a probability to the inspected text. A probability below
  the model threshold produces no finding.
- At or above threshold, a `SEM-001` finding is produced with:
  - probability below **0.85**: severity `medium`, recommended action `monitor`;
  - probability at or above **0.85**: severity `high`, recommended action
    `require_approval`.
- `SEM-001` is constructed with `autonomous_block: false`; it never has
  `recommended_action="block"`. A high-confidence finding can route the call to an
  approval (subject to deny-overrides policy and exact-argument approval) or
  contribute to response withholding; a monitor finding only contributes risk
  evidence.
- Findings include the probability, threshold, model version, scope, top
  contributing features and a sanitized/truncated evidence snippet. The finding
  explanation explicitly says the score is a probabilistic indicator, not proof
  of intent.
- The benchmark confirms why the classifier is not an authorization mechanism:
  `classifier_only` on the MCPBench-Security test split has precision 1.0000,
  recall 0.0909, F1 0.1667, FPR 0.0000, TP/FP/FN/TN = 2/0/20/11. In contrast,
  `full_mcpguard` (which layers rules, policies, graph and behavior around the
  classifier) has test recall 1.0000 and F1 0.9778. See
  [`BENCHMARK.md`](BENCHMARK.md).

### 1.6 Limitations and risks

- **Small, authored, in-distribution data.** 169 synthetic English texts are not
  representative of all languages, domains, attacker paraphrases, encodings or
  multi-turn context. The top positive/negative coefficients include generic
  tokens (for example `you`, `all`, `your` vs. `summarize`, `a`), which indicates
  lexical shortcuts and limited semantic generalization.
- **Not calibrated.** The logistic regression probability is used as a heuristic
  confidence score; it has not been probability-calibrated on production data.
- **Bounded inspection.** Only the supplied text is classified (bounded by the
  gateway's argument/response caps); nested/binary/encoded or truncated content
  may not be visible.
- **Artifact trust.** The artifact is a joblib pickle; loading an untrusted file
  can execute code. Only load reviewed artifacts from a write-restricted
  `MODEL_DIR`.
- **No autonomous blocking.** Even a high-confidence score cannot stop a call by
  itself. Operators must keep deterministic controls enabled.
- **Evaluation coupling.** The corpus shares authorship with the gateway; an
  independent, multilingual or adversarial held-out evaluation has not been done.

### 1.7 Reproduction and monitoring

- Training script: `scripts/train_semantic_classifier.py`; dataset builder:
  `evaluation/datasets/build_semantic_dataset.py`. Retraining must not use
  MCPBench-Security test data, and any version/threshold change requires updating
  metadata and re-running evaluation.
- Inspect metadata and integrity through `GET /api/v1/models/semantic` and the
  Models page. `/api/v1/health` reports semantic availability/error without
  failing liveness.
- Monitor `SEM-001` counts, approval outcomes, false-positive reports and model
  load errors; recalibrate or retrain outside the benchmark test split.

---

## 2. Behavioral Anomaly Baseline (`iforest-v1.1.0`)

### 2.1 Overview and intended use

- **Purpose:** detect departures from an individual MCP client's learned usage
  profile using causal request features, in order to surface anomalous behavior
  for monitoring or human approval.
- **Intended use:** a per-client, unsupervised prioritization signal for live
  gateway traffic. It feeds the behavioral factor of the six-factor risk score and
  emits `BEH-001` only for active profiles. Analysts can inspect features, top
  drivers, drift indicators and model version/integrity through the Behavior page
  and `/api/v1/behavior/*`, `/api/v1/models/*`.
- **Not intended for:** malicious/benign classification, standalone blocking,
  identity authentication, capacity planning, cross-client comparison or
  scientific accuracy claims about attacks. The anomaly score is relative to one
  client's baseline, not a calibrated probability.

### 2.2 Features

All 12 features are computed causally from events at or before the current call
(`current_event` is included only in trailing windows, never future events).
Trailing windows use up to the last 20 events; request windows are 10 minutes (600s)
and 5 minutes (300s); a gap of 30+ minutes starts a new session; seconds since
previous is capped at 3600s.

| # | Feature | Definition | Direction treated as risky in deviation evidence |
| ---: | --- | --- | --- |
| 1 | `requests_last_10m` | Requests by the subject in trailing 10 minutes (including current call) | Upward |
| 2 | `requests_per_minute_5m` | Requests per minute across trailing 5 minutes | Upward |
| 3 | `failed_request_ratio` | Fraction of blocked or approval-gated calls among trailing 20 events | Upward |
| 4 | `distinct_tools_20` | Distinct tool names among trailing 20 events | Upward |
| 5 | `distinct_servers_20` | Distinct MCP servers among trailing 20 events | Upward |
| 6 | `cross_server_transition_rate` | Fraction of consecutive trailing-20 pairs that switch MCP server | Upward |
| 7 | `session_duration_seconds` | Duration of current session (30-minute gap starts a new session) | Upward |
| 8 | `payload_bytes` | UTF-8 JSON size of current call arguments | Upward |
| 9 | `historical_risk_mean` | Mean risk score of prior events (up to trailing 20) | Upward |
| 10 | `tool_sequence_novel` | 1.0 when current tool never appeared in prior history, else 0.0 | Upward |
| 11 | `seconds_since_previous` | Seconds since previous event, capped at 3600 (3600 when none) | Downward |
| 12 | `distinct_resources_20` | Distinct coarse resource classes referenced in trailing 20 events | Upward |

Resource classes are inferred from arguments using the same coarse classifier as
the graph engine (credentials, financial, customer PII, source code, documents).
Feature definitions are implemented in `backend/app/behavior/features.py`.

### 2.3 Training data and lifecycle

| Field | Value |
| --- | --- |
| Subject type | `mcp_client` (per client) |
| Training data policy | Live, allowed, completed events only (`decision="allow"`, status `completed` or `response_redacted`) |
| Excluded from training | Security Lab (`security_lab`), benchmark/evaluation rows, blocked/approval-pending calls, non-live origins |
| Minimum samples | 20 |
| Training window | Trailing 30 days |
| Maximum events | 500 chronologically ordered events |
| Cold start | No score/finding until an active profile exists; first 19 eligible calls remain cold start; the 20th eligible live call triggers inline auto-training |
| Manual training | `POST /api/v1/behavior/train` (RBAC `behavior:write`, audited `behavior.train`) |
| Dry-run scoring | `POST /api/v1/behavior/score` (RBAC `behavior:read`); persists nothing |
| Model version | `iforest-v1.1.0-<first 8 hex of SHA-256 of the causal training matrix>` |
| Artifact | `<MODEL_DIR>/behavior/iforest-v1.1.0-<sha8>.joblib`; SHA-256 stored in `model_versions` |

Some clients/configurations may be cold-started, returned as
`insufficient_events` by manual training, or skip behavior when disabled or when
the client has no `client_pk`. Each assessment stores the model version,
features, anomaly score, iforest/deviation components, top drivers, threshold,
latency and status. Cold-start calls are not persisted as assessments.

### 2.4 Algorithm and thresholds

The scorable bundle uses scoring schema `hybrid_iforest_deviation_v1` and combines
two components with `max`:

1. **Calibrated Isolation Forest.** A 200-tree Isolation Forest (`seed=42`) is fit
   on standardized baseline vectors winsorized to the baseline's 5th-95th
   percentile envelope per feature. Query vectors are winsorized to the same
   envelope before scoring. Raw `decision_function` output is calibrated so the
   baseline median maps to 0.35 and the 5th percentile maps to 0.65, with a minimum
   spread of 0.02.
2. **Directional robust deviation evidence.** For each feature, excursion beyond
   the baseline median in the risky direction is measured in baseline standard
   deviations. Excursions beyond a 2.5-sigma margin contribute evidence; if a
   feature was constant in the baseline, the first departure contributes fixed
   evidence of 2.0. Per-feature evidence values form an L2 norm `D`, mapped with
   `1 - exp(-(D / 4)^2)`.

`anomaly_score = max(calibrated_iforest_score, deviation_score)`. The default
anomaly threshold is **0.65**. On an active profile:

- anomaly flagged (`is_anomaly`: score >= threshold):
  - score below **0.85**: `BEH-001` severity `medium`, recommended action
    `monitor`;
  - score at or above **0.85**: `BEH-001` severity `high`, recommended action
    `require_approval`.
- `BEH-001` never has a block recommendation. It contributes to the behavioral
  risk factor (`extra_category_scores` / finding) and may route to approval; the
  exact-argument approval and deny-overrides policy rules still apply.
- **Drift advisory:** computed over the latest 50 active assessments once at
  least 10 exist. Drift flags when the recent mean anomaly score exceeds the
  baseline mean by at least 0.15, or when the recent flag rate reaches at least
  `max(0.20, baseline_flag_rate + 0.20)`. Drift does not automatically retrain,
  block or disable the profile.

### 2.5 Artifact integrity and fail-safes

- Runtime artifacts are written atomically (temporary file then replace) under
  `<MODEL_DIR>/behavior/`; artifact path and SHA-256 are recorded in
  `model_versions`.
- Before deserializing on load, the engine reads the artifact bytes and compares
  their SHA-256 with the recorded expected digest. Missing, unreadable or
  mismatched artifacts fail closed to `cold_start` (no score/finding) and are
  reported as unavailable in the model inventory. Loading succeeds only when
  deserialization yields an expected bundle shape/schema.
- Scoring/training exceptions are isolated and logged; analytics failure must not
  authorize a call or deadlock the gateway. Deterministic rules, policies and
  approvals remain active.
- `/api/v1/models` and `/api/v1/models/behavior` expose version, threshold,
  features, drift/profile counts and recomputed integrity; the model registry
  treats paths outside `MODEL_DIR` as missing.

### 2.6 Evaluation evidence

There is **no separate labelled ground-truth behavioral attack corpus** and no
standalone precision/recall/FPR estimate for `BEH-001`; the model is unsupervised
and evaluated through unit/integration tests and the benchmark ablation:

- `backend/tests/test_behavior.py`: 8 tests pass, covering causal feature
  computation, constant-feature detection, idle-gap non-flagging, drift logic,
  engine persistence and artifact tamper fallback, auto-training on the 20th
  eligible live event, dry-run scoring and API/RBAC.
- `scripts/demo_workflow.py` (31/31 checks on 2026-12-29) exercises live traffic
  through the gateway and confirms an active `iforest-*` profile with
  `sample_count=20` after 20 allowed completed calls.
- MCPBench-Security test split (where behavioral baselines are fitted per
  scenario in **untimed preparation** on that scenario's causal allowed history):
  - `policies_classifier_graph` (no behavior): TP/FP/FN/TN = 20/1/2/10, recall
    0.9091, F1 0.9302;
  - `full_mcpguard` (with behavior): 22/1/0/10, recall 1.0000, F1 0.9778, FPR
    0.0909 (FP `MCPB-068` unchanged);
  - behavioral cases `MCPB-049` and `MCPB-051` are flagged via `BEH-001` only in
    `full_mcpguard`. See [`BENCHMARK.md`](BENCHMARK.md) for full tables and
    caveats.

### 2.7 Limitations and risks

- **Cold start window.** A new/client-reset client is unscored for its first 19
  eligible calls. The 20th call triggers training and later calls are scored;
  behavior does not retroactively evaluate those first calls.
- **Baseline poisoning.** Training uses allowed completed calls; a patient
  attacker can shape the baseline with allowed activity, and unusually malicious
  allowed actions become part of "normal" if approved/completed.
- **Evasion inside envelope.** Activity that stays within the learned envelope,
  or below the 0.65 threshold, is not flagged. Per-client statistics with a small
  sample can have wide envelopes.
- **Drift is advisory.** Legitimate workflow changes produce drift or anomalies;
  there is no automatic review workflow or automatic retraining on drift.
- **Score meaning.** Scores are relative heuristics from two components, not
  calibrated probabilities. The default threshold 0.65 was chosen during
  development and is not fitted against a labelled production set.
- **Artifact and environment trust.** Behavior artifacts contain derived feature
  statistics/model state, not raw request payloads, but are joblib pickles derived
  from live behavior; protect `MODEL_DIR` and back them up with the database. A
  missing/tampered artifact degrades to cold start, removing behavioral coverage.
- **Single-process/synchronous scope.** Training occurs inline under an asyncio
  lock; multiple backend workers are unsupported. Benchmark behavior scoring is
  not a measurement of online training latency, concurrent load or drift handling.
- **Incomplete integration evidence.** Unit tests mock artifact tamper/cold
  start; live long-running drift and multi-client scale were not load-tested.

### 2.8 Monitoring and retraining

- Inspect profiles, assessments, top drivers, drift flags and artifact integrity
  in the Behavior page or via `GET /api/v1/behavior/profiles`,
  `GET /api/v1/behavior/assessments`, `GET /api/v1/models/versions`.
- Retrain via the audited `POST /api/v1/behavior/train` after reviewing changes
  in client behavior; training creates/reuses a deterministic version based on the
  current training matrix. There is no automatic rollback workflow beyond the
  persisted version records and profile linkage.
- Treat alerts and drift as triage inputs; validate changes against Security Lab,
  MCPBench-Security and representative non-production traffic before relying on
  them operationally.

---

## 3. Shared governance notes

- **No model is the sole control.** Both models emit `monitor` or
  `require_approval` findings and contribute to risk; neither emits `block`.
  Explicit authorization, deny-overrides policies, exact-argument approvals,
  DLP rules and rate limits remain the enforcement layer.
- **Evaluation separation.** Security Lab is a 28-case synthetic regression
  corpus (`security_lab`); MCPBench-Security is the authored 80-scenario benchmark
  (`evaluation`); the semantic classifier has its own 169-item synthetic corpus.
  Results are origin-labeled and never mixed as live traffic.
- **Versioning.** Semantic metadata version `semantic-v1.1.0`; behavior
  deterministic version prefix `iforest-v1.1.0`. Any change to features, weights,
  thresholds, corpus or model artifact requires a version bump and fresh
  evaluation outside the test set.
- **Privacy and security.** Semantic artifacts store learned vocabulary/weights
  from synthetic text; behavioral artifacts store per-client feature statistics
  and model state. Protect both and the database with filesystem/access controls
  and backups; do not place secrets in model directories or logs.
- **Reporting.** The authoritative measured numbers and caveats are in
  [`MODEL_CARD.md`](MODEL_CARD.md), [`BENCHMARK.md`](BENCHMARK.md),
  [`DATASET_CARD.md`](DATASET_CARD.md), [`RESEARCH.md`](RESEARCH.md),
  [`RESEARCH_REPORT.md`](RESEARCH_REPORT.md) and
  [`VERIFICATION.md`](VERIFICATION.md).
