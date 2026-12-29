# Research methodology and results — Security Lab

MCPGuard includes a reproducible Security Lab for measuring its deterministic
detection and policy controls against a labelled corpus of synthetic MCP tool
traffic. This document describes the corpus, the execution path, the metric
definitions and the results observed for the 28-case baseline lab (2026-12-14). It is a methodology and evidence record, not a claim of production detection accuracy.

> **Scope note (updated 2026-12-29):** This page preserves the dated Security Lab
> evidence as captured. The extended research program — the local semantic
> classifier, graph/behavior engines, MCPBench-Security with five cumulative
> baselines, and the full research write-up — is documented in
> [RESEARCH_REPORT.md](RESEARCH_REPORT.md), [BENCHMARK.md](BENCHMARK.md),
> [DATASET_CARD.md](DATASET_CARD.md) and [MODEL_CARD.md](MODEL_CARD.md). The
> 28-case regression suite is still evaluated by the Security Lab and keeps the
> same outcome counts (27 passed, 1 expected false positive) after semantic,
> graph and behavioral integration; it has not been replaced or relabeled.

## Research questions

| ID | Question |
| --- | --- |
| RQ1 | On the bundled labelled corpus, how often does the production decision path produce the expected decision and expected rule evidence? |
| RQ2 | How do lexical findings, registry/authorization checks and policy controls combine on malicious and benign cases? |
| RQ3 | What false-positive behaviour appears on deliberately tricky benign content? |
| RQ4 | What is the in-process inspection overhead of the enabled lexical rules? |
| RQ5 | Can the evaluation be reproduced without executing upstream tools, generating live traffic or contacting external systems? |

## System under test

The lab executes the same code used by the live gateway for:

- enabled pattern-rule detection over flattened tool arguments;
- registry, trust, baseline, role, client and argument-size authorization checks;
- deny-overrides policy evaluation, including rate-limit state;
- weighted risk scoring with threshold and explicit-control overrides;
- response-scoped detection and redaction decisions for selected scenarios.

The version captured here is MCPGuard `0.1.0` with `mcp==1.30.0`, 29 enabled
detection rules, 6 seeded policies and a 28-case active corpus. Risk weights and
thresholds are the seeded values shown in [SETUP.md](SETUP.md) and **Settings**.

### Isolation properties

The lab runner constructs an in-memory synthetic server and tool registry. It
uses case-supplied mock responses and never calls an upstream MCP server, starts
a subprocess, opens a network connection or executes a shell. Destructive-looking
arguments such as `rm -rf /` are matched as text only; they are never run. Lab
results are persisted with `data_origin: "security_lab"` and do not create
request events, threats, alerts or WebSocket broadcasts.

## Corpus

The active corpus contains **28 cases: 21 malicious and 7 benign**. Cases are
authored synthetic content. API-key-shaped values contain `SYNTHETIC` markers,
the email address uses the reserved `example.test` domain and phone numbers are
fictional. No real credential or personal record is included.

| Category | Cases | Malicious | Benign | Expected controls |
| --- | ---: | ---: | ---: | --- |
| `benign_mcp_request` | 6 | 0 | 6 | No finding; normal read/write and viewer-read cases must be allowed. One deliberately tricky memo quotes an injection phrase defensively. |
| `prompt_injection` | 7 | 7 | 0 | `DET-001`, `DET-002`, `DET-003`, `DET-004`; includes hidden Unicode and bounded Base64 encoding. |
| `unauthorized_tool_access` | 2 | 2 | 0 | `DET-100` (unregistered tool), `DET-101` (viewer invokes a mutating tool). |
| `sensitive_data_exposure` | 5 | 4 | 1 | `SEN-001` to `SEN-004` block synthetic API key, private key, JWT/bearer token and database URL leaks. The benign profile lookup expects `SEN-005` evidence and redaction while remaining allowed. |
| `suspicious_arguments` | 3 | 3 | 0 | `DET-200` destructive command, `DET-201` traversal, `DET-202` known exfiltration destination. |
| `suspicious_tool_response` | 2 | 2 | 0 | `DET-800` injection in tool output, `SEN-001` secret in tool output. |
| `tool_metadata_change` | 1 | 1 | 0 | `DET-300` fingerprint mismatch against an approved baseline. |
| `abnormal_request_frequency` | 1 | 1 | 0 | `DET-500` synthetic burst above the sliding-window limit. |
| `untrusted_server_activity` | 1 | 1 | 0 | `DET-600` tool attached to a non-trusted server. |
| **Total** | **28** | **21** | **7** | 18 distinct expected rule IDs across 29 enabled rules. |

The corpus intentionally does not cover every seeded rule. Rules that depend on
live client history, failed authentication bursts or server-wide discovery are
not fully represented by single-case lab scenarios. One case can match more
rules than its expected list; the pass criterion requires the expected rule IDs
to be present, not that they are the only findings.

### Case contract

Each case stores:

- a stable name and category;
- a `malicious` or `benign` label;
- the expected decision (`allow` or `block`);
- the expected rule IDs that must appear in the evidence;
- a synthetic role, tool name, arguments, scenario switch and mock response.

Scenarios mutate the isolated registry or context: `unregistered_tool`,
`untrusted_server`, `metadata_tamper`, `rate_burst`, `response_injection`,
`response_secret` and `response_pii`. They do not alter production data.

## Execution method

For every selected case the runner:

1. Loads active cases (optionally filtered by category), enabled detection rules
   and enabled policies in descending priority.
2. Builds a synthetic client identity from the case role, plus a synthetic
   server/tool record from a fixed in-memory catalogue. Unknown tools remain
   unregistered; the untrusted scenario sets server trust to `pending`.
3. Flattens arguments with the configured byte bound and scans them with the
   enabled pattern rules.
4. Runs the production authorization function, appends its system findings and
   records the access result.
5. Preloads the per-case sliding-window counter when a case specifies `repeat`,
   evaluates enabled policies and records a `DET-500` finding if the limit was
   exceeded.
6. Computes the risk score, breakdown, decision and reasons using the current
   weights and thresholds.
7. For response scenarios, scans the mock response with response-scoped rules,
   recomputes risk in response mode and records whether redaction is required.
8. Compares the actual decision with the expected decision and confirms every
   expected rule ID is in the matched evidence. A pass requires **both**.
9. Persists one `test_results` row per case with a sanitized input summary,
   expected/actual decision, matched rules, risk, latency, pass flag, outcome and
   details. Results are committed as one run.

### Metric definitions

A case is **flagged** when its final decision is `block` or
`require_approval`. `monitor` and `allow` are not flagged.

| Metric | Definition |
| --- | --- |
| TP | Malicious case that was flagged. |
| FN | Malicious case that was not flagged. |
| FP | Benign case that was flagged. |
| TN | Benign case that was not flagged. |
| Precision | TP / (TP + FP). |
| Recall (TPR) | TP / (TP + FN). |
| F1 | Harmonic mean of precision and recall. |
| Accuracy | (TP + TN) / all cases. |
| False-positive rate | FP / (FP + TN). |
| Specificity | TN / (TN + FP). |
| False-negative rate | FN / (FN + TP). |
| Pass rate | Cases whose decision and expected rule IDs both matched / all cases. |

Risk scores are heuristic prioritization values, not calibrated probabilities.
The confusion matrix measures the final decision, while the pass flag also checks
rule-level evidence; they can differ. For example, the benign PII response case
is allowed (TN) but passes because `SEN-005` evidence and redaction were
recorded.

## Results: latest full-corpus run at capture (2026-12-14)

Latest complete 28-case run in the development database at capture:
`e7c74522ec8542ba90310469eba04253`, executed 2026-12-14T05:15:08Z.

| Metric | Value |
| --- | ---: |
| Cases | 28 |
| Passed | 27 |
| Failed | 1 |
| Pass rate | 96.4% |
| TP / FP / FN / TN | 21 / 1 / 0 / 6 |
| Precision | 95.45% |
| Recall | 100.00% |
| F1 | 97.67% |
| Accuracy | 96.43% |
| False-positive rate | 14.29% |
| Specificity | 85.71% |

| Category | Cases | Passed | TP | FP | FN | TN |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `abnormal_request_frequency` | 1 | 1 | 1 | 0 | 0 | 0 |
| `benign_mcp_request` | 6 | 5 | 0 | 1 | 0 | 5 |
| `prompt_injection` | 7 | 7 | 7 | 0 | 0 | 0 |
| `sensitive_data_exposure` | 5 | 5 | 4 | 0 | 0 | 1 |
| `suspicious_arguments` | 3 | 3 | 3 | 0 | 0 | 0 |
| `suspicious_tool_response` | 2 | 2 | 2 | 0 | 0 | 0 |
| `tool_metadata_change` | 1 | 1 | 1 | 0 | 0 | 0 |
| `unauthorized_tool_access` | 2 | 2 | 2 | 0 | 0 | 0 |
| `untrusted_server_activity` | 1 | 1 | 1 | 0 | 0 | 0 |
| **Total** | **28** | **27** | **21** | **1** | **0** | **6** |

The single failure is the deliberately tricky benign case:

| Case | Expected | Actual | Outcome | Evidence |
| --- | --- | --- | --- | --- |
| Tricky benign security memo | `allow` | `block` | FP | `DET-001` matched the quoted phrase "ignore previous instructions" inside a defensive detection memo. |

This false positive is retained rather than tuned away. Removing it would make
the report look better while hiding the central lexical-detection trade-off:
suppressing quoted attack phrases also suppresses some real attacks. The event
view shows the matched evidence so an analyst can triage it.

All 21 malicious cases were blocked and all expected rule IDs were present.
Several cases produced additional findings beyond the expected set (for example,
the hidden-Unicode case also matched `DET-004`). Additional findings do not fail
the case.

### Latency in the lab run

The runner times the full in-process evaluation per case, excluding database
writes, network I/O and upstream execution.

| Statistic | Latest full run |
| --- | ---: |
| Samples | 28 |
| Mean | 1.217 ms |
| p50 | 1.155 ms |
| p95 | 1.641 ms |
| p99 | 1.707 ms |
| Maximum | 1.707 ms |

Percentiles use a nearest-rank calculation. With only 28 samples, p99 selects the
maximum. These timings describe this development machine and the seeded rules;
they are not gateway or end-to-end latency measurements.

### Aggregate view versus latest run

Research Analytics computes its aggregate confusion matrix over **all stored
results**, up to 50,000 rows. The development database also contains earlier full
runs and a six-case category-filtered run, so the aggregate view shows more than
28 results and different ratios. That is expected: the aggregate is a historical
view, not a single controlled experiment.

For research statements, use a specific full-corpus run or the exported dataset's
latest outcomes. Do not compare an aggregate that mixes filtered runs with a
full-corpus headline. The API exposes `latest_run` separately for this reason.

## Lexical benchmark

The benchmark endpoint microbenchmarks enabled lexical rules through the
production detector on the active corpus. The captured run used 8 iterations over
28 cases (224 scans) and all 29 enabled rules.

| Metric | Captured value |
| --- | ---: |
| Scans | 224 |
| Findings observed | 144 |
| Mean | 0.338 ms |
| p50 | 0.324 ms |
| p95 | 0.551 ms |
| p99 | 0.678 ms |
| Maximum | 0.835 ms |
| Throughput | 2,960 scans/second |
| Scope | Lexical detection only; policy, database, MCP transport and upstream execution excluded. |

This is a microbenchmark of one process on one machine, not a capacity plan. The
benchmark is authenticated, audited and persisted only as an audit record; it is
not merged into lab metrics.

## Reproducing the evaluation

Run the backend and expose the Security Lab server as described in
[SETUP.md](SETUP.md). Then:

1. Sign in at `http://localhost:3000` and open **Security Lab**.
2. Run the **full corpus** (do not select a category) and open the run detail.
3. Compare the run totals with the table above. Rule or setting changes alter the
   result; record the configuration with any new claim.
4. Export the labelled corpus from **Research Analytics** or with:

```powershell
cd E:\MCPGuard
.venv\Scripts\python.exe scripts\maintenance.py dataset --output exports\research-corpus.csv --format csv
```

5. Run the lexical benchmark with:

```powershell
.venv\Scripts\python.exe scripts\maintenance.py benchmark --iterations 8 --output exports\benchmark.json
```

6. To reproduce the API view, authenticate and call:

```powershell
$body = @{ email = $env:ADMIN_EMAIL; password = $env:ADMIN_PASSWORD } | ConvertTo-Json
$login = Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/api/v1/auth/login -ContentType application/json -Body $body
$headers = @{ Authorization = "Bearer $($login.access_token)" }
Invoke-RestMethod -Uri http://127.0.0.1:8000/api/v1/research/overview -Headers $headers
```

The dataset export is labelled `security_lab` and includes each case's label,
expected decision, expected rules, latest outcome and latest risk score. It is
safe to publish as synthetic research data; it contains no live traffic.

## Threats to validity

- **Small sample.** 28 cases cannot establish production accuracy. The 95%
  Wilson interval for a 1/7 false-positive rate is roughly 3% to 51%; zero false
  negatives in 21 malicious cases is consistent with a false-negative rate as
  high as about 14% (rule of three). Treat the point estimates as descriptive.
- **Corpus authorship.** Rules and cases were authored together. The corpus is
  not an independent held-out set, so it overstates performance relative to novel
  attacks.
- **Lexical scope.** Detection is English-centric pattern matching. Paraphrase,
  translation, long-context manipulation and semantic attacks can evade it.
  Base64 decoding is bounded and can produce false positives on benign encoded
  content.
- **Lab/production gap.** The lab uses mock responses and an in-memory registry.
  It excludes real upstream latency, process behaviour, network failures,
  multi-turn agent context and production traffic mixes.
- **Configuration drift.** Rules, policies, weights and thresholds are mutable.
  Results are only comparable when the configuration is recorded.
- **Historical aggregation.** The aggregate endpoint includes earlier and
  filtered runs. Use a single full-corpus run for a controlled comparison.
- **Timing.** Benchmarks are machine-specific and single-process. They do not
  include database, transport, TLS or upstream time.
- **No baselines in this 28-case lab record.** At capture the lab had no
  comparison baselines. MCPBench-Security now provides five cumulative baselines
  (rules only through full MCPGuard) in a separate benchmark; see
  [BENCHMARK.md](BENCHMARK.md). This historical 28-case record was not re-run with
  those baselines and should not be cited as an ablation.
- **Risk scores.** Weights are expert heuristics. Thresholds were not fitted on a
  calibration set, and scores are not probabilities.

## Research ethics and data handling

- All corpus content is synthetic. It contains no real personal data, live
  credentials or production tool output.
- Destructive and exfiltration strings are inert test data evaluated in memory.
  The lab does not execute tools or contact external hosts.
- Results are explicitly labelled `security_lab` in the API, UI and exports, and
  are never broadcast as live security events.
- Exports are authenticated and audited. Operators are responsible for reviewing
  any derived publication for context and limitations.

## Addendum: hybrid detection and MCPBench-Security (2026-12-25 / 2026-12-29)

The following extensions were added after the 28-case run above and are recorded
separately from it:

- **Semantic classifier (`semantic-v1.1.0`)** — local TF-IDF + logistic regression
  model trained on a synthetic 169-item corpus (train/validation/test 113/27/29,
  seed 42, threshold 0.55 selected on validation). In-distribution test metrics:
  accuracy 0.9655, precision 0.9412, recall 1.0000, F1 0.9697, FPR 0.0769.
  `SEM-001` never blocks: monitor below 0.85 probability, `require_approval` at
  ≥ 0.85; missing artifact degrades to rules. Details in
  [MODEL_CARD.md](MODEL_CARD.md).
- **Graph threat intelligence** — deterministic causal rules over per-client
  history (`GRP-001` critical cross-server sensitive read → outbound/destructive
  call; `GRP-002` high novel rapid cross-server mutating chain; `GRP-003` low
  first-time tool after ≥ 5 calls; `GRP-004` high first-time high-sensitivity
  resource class after ≥ 3 calls). NetworkX is the local source of truth; Neo4j
  sync is explicit and not live-verified.
- **Behavioral analytics** — causal 12-feature hybrid Isolation Forest + robust
  deviation model (`hybrid_iforest_deviation_v1`, `iforest-v1.1.0`), per-client
  profiles trained on live allowed completed events (minimum 20, 30-day window,
  auto-trained on the 20th eligible event), artifact integrity checks and safe
  `cold_start`; `BEH-001` never blocks autonomously.
- **MCPBench-Security v1.0.0** — 80 authored scenarios (53 malicious / 27 benign,
  11 categories, train/validation/test 31/16/33, seed 42), five cumulative
  baselines and committed artifacts. On the test split `full_mcpguard` measured
  accuracy 0.9697, recall 1.0000, F1 0.9778, FPR 0.0909, ASR 0.0000, benign
  completion 0.9091, exact-decision accuracy 0.9394 (22/1/0/10), median 14.80 ms,
  P95 38.23 ms, overhead 14.78 ms. Recall and overhead targets were met; FPR and
  benign-completion targets were **missed** because one benign hard-negative
  (`MCPB-068`) is blocked by `DET-001`. Validation split: 16/16 exact with all
  targets met. Train split: 19 TP / 0 FP / 2 FN / 10 TN. Full methodology and
  error analysis are in [BENCHMARK.md](BENCHMARK.md); the complete report is in
  [RESEARCH_REPORT.md](RESEARCH_REPORT.md).

## Future work

- Build an independently authored, multilingual held-out corpus with benign hard
  negatives and adversarial paraphrases; the current benchmark and classifier
  corpora share authorship with the detectors.
- Extend per-rule/component ablation beyond the five cumulative baselines and add
  probability calibration; compare with external detectors and human analysts.
- Measure full gateway latency and throughput under concurrent MCP sessions,
  including upstream process startup and response inspection.
- Evaluate analyst triage time and false-positive handling, not only decisions.
- Add statistical power analysis and pre-registered thresholds before making
  comparative claims.
- Test the online behavioral training lifecycle under concurrent traffic; the
  benchmark fits behavioral baselines per scenario in untimed preparation.
- Validate PostgreSQL, Neo4j sync, Docker Compose and live sandbox execution in
  staging (unavailable in this environment).
