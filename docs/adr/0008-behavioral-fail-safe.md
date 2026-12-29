# 0008. Per-client hybrid Isolation Forest with cold-start and integrity fail-safes

- Status: Accepted
- Date: 2026-12-29
- Deciders: MCPGuard maintainers

## Context

Rules, policies and graph checks operate on explicit indicators or short
sequences. They can miss a compromised or misbehaving client whose individual
calls are permitted but whose rate, diversity, payload or cross-server behavior
departs from its own baseline. A per-client anomaly model fits this problem, but
a generic Isolation Forest on small baselines produced two failure modes during
development: monotonic features such as session duration dominated splits, and
features that were constant in training (for example always one server) were
invisible to the forest. The model also must never block autonomously, must
survive missing/tampered artifacts, and must not train on synthetic lab or
benchmark rows.

## Decision

- Define 12 causal features in `behavior/features.py`, computed at time `t` from
  the current call and prior events only (no future leakage). Features cover
  request rate, failed ratio, tool/server/resource diversity, cross-server
  transition rate, session duration (30-minute gap starts a new session), payload
  bytes, historical risk mean, tool novelty, time since previous call and
  distinct resource classes.
- Train one baseline per live MCP client using **only live, allowed, completed**
  events (`completed` or `response_redacted`), in a 30-day window, up to 500
  events, minimum 20 events. Cold-start clients are never scored. The 20th
  eligible event triggers inline training. Training is also exposed through the
  audited RBAC-protected `POST /api/v1/behavior/train` endpoint; dry-run
  `POST /api/v1/behavior/score` does not persist.
- Use scoring schema `hybrid_iforest_deviation_v1`, model version prefix
  `iforest-v1.1.0`, deterministic version
  `iforest-v1.1.0-<sha8 of training matrix>`:
  - fit a 200-tree Isolation Forest (`seed=42`) on standardized baseline vectors
    winsorized to the baseline 5th-95th percentile envelope per feature;
  - score query vectors inside the same envelope and calibrate raw decisions so
    baseline median maps to 0.35 and baseline p05 maps to 0.65 (minimum spread
    0.02);
  - compute directional robust-deviation evidence: upward excursions for activity,
    diversity, payload, novelty and failure features; downward excursion for
    `seconds_since_previous`, beyond a 2.5 baseline-standard-deviation margin; a
    first departure from a constant feature contributes fixed evidence 2.0; combine
    per-feature evidence into an L2 norm and map with
    `1 - exp(-(D/4)^2)`;
  - `anomaly_score = max(calibrated_iforest, deviation_score)`; anomaly flag at
    default threshold 0.65; retain per-feature stats/top drivers for explanation.
- Fail safe:
  - emit `BEH-001` only for scored active profiles: medium/monitor below 0.85
    score, high/require_approval at or above 0.85; **never block autonomously**;
  - persist artifacts under `<MODEL_DIR>/behavior/` and record SHA-256 in
    `model_versions`; on load verify the digest before deserializing. Missing,
    unreadable or tampered artifacts yield `cold_start` (no score/finding) rather
    than trusting the artifact or failing the request;
  - isolate scoring/training exceptions so analytics failures are logged and
    never authorize or deadlock the gateway;
  - compute drift advisory stats over the last 50 assessments once at least 10
    exist: flag mean delta >= 0.15 or flag rate >= max(0.20, baseline + 0.20).
    Drift does not automatically retrain or block; operators review it.
- Keep model artifacts git-ignored and treat `MODEL_DIR` as a security-sensitive
  writable directory for the backend account. Expose inventory/integrity through
  `/api/v1/models`.

## Consequences

- A new or reset client has no behavioral protection until it completes at least
  20 allowed live requests; an attacker can also poison the baseline with allowed
  calls during that period.
- Baseline statistics and scores are relative to each client, not calibrated
  maliciousness probabilities. Legitimate changes in usage can flag or trigger
  drift review; an attacker who stays inside the learned envelope can evade.
- Per-client artifacts grow with the number of clients and must be backed up
  consistently with the database; loss degrades safely to cold start.
- The model requires an environment with numpy/scikit-learn/joblib (installed in
  the backend runtime); the semantic classifier and deterministic controls remain
  independent if behavior is disabled or fails.
- Benchmark fitting is performed per scenario in untimed preparation; the
  benchmark measures scoring behavior, while tests and the demo cover online
  auto-training, drift and integrity fallback.

## Alternatives considered

- **Pure Isolation Forest.** Rejected after development observations: zero-variance
  features were invisible and monotonic session duration dominated splits. The
  deviation component and winsorized envelope address both.
- **Supervised malicious/benign classifier.** Rejected: no labelled per-client
  production baselines exist, and it would be harder to explain or update safely.
- **Global baseline shared by all clients.** Rejected: clients legitimately have
  different tool sets, rates and data access patterns.
- **Auto-block or auto-retrain on drift.** Rejected: drift can reflect benign
  workflow changes; blocking would give a probabilistic model enforcement power
  and auto-retraining could amplify poisoning.

## Evidence

- `backend/app/behavior/features.py`, `model.py`, `engine.py`.
- `backend/tests/test_behavior.py` (8 tests: causal features, constant-feature
  detection, idle-gap non-flagging, drift, persistence/tamper, auto-training on
  the 20th eligible live event, dry-run score, API/RBAC).
- `scripts/demo_workflow.py` (active profile `iforest-*` after 20 allowed calls).
- Benchmark test split: `MCPB-049` and `MCPB-051` are flagged through `BEH-001`
  only by `full_mcpguard`; `full_mcpguard` vs `policies_classifier_graph` is
  TP 22 vs 20 with the same FP 1/TN 10.
- [`../MODEL_CARD.md`](../MODEL_CARD.md) for features, thresholds and limits.
