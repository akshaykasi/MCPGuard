# 0006. Explainable six-factor risk scoring with explicit overrides

- Status: Accepted
- Date: 2026-12-29
- Deciders: MCPGuard maintainers

## Context

Analysts need to prioritize live MCP calls by risk and understand why a call was
allowed, routed to approval or blocked. A single opaque score or a pure
machine-learning classifier would be hard to audit and could let a low number
override an explicit denial. The project specification defined six factor
categories, experimental weights and severity bands, plus the requirement that
policy violations take precedence over numerical scores.

## Decision

- Compute an integer 0-100 score from six categories with these default weights:
  `prompt_injection` 25%, `behavioral` 20%, `graph` 25%, `tool_sensitivity` 10%,
  `data_sensitivity` 10%, `tool_integrity` 10%. Operator settings may change
  weights; `normalize_weights` ignores unknown/legacy keys, falls back for missing
  factors and renormalizes to sum to 1.0.
- Map each finding category to one factor. For each factor, convert findings via
  `severity_weight * confidence`, keep the largest contribution and add 15% of
  each additional contribution with diminishing returns, capped at 1.0. Numeric
  engine signals (`extra_category_scores`) contribute a bounded 0-1 value with
  `max` semantics. The breakdown records each factor's raw score, weight, weighted
  contribution, rule IDs and whether it came from an extra signal.
- Use these default thresholds/bands:
  - low: 0-29, medium: 30-59, high: 60-79, critical: 80-100;
  - `medium_min=30`, `allow_max=59`, `approval_min=60`, `block_min=60`,
    `critical_min=80`.
- Apply explicit overrides before/after the weighted sum:
  - authorization/registry access failure: force `block`, score 100;
  - policy block or rate-limit breach: decision `block`, score at least 60;
  - any critical finding recommending block: score at least 80;
  - high-severity hard-block-category finding recommending block: score at least
    60 (the hard-block categories are prompt injection, suspicious tool response,
    suspicious arguments, invalid protocol, tool metadata change and untrusted
    server activity);
  - response mode with score at/above `approval_min` or an approval recommendation:
    `block` rather than `require_approval`, because a response cannot be
    interactively approved;
  - personal-data `sensitive_data_exposure` findings trigger `redaction_required`
    in response mode or under a `data_access` policy; secrets/API keys/tokens/
    connection strings remain block-worthy when their rule recommends block.
- Final decision aggregation is deny-overrides: access failure, policy block, a
  high/critical hard finding recommending block, or a secret-leak block finding
  yields `block`; otherwise explicit `require_approval` policy or approval
  findings or score >= `critical_min`/`approval_min` route accordingly. Semantic
  and behavioral findings alone never force a block unless they produce an
  approval recommendation that is not granted.
- Record the breakdown, weights, thresholds, overrides and methodology on every
  live evaluation and document scores as heuristic prioritization values, not
  probabilities. Historical event rows keep their stored breakdown; settings
  changes apply to new evaluations, and incident replay uses snapshot values when
  available.

## Consequences

- A high score can prompt review or block at the critical band, but a hard deny
  or authorization failure always blocks regardless of a low weighted total.
- Setting any weight to zero is possible through settings normalization; operators
  are responsible for reviewing effective weights. Unknown keys are ignored rather
  than causing startup failure with older persisted settings.
- Scores are not calibrated; thresholds and weights were chosen from the project
  specification, not fitted on labelled production data. Validation and
  benchmark metrics should not be interpreted as probability calibration.
- The breakdown is valuable evidence for dashboard triage, reports and incident
  replay, and it makes benchmark decisions deterministic given the same findings,
  policies and config.
- Response inspection cannot un-send already returned data; it withholds high-risk
  content or redacts PII/secrets before persistence/return, and logs both.

## Alternatives considered

- **Sum of raw rule weights.** Rejected: double-counts correlated findings and
  gives no normalized factor breakdown.
- **Pure model score.** Rejected: not explainable, not calibrated and violates the
  deterministic-control precedence requirement.
- **Let score alone decide without explicit overrides.** Rejected: a low score
  could allow an unauthorized or policy-blocked call.
- **Calibrate weights on MCPBench-Security.** Rejected: test set must not be used
  for tuning, and the benchmark is small/authored.

## Evidence

- `backend/app/security/risk.py`: weights, category mapping, scoring,
  thresholds, overrides, redaction and decision aggregation.
- `backend/tests/test_benchmark.py`: metric/decision tests and pinned benchmark
  reference outcomes computed through production `compute_risk`.
- `backend/tests/test_gateway.py` and `test_lab.py`: policy/approval/redaction
  behavior through the gateway and lab.
- [`../BENCHMARK.md`](../BENCHMARK.md) section 4 and
  [`../ARCHITECTURE.md`](../ARCHITECTURE.md) request lifecycle.
