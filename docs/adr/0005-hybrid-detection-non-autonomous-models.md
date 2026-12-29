# 0005. Hybrid detection with a non-autonomous semantic classifier

- Status: Accepted
- Date: 2026-12-29
- Deciders: MCPGuard maintainers

## Context

Prompt and instruction injection in MCP arguments and tool responses can be
paraphrased, encoded or embedded in benign-looking content. Deterministic
lexical rules are explainable and fast, but they produce predictable false
positives on defensive quotations and miss paraphrases. A learned classifier
could add a probabilistic signal, but making a small in-distribution model the
sole authorization mechanism would be fragile and opaque. The project also had
to avoid a hosted LLM dependency so evaluation stays local and reproducible.

## Decision

- Use layered detection:
  1. deterministic, data-driven pattern rules over normalized/flattened arguments
     and inspected response text (including hidden Unicode and bounded Base64
     decoding);
  2. registry/authorization checks and deny-overrides policies as the enforcement
     backbone;
  3. an optional local semantic classifier (`semantic-v1.1.0`).
- Train the semantic classifier as TF-IDF word 1-2 grams + char 3-5 n-grams with
  `LogisticRegression(liblinear, C=4.0, class_weight=balanced)` on the synthetic
  169-item corpus (train/validation/test 113/27/29, seed 42). Select threshold
  0.55 on validation with max F1 subject to FPR <= 5%, then evaluate the test
  split once. The frozen artifact and metadata live under `models/`, with SHA-256
  recorded in the model inventory.
- Emit one finding rule, `SEM-001`, as probabilistic evidence only:
  - probability below the classifier threshold: no finding;
  - threshold <= probability < 0.85: `monitor` (medium severity), no automatic
    enforcement;
  - probability >= 0.85: `require_approval` (high severity).
  `SEM-001` **never** emits a `block` action. In response scope it contributes to
  the response risk/approval logic; high-risk or approval-requiring responses are
  withheld.
- Treat classifier failure safely: a missing, unreadable, malformed or failing
  artifact/model disables semantic inference and leaves deterministic rules and
  policies active. No inference exception may authorize or deadlock the gateway.
- Keep semantic metadata (version, threshold, dataset digest, split counts,
  metrics and informative features) available through `/api/v1/models` and the
  model card. Retraining or threshold changes require a new version and fresh
  held-out evaluation; the benchmark applies the artifact frozen without tuning.
- Document the classifier as an input to risk prioritization and approval, not a
  production-calibrated detector.

## Consequences

- On the test split, recall is 1.0 and F1 0.9697, but FPR is 0.0769 (one false
  positive in 13 benign items). The model cannot be cited as production accuracy.
- A classifier-only configuration is deliberately weak for enforcement:
  `classifier_only` in MCPBench-Security has recall 0.0909 on the test split
  because `SEM-001` never blocks and only high-confidence cases reach approval.
  This demonstrates why the classifier is not an authorization mechanism.
- A paraphrased or translated attack below threshold can pass the semantic layer
  and still be stopped only by rules, policies, graph or behavior controls.
- Operators pay a small local inference cost and must protect `MODEL_DIR` from
  tampering; a compromised artifact is a code-execution risk through joblib load,
  so directory permissions and artifact review are deployment responsibilities.
- Missing artifacts degrade gracefully to deterministic controls, changing
  detection outcomes without failing closed on availability.

## Alternatives considered

- **Classifier-only blocking.** Rejected: poor recall when blocked from blocking
  alone, opaque errors, false positives and overfitting risk on a small synthetic
  corpus.
- **Hosted LLM-as-judge.** Rejected: nondeterminism, data egress/privacy issues,
  network dependency and no offline reproducibility.
- **Rules only.** Rejected as the only detection layer; retained as the
  deterministic backbone because rules remain necessary for high-confidence
  patterns and auditability.
- **Allow the classifier to block at a very high threshold.** Rejected: model
  scores are not calibrated, and the project constraint is that no single ML
  model is the authorization decision.

## Evidence

- `backend/app/detectors/semantic.py`: lazy loader, structure check, degradation
  and `SEM-001` finding construction.
- `models/semantic_classifier_v1.meta.json` and
  `models/semantic_classifier_v1.joblib`: version, dataset digest, split counts,
  threshold selection and metrics.
- `evaluation/datasets/semantic_training_v1.json` and
  `scripts/train_semantic_classifier.py`: reproducible training data/pipeline.
- `evaluation/results/mcpbench_security_test.json`: `classifier_only` and
  `full_mcpguard` ablation results.
- [`../MODEL_CARD.md`](../MODEL_CARD.md) and
  [`../BENCHMARK.md`](../BENCHMARK.md).
