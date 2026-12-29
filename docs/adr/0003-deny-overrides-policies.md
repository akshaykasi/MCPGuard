# 0003. Deny-overrides policy aggregation

- Status: Accepted
- Date: 2026-12-29
- Deciders: MCPGuard maintainers

## Context

MCPGuard evaluates configurable policies, tool permissions, authorization checks
and heuristic risk findings on every tool call. Different controls can disagree:
a high-priority allow rule might overlap a deny rule, a tool might require
approval while a policy blocks it, or a low numerical risk score might coexist
with an explicit authorization failure. Allowing a permissive rule or a low score
to cancel an explicit denial would make the gateway unsafe to reason about.

The inherited policy engine supported eight policy types
(`tool_denylist`, `tool_allowlist`, `server_restriction`, `role_permission`,
`argument_restriction`, `sensitive_operation`, `rate_limit`, `data_access`) and
four actions (`allow`, `block`, `require_approval`, `monitor`).

## Decision

- Evaluate enabled policies in descending priority (`priority`, then name for
  deterministic ordering). Priority determines evaluation/reporting order, not the
  right to override a denial.
- Aggregate with **deny-overrides**:
  1. Any triggered `block` action, tool argument-restriction failure, hard
     authorization failure or tool/server rate-limit breach yields `block`.
  2. Any `sensitive_operation` policy or `requires_approval` tool permission marks
     the call as needing approval. It yields `require_approval` unless a denial was
     already found or a valid, unconsumed approval for the exact arguments is
     supplied.
  3. `monitor` and `allow` matches are recorded for evidence but never cancel a
     block or approval requirement.
  4. If no block or approval condition applies, the outcome is `allow`.
- Keep policy evaluation separate from risk scoring. The risk scorer receives the
  `PolicyOutcome`; explicit policy blocks, authorization failures and rate limits
  set score floors/overrides, and the final decision aggregation again lets hard
  controls outrank heuristics. Scores cannot rescue a hard deny.
- Validation rejects unknown policy types, invalid actions and malformed
  conditions. Updates create immutable `PolicyVersion` rows; dry-run uses the
  production engine without persisting or invoking an upstream.
- Track preapproved exact-argument approvals through the policy context; a
  matching approval only bypasses `require_approval`, never a block.

## Consequences

- A single conflicting deny rule is sufficient to block; operators must disable
  or edit the deny rule rather than adding a higher-priority allow rule.
- Audit and event evidence retain all matching policies and reasons so analysts
  can see why a block occurred and which rules conflicted.
- Rules are intentionally simple and bounded to the supported policy types and
  context; there is no arbitrary expression evaluator, time-of-day policy or
  external attribute provider.
- Policy authors can still write permissive or internally inconsistent sets; the
  engine guarantees deny precedence, not policy completeness.
- `monitor` and `allow` matches may appear in events but do not enforce anything
  by themselves.

## Alternatives considered

- **First-match or highest-priority-wins.** Rejected: a permissive high-priority
  rule could silently disable a security denial, and reordering priorities would
  change enforcement semantics.
- **Last-match-wins.** Rejected for the same reason and because ordering would be
  fragile under concurrent edits.
- **Risk-score-only decision.** Rejected: heuristic scores are not calibrated
  probabilities and cannot represent explicit authorization or policy denials.
- **General policy language (Rego/CEL).** Deferred; too large for the current
  threat model and harder to validate and test.

## Evidence

- `backend/app/policies/engine.py`: policy matching, tool permission controls,
  hard-block aggregation and approval bypass logic.
- `backend/app/security/risk.py`: decision aggregation and score overrides.
- `backend/tests/test_policies.py`: deny-overrides, priority, validation and
  dry-run behavior.
- `backend/tests/test_gateway.py`: endpoint enforcement for RBAC, approval and
  blocked calls.
- [`../API.md`](../API.md) policy catalog and [`../THREAT_MODEL.md`](../THREAT_MODEL.md)
  T8 (policy bypass).
