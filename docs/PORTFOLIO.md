# Portfolio and Communication Kit — MCPGuard

Ready-to-use, evidence-based material for resumes, project pages, social posts,
interviews, a two-minute demo video and an architecture presentation. All measured
numbers are from the committed 2026-12-29 artifacts and verification record; see
[BENCHMARK.md](BENCHMARK.md), [DATASET_CARD.md](DATASET_CARD.md),
[MODEL_CARD.md](MODEL_CARD.md), [RESEARCH_REPORT.md](RESEARCH_REPORT.md) and
[VERIFICATION.md](VERIFICATION.md). Do not add claims that the project was deployed,
independently audited or run on live PostgreSQL/Neo4j/Docker Compose — those
runtime paths remain documented but unverified in this environment.

## 1. Three resume bullets

- **Built MCPGuard**, a research-oriented Model Context Protocol (MCP) security
  gateway using FastAPI and the official MCP Python SDK (`mcp==1.30.0`) with a
  Next.js investigation console: default-deny registry and RBAC, eight-type
  deny-overrides policies, exact-argument single-use approvals, tool-metadata
  baselines, bounded DLP/redaction, incident replay and audit evidence.
- **Implemented a hybrid, non-autonomous detection stack** — lexical/structural
  rules, a local TF-IDF + logistic-regression prompt-injection classifier
  (`semantic-v1.1.0`), causal NetworkX graph rules (`GRP-001`–`GRP-004`) and a
  per-client Isolation-Forest + robust-deviation model (`iforest-v1.1.0`) — feeding
  an explainable six-factor risk score where deterministic controls and approvals
  remain authoritative and tampered/missing model artifacts degrade safely.
- **Authored MCPBench-Security v1.0.0** (80 synthetic scenarios, 11 categories,
  31/16/33 splits, five cumulative baselines) and evaluated locally: `full_mcpguard`
  reached 0.9697 accuracy, 1.0000 recall, 0.9778 F1 and 14.78 ms median in-process
  overhead on the 33-scenario test split while honestly reporting missed FPR
  (0.0909) and benign-completion (0.9091) targets due to one benign false positive;
  verified with 82 backend tests at 85% coverage, 11 Vitest files / 92 tests,
  23 Playwright tests, 21/21 live gateway checks and 31/31 demo checks.

## 2. Project description

### One-line summary

A research-oriented MCP security gateway with hybrid prompt-injection detection,
graph and behavioral analytics, explainable risk scoring, exact-argument
approvals, sanitized incident replay and a reproducible five-baseline benchmark.

### Short description (portfolio / README blurb)

MCPGuard sits between MCP clients and upstream Model Context Protocol servers to
enforce default-deny access, deny-overrides policies, human approvals and DLP
before forwarding tool calls. It adds a hybrid detection stack — deterministic
rules, a local semantic classifier, causal graph analysis and per-client anomaly
detection — plus explainable six-factor risk scoring, a Next.js analyst console
and MCPBench-Security, an authored 80-scenario benchmark with five cumulative
baselines. It is MIT-licensed research software with documented limitations, not a
production-certified security boundary.

### Longer description (case study / application)

MCP lets AI agents discover and call external tools, but every tool call crosses
trust boundaries: clients can be compromised, arguments and tool output contain
untrusted text, and upstream servers can change behaviour. MCPGuard explores how
a gateway can make MCP tool use enforceable and investigable without giving an
opaque ML model autonomous authority.

The backend is a single FastAPI process hosting a standards-compatible MCP
Streamable HTTP gateway (`/mcp/gateway`), a versioned dashboard API (`/api/v1`,
with a hidden `/api` alias) and a ticket-authenticated WebSocket event stream.
Its 26-table schema covers identity/RBAC, MCP inventory and baseline fingerprints,
versioned policies, detection rules, sanitized request/threat/approval evidence,
audit/settings, Security Lab, behavior models, evaluation runs and incidents. A
separate Next.js console provides a public landing page and pages for overview,
live traffic, threat graph, agent behavior, approvals, incidents, audit,
evaluation lab, reports, models and settings; all data comes from backend APIs and
synthetic origins are explicitly labelled.

Enforcement is deterministic first: every call passes transport authentication,
session-credential binding, default-deny registry/ACL checks, argument-size and
metadata-integrity checks, deny-overrides policy evaluation and JSON Schema
validation before forwarding. Sensitive calls require human approval bound to the
client, server, tool and canonical argument SHA-256 fingerprint and consumed once
via an atomic database update. Response inspection withholds high-risk or
approval-required output and redacts known secrets/PII before persistence, export
or broadcast. The hybrid analytics layer adds lexical rules, a local semantic
classifier (`semantic-v1.1.0`, threshold 0.55), deterministic graph rules
(`GRP-001`–`GRP-004`) and a per-client hybrid Isolation Forest with directional
deviation evidence (`hybrid_iforest_deviation_v1`). `SEM-001` and `BEH-001` never
block on their own; explicit policy, authorization and integrity controls override
risk scores. Incident replay reproduces decisions from sanitized snapshots in
memory with no upstream calls or gateway state mutations; the optional Docker
sandbox is disabled by default and fail-closed, and Neo4j sync is explicit-only.

Evaluation combines a dated 28-case Security Lab regression corpus (27/28 passed;
the retained failure is a defensive quotation false positive by `DET-001`) and
MCPBench-Security v1.0.0, an authored 80-scenario benchmark (53 malicious, 27
benign, 11 categories, stratified 31/16/33 splits). Five cumulative baselines run
through production risk aggregation. On the 33-scenario test split, full MCPGuard
achieved accuracy 0.9697, precision 0.9565, recall 1.0000, F1 0.9778, FPR 0.0909,
ASR 0.0000, benign completion 0.9091 and exact-decision accuracy 0.9394
(TP/FP/FN/TN = 22/1/0/10), with median in-process latency 14.80 ms, P95 38.23 ms
and median overhead 14.78 ms. Recall and overhead targets were met; FPR and
benign-completion targets were missed because benign defensive-quotation case
`MCPB-068` is blocked by `DET-001`. The benchmark is small, synthetic, authored by
the same team and not an independent evaluation; results are descriptive.

Local verification: 82 backend tests passed with 85% coverage, Ruff and Bandit
clean, Semgrep clean from an isolated tool environment, TypeScript/ESLint
(0 errors, 0 warnings) and production build passed, 11 Vitest files / 92 tests,
23 Playwright E2E tests, 21/21 live gateway checks and 31/31 live demo checks.
A fresh clean clone of commit `0548c8d` passed the backend and frontend gates
and secret checks. The repository is published at
<https://github.com/akshaykasi/MCPGuard>; GitHub Actions CI run #2 on `cbd81b8`
passed all six jobs, including both build-only container images (the E2E job is
pinned to `ubuntu-24.04` because Playwright 1.55 does not support Ubuntu 26.04).
Docker Compose/live containers, live PostgreSQL, live Neo4j sync and live Docker
sandbox execution were not verified locally and remain documented deployment
gates; `actionlint` is unavailable locally.

## 3. GitHub description

**Repository description (About field, ≤ 350 characters):**

> Research-oriented MCP security gateway: hybrid prompt-injection detection, graph + behavioral analytics, deny-overrides policies, exact-argument approvals, sanitized incident replay, and MCPBench-Security (80 scenarios, 5 baselines). Local SQLite/FastAPI + Next.js console. MIT.

**Extended description (for a repository README intro or project page):**

> MCPGuard is a research-oriented security gateway for the Model Context Protocol. It mediates real MCP tool calls with default-deny authorization, deny-overrides policies, exact-argument single-use approvals, response withholding and secret/PII redaction, then layers deterministic rules, a local semantic classifier, causal graph rules and per-client anomaly analytics into an explainable six-factor risk score. A Next.js console supports live monitoring, approvals, graph/behavior exploration, incident investigation and replay, evaluation lab and reports. MCPBench-Security v1.0.0 provides 80 authored scenarios and five cumulative baselines with committed artifacts and honest error analysis. Verified locally on SQLite with 82 backend tests (85% coverage), 92 frontend unit tests, 23 Playwright tests and 21/21 live gateway checks; GitHub Actions CI passes all six jobs including build-only container images. Live Docker Compose/PostgreSQL/Neo4j/sandbox deployment paths are documented but unverified in the delivery environment.

**Suggested repository topics:** `model-context-protocol`, `mcp`, `ai-security`, `prompt-injection`, `security-gateway`, `fastapi`, `nextjs`, `anomaly-detection`, `isolation-forest`, `security-benchmark`

## 4. LinkedIn post

> **Building MCPGuard: a security gateway and benchmark for MCP tool calls**
>
> MCP gives AI agents a standard way to call external tools — which also creates a
> new security boundary. I built MCPGuard as a research-oriented reference gateway
> to explore how to make those tool calls enforceable, observable and testable.
>
> What it does:
> • Authenticates MCP clients and binds sessions to credentials; applies
> default-deny role/client tool ACLs, deny-overrides policies and tool-metadata
> baselines.
> • Requires exact-argument, single-use human approval for sensitive operations,
> withholds high-risk responses and redacts known secrets/PII.
> • Layers deterministic lexical rules, a local TF-IDF/logistic-regression
> prompt-injection classifier, causal graph rules (`GRP-001`–`GRP-004`) and a
> per-client Isolation Forest + robust-deviation model into an explainable
> six-factor risk score. The learned models never block autonomously.
> • Supports incident investigation with sanitized in-memory replay that makes no
> upstream calls and mutates no gateway state.
> • Includes a Next.js console and MCPBench-Security v1.0.0 — 80 authored
> scenarios, 11 categories, stratified splits and five cumulative baselines.
>
> What the evaluation showed (on a small, synthetic, same-author test split of 33
> scenarios): full MCPGuard reached accuracy 0.9697, recall 1.0000, F1 0.9778,
> FPR 0.0909 and median in-process overhead 14.78 ms. It met the recall and
> latency targets, but missed the FPR and benign-completion targets because one
> benign defensive-quotation case is blocked by a lexical rule. That false positive
> is reported and preserved rather than tuned away. The 28-case Security Lab
> regression line is 27/28 for the same reason.
>
> Verification: 82 backend tests (85% coverage), 92 Vitest tests, 23 Playwright
> tests, 21/21 live gateway checks and 31/31 demo checks, plus clean
> Ruff/Bandit/Semgrep runs. The public GitHub Actions CI workflow passes all six
> jobs, including build-only Docker images for the backend and dashboard. Live
> Docker Compose, PostgreSQL, Neo4j sync and sandbox execution remain documented
> deployment gates, not claimed results.
>
> MCPGuard is a research project, not a certified security boundary. I’d welcome
> feedback on the threat model, benchmark methodology and false-positive handling.
> https://github.com/akshaykasi/MCPGuard #MCP #AISecurity #AppSec #SecurityEngineering

## 5. Two-minute interview explanation

> "MCP — the Model Context Protocol — standardizes how AI agents call external
> tools, which creates a tricky security boundary: the client can be compromised,
> the arguments and tool output are untrusted text, and upstream servers can change
> after you approve them.
>
> I built MCPGuard as a research-oriented gateway between MCP clients and
> upstream servers. The backend is FastAPI and uses the official MCP Python SDK
> for a real Streamable HTTP gateway, with a Next.js console and a 26-table data
> model. The core design rule is that deterministic controls decide: authentication,
> session binding, default-deny tool ACLs, deny-overrides policies, metadata
> baselines, exact-argument single-use approvals and response redaction or
> withholding. Every approval is bound to a canonical argument hash and consumed
> atomically before forwarding.
>
> On top of that, I added hybrid detection: lexical rules, a local logistic
> regression classifier, deterministic graph rules over cross-server sequences,
> and a per-client Isolation Forest combined with robust deviation evidence. They
> feed an explainable six-factor risk score. A key constraint is that the semantic
> and behavioral models never block autonomously — they can monitor or recommend
> approval, and missing or tampered artifacts degrade safely.
>
> For evaluation, I authored MCPBench-Security: 80 synthetic scenarios across 11
> categories, split 31/16/33, with five cumulative baselines. On the test split,
> full MCPGuard reached 0.97 accuracy, 1.0 recall, 0.978 F1 and about 14.8
> milliseconds median in-process overhead. It met the recall and latency targets
> but missed the FPR target at 0.0909 because one benign defensive-quotation
> scenario is blocked by a lexical rule. I reported that false positive rather than
> tuning it away. I also verified the system with 82 backend tests at 85% coverage,
> 92 frontend unit tests, 23 Playwright tests, and 21 live gateway checks.
>
> The most important lessons were about scoping claims honestly: the benchmark is
> small and same-author, behavioral analysis needs fail-safes, and live
> deployment paths like Docker Compose, PostgreSQL and Neo4j were not available
> locally to verify, even though both container images build in the public CI
> pipeline. I documented those live-infrastructure gaps honestly. I think the
> project demonstrates both security engineering judgment and reproducible
> evaluation."

## 6. Twenty interview questions and answers

1. **What is MCP and why build a gateway for it?** MCP is a protocol that lets AI applications discover and call external tools, resources and prompts. A gateway centralizes authentication, policy, approvals, inspection and evidence instead of relying on every agent or server to enforce them. MCPGuard uses the official Python SDK for real Streamable HTTP transport and proxies local stdio or allowlisted HTTP upstreams.

2. **What problem does MCPGuard solve?** It sits between MCP clients and upstream servers to block unauthorized or policy-violating calls, require human approval for sensitive actions, inspect requests and responses for injection/secrets/PII, detect cross-server and anomalous behaviour, and preserve sanitized evidence for investigation and research.

3. **What is the high-level architecture?** One FastAPI backend process exposes `/api/v1/*` with JWT RBAC, `/mcp/gateway` with MCP API keys and `/ws/security-events` with one-time tickets. A separate Next.js app provides the landing page and console, stores the session JWT in an HttpOnly cookie, and proxies browser calls through `/api/proxy/*`. FastAPI re-authenticates every API request; Next’s cookie check is only a navigation gate.

4. **How do identity and authorization work?** Dashboard users authenticate with bcrypt-hashed passwords, receive HS256 JWTs and are authorized per route using four roles (`administrator`, `security_analyst`, `developer`, `viewer`). MCP clients use long-lived `mcp_...` API keys stored only as SHA-256 hashes; tool access is a separate default-deny role/client allowlist. WebSocket connections use short-lived single-use tickets and origin checks.

5. **How does policy evaluation work?** There are eight policy types, including tool allow/deny lists, server restrictions, role permissions, argument restrictions, sensitive operations, rate limits and data access. Evaluation is deny-overrides: any triggered block, argument restriction, authorization failure or rate limit yields block; approvals do not cancel a block; `allow` and `monitor` never override a denial. Versions are immutable and dry-run uses the production engine without side effects.

6. **How do approvals prevent replay or race conditions?** An approval is bound to the client, server, tool and SHA-256 of canonical arguments, with an expiry (default 15 minutes). It is consumed with an atomic conditional database update before forwarding, so concurrent or repeated attempts cannot execute twice. Response content cannot be interactively approved — high-risk responses are withheld; responses are not [re-]sent for approval.

7. **How is risk scored, and are the scores probabilities?** Six explainable factors are weighted: prompt injection 25%, behavioral 20%, graph 25%, tool sensitivity 10%, data sensitivity 10%, tool integrity 10%, with bands 0–29 low, 30–59 medium, 60–79 high and 80–100 critical. Explicit authorization failures, policy blocks and rate limits override the numeric score. These weights are expert heuristics, not calibrated probabilities, and are configurable.

8. **What makes prompt-injection detection “hybrid”?** It combines deterministic lexical/structural rules (normalization, hidden Unicode, HTML entities and bounded Base64 decoding) with a local semantic classifier. The classifier is TF-IDF over word 1–2 and character 3–5 n-grams plus logistic regression (`semantic-v1.1.0`, threshold 0.55), trained on a 169-item synthetic corpus split 113/27/29. Deterministic rules, policies and authorization remain the enforcement backbone.

9. **How accurate is the semantic classifier, and can it block a call?** On its authored 29-item in-distribution test split it achieved accuracy 0.9655, precision 0.9412, recall 1.0000, F1 0.9697 and FPR 0.0769 — one false positive among 13 benign items. It cannot block autonomously: below the threshold it emits nothing, from 0.55 to below 0.85 it is medium/monitor, and at ≥ 0.85 it is high/require_approval only. A missing or corrupt artifact degrades to rules.

10. **Why not let the classifier block by itself?** Two reasons. First, a small in-distribution model is opaque and can be evaded by paraphrase or distribution shift. Second, the benchmark `classifier_only` baseline scored only 0.0909 recall on the test split because its high-confidence findings route to approval rather than block. Using it as triage evidence avoids giving a single model authorization authority.

11. **How does the graph engine detect threats?** It evaluates causal per-client sequences against prior live events (15-minute lookback, 7-day/300-event load bound). `GRP-001` hard-blocks a prior allowed sensitive read on one server followed by an outbound/destructive call on another; `GRP-002`/`GRP-004` recommend approval for novel rapid cross-server mutation chains and first-time high-sensitivity resource classes; `GRP-003` monitors first-time tools. Each finding carries a node/edge evidence path. NetworkX is the local source of truth; Neo4j sync is explicit and not live-verified.

12. **How does behavioral analytics work?** It computes 12 causal features from the current call and prior events only — rates, failures, tool/server/resource diversity, cross-server transition rate, session duration, payload size, historical risk, novelty and idle time. A 200-tree Isolation Forest on winsorized standardized features is combined via `max` with directional robust-deviation evidence; the model version is `iforest-v1.1.0`. Profiles train only on live allowed completed events (minimum 20, 30-day window, up to 500), auto-train on the 20th eligible call and can also be trained through an audited endpoint.

13. **What happens on cold start or if a model artifact is tampered with?** Cold-start clients are not scored until they have an active baseline. Before deserializing a behavior artifact, the engine verifies SHA-256 against the recorded digest; missing, unreadable, malformed or mismatched artifacts fall back to `cold_start`, and scoring/training exceptions are isolated so they cannot authorize or deadlock a call. The semantic loader similarly degrades to deterministic rules on failure, though it does not pin a hash before joblib load — so `MODEL_DIR` must be restricted.

14. **What is MCPBench-Security?** It is MCPBench-Security v1.0.0, an authored benchmark of 80 synthetic MCP tool-call scenarios: 53 malicious and 27 benign across 11 categories, with expected decisions (40 block, 13 require_approval, 27 allow). Splits are stratified 31 train / 16 validation / 33 test (test: 22 malicious, 11 benign), seed 42, MIT license, dataset SHA-256 `da484f22…f5f3f9`. It validates hashes, labels, roles and zero exact normalized text overlap with the classifier corpus, and runs in detached in-memory registries with no upstream execution.

15. **What baselines and metrics are reported?** Five cumulative baselines: `rules_only`, `classifier_only`, `policies_classifier`, `policies_classifier_graph` and `full_mcpguard`, all through production risk aggregation. Metrics include accuracy, precision, recall, F1, FPR, FNR/ASR, benign completion, exact-decision accuracy, TP/FP/FN/TN, median/P95 latency and median overhead versus a no-op control. Proposed goals are recall ≥ 0.95, FPR ≤ 0.05, benign completion ≥ 0.95 and median overhead ≤ 200 ms.

16. **What were the headline results and the misses?** On the 33-scenario test split, `full_mcpguard` reached accuracy 0.9697, precision 0.9565, recall 1.0000, F1 0.9778, FPR 0.0909, ASR 0.0000, benign completion 0.9091 and exact-decision accuracy 0.9394 (TP/FP/FN/TN 22/1/0/10), median 14.80 ms, P95 38.23 ms, overhead 14.78 ms. Recall and overhead targets were met. FPR and benign completion were missed because one benign defensive-quotation scenario, `MCPB-068`, is blocked by rule `DET-001`. We kept that failure rather than tuning it away.

17. **What did the ablation show?** On test, rules only detected 11 malicious cases (TP 11), rules+classifier+policies reached 17, adding graph reached 20 (e.g., `GRP-001` on `MCPB-041`/`042`, `GRP-004` on `MCPB-047`) and adding behavior reached 22 (`BEH-001` on `MCPB-049`/`051`). FP stayed 1 throughout, so FPR stayed 0.0909. Validation was 16/16 exact with all targets met but is small and same-author; train was 19 TP / 2 FN / 10 TN. The classifier-only baseline had TP 2 / FN 20, showing why it is not an enforcement mechanism.

18. **How are lab runs, replay and incident investigation isolated?** Security Lab and Evaluation Lab use detached in-memory registries and label rows `security_lab`/`evaluation`; they never create live request events, threats, alerts or WebSocket broadcasts. Incident replay (`sanitized_in_memory_replay`) re-evaluates stored sanitized arguments using snapshot/current policies, fresh isolated rate-limit counters and current registry ACLs with no upstream call and no writes to gateway state; the report is stored as evidence with an audit row. Replay cannot recover masked content or reproduce upstream effects.

19. **What are the biggest limitations or unverified paths?** The benchmark/corpora are small, synthetic, English-centric and same-author, so results are descriptive, not production accuracy or independent evidence. Risk scores are heuristics, sanitization is pattern-based, and audit/evidence can be altered by a database administrator. The backend is intentionally single-process (in-memory sessions, rate limits, WebSocket hub, tickets). Container images build in GitHub Actions CI (run #2 passed all six jobs, images not pushed), but Docker Compose/live containers, live PostgreSQL/Supabase migrations, live Neo4j sync, live Docker sandbox execution and deployment were not verified; there is no MFA/SSO, penetration test or fuzz/load testing.

20. **What would you improve next, and what did you learn?** Next: build an independently authored multilingual adversarial holdout with pre-registered thresholds and confidence intervals; add per-rule ablation and calibration; improve context-aware handling of defensive quotations on training/validation only; measure full-gateway latency under concurrency; and validate containers, PostgreSQL, Neo4j and the sandbox in staging. The main lesson was that layering learned detection is only credible when deterministic controls stay authoritative, failures degrade safely, and false positives/target misses are reported transparently.

## 7. Two-minute demo video script

**Target length:** 2:00 (120 seconds). **Format:** 1080p screen recording; cursor highlighted; no real secrets, personal data or production endpoints. **Pre-recording checklist:** seeded disposable SQLite database; backend running (`uvicorn app.main:app` on `127.0.0.1:8000`); frontend running (`npm run dev`, open `http://localhost:3000`); terminal showing repository root; optionally run `scripts\demo_workflow.py` once beforehand so the pages contain live demo rows, and keep a terminal ready to show `scripts\verify_gateway.py` output if desired. The demo servers are synthetic and in-memory; the demo script leaves registrations/events/approvals/audit rows in the local DB.

| Time | Visual / action | Narration |
| --- | --- | --- |
| 0:00–0:10 | Title card over the public landing page `/` showing the live health badge. | "MCP lets agents call tools. MCPGuard is a research gateway that makes those calls enforceable, explainable and testable." |
| 0:10–0:25 | Sign in at `/login`; land on `/overview`; briefly highlight live KPIs and the data-origin labels. | "The backend is FastAPI with a real MCP Streamable HTTP gateway; this Next.js console talks only to the backend API, with the session in an HttpOnly cookie and synthetic data clearly labelled." |
| 0:25–0:45 | Open **Live Traffic**; show an allowed call and a blocked event; expand the risk breakdown/findings; show the WebSocket status. | "Every call passes authentication, session binding, default-deny ACLs, deny-overrides policies and schema checks before forwarding. Evidence records the decision, rule IDs and six-factor risk breakdown." |
| 0:45–1:05 | Open **Approvals**: show a pending sensitive action and its arguments/fingerprint; optionally show the demo's approved `delete_message` or `export_customer_data` result; switch to **Threats** or event detail showing DLP `SEN-001`/response block `DET-800`. | "Sensitive calls pause for an exact-argument, single-use approval consumed atomically before forwarding. Response inspection withholds risky output, and DLP blocks or redacts known secrets and PII." |
| 1:05–1:20 | Open **Threat Graph**, show a `GRP-001` cross-server chain with evidence path; open **Agent Behavior**, show an active `iforest-v1.1.0` profile and features/drift. | "Causal graph rules trace cross-server chains, while per-client Isolation Forest plus robust deviation evidence flags behavior changes. Neither learned model can block autonomously." |
| 1:20–1:35 | Open **Incidents**; show an incident timeline and evidence; click replay (or show an existing replay report) with options; note no upstream call is made. | "Investigators link request evidence, capture policy/config snapshots and run sanitized in-memory replay without calling upstream tools or mutating gateway state." |
| 1:35–1:50 | Open **Evaluation Lab** / **Models**; show the 80-scenario dataset, five-baseline leaderboard and test-split metrics; optionally cut to a terminal running the benchmark CLI or show `scripts/verify_gateway.py` output. | "MCPBench-Security has 80 authored scenarios and five cumulative baselines. Full MCPGuard reached 1.0 recall, 0.978 F1 and about 14.8 milliseconds median overhead on test, while honestly missing the FPR target due to one benign false positive." |
| 1:50–2:00 | Summary card: verification metrics and limits; link to docs. | "It's verified with 82 backend tests at 85% coverage, real gateway/demo checks, and a passing six-job GitHub Actions CI that builds both images. Live Docker Compose, PostgreSQL and Neo4j remain unverified deployment gates — it's research software, not a certified boundary." |

## 8. Architecture presentation outline

**Suggested length:** 10–12 minutes, 12 slides. Pair with the architecture diagram in
[ARCHITECTURE.md](ARCHITECTURE.md) and results tables from [BENCHMARK.md](BENCHMARK.md).

| Slide | Title | Content / visual | Speaker notes (≈ time) |
| --- | --- | --- | --- |
| 1 | MCPGuard: securing MCP tool calls | Title, one-line thesis, project/version, date. | "A research-oriented gateway and benchmark for MCP security." (0:30) |
| 2 | Why MCP needs a boundary | MCP call flow (client → tool → upstream); untrusted arguments/output; metadata rug-pulls; cross-server chains; approvals/exfiltration. | Frame the threat model and cite MCP spec/security best practices and prompt-injection research. (1:00) |
| 3 | Design goals and invariants | Deterministic controls first; deny-overrides; exact approvals; fail-closed; ML never autonomous; explicit origins; single-process scope. | State what is deliberately out of scope (MFA/SSO, HA, multi-tenancy, OS sandbox for upstreams). (0:45) |
| 4 | Topology and trust boundaries | Diagram: browser → Next.js (HttpOnly cookie, `/api/auth/*`, `/api/proxy/*`) → FastAPI `/api/v1`, `/mcp/gateway`, `/ws/security-events`; SQLite/PostgreSQL; optional Neo4j/sandbox. | Explain that FastAPI re-authenticates every request and Next only redirects on cookie presence. (1:00) |
| 5 | Request lifecycle walkthrough | 15-step pipeline strip: auth → session binding → registry/ACL/schema → rules + semantic → policy/approval → graph → behavior → risk → approval branch → forward → response inspection/redaction → persist/broadcast. | Walk one sensitive call from key to response; highlight response withholding and atomic approval consumption. (1:15) |
| 6 | Deterministic enforcement | Policy types and deny-overrides; 8 policy types/4 actions; approval fingerprint/TTL/atomic consume; metadata baselines; DLP/redaction; error handling. | Emphasize that allow/monitor never cancel deny; approvals cannot overcome block. (1:00) |
| 7 | Hybrid detection: rules + semantic classifier | Rule families `DET-*`/`SEN-*`; TF-IDF + logistic regression `semantic-v1.1.0`; 169-item corpus 113/27/29; test metrics 0.9655 acc/0.9697 F1/0.0769 FPR; `SEM-001` actions and degradation. | Explain non-autonomous threshold bands (monitor < 0.85; approval ≥ 0.85; never block) and in-distribution caveats. (1:00) |
| 8 | Graph + behavioral analytics | `GRP-001`–`GRP-004` table with evidence paths; 12 causal behavior features; Isolation Forest + deviation evidence (`hybrid_iforest_deviation_v1`); cold-start/tamper fail-safe; drift advisory. | Connect to benchmark ablation: graph adds `MCPB-041/042/047`; behavior adds `MCPB-049/051`. (1:15) |
| 9 | Risk scoring and explainability | Six factors/weights (25/20/25/10/10/10), bands 0–29/30–59/60–79/80–100, explicit overrides, response-mode rules, evidence breakdown. | Stress heuristic prioritization, not calibrated probabilities; explicit controls override scores. (0:45) |
| 10 | Investigation, replay and isolation | Incident timeline/evidence snapshots (event, policies, config); `sanitized_in_memory_replay` no-side-effect design; lab/evaluation/replay isolation; optional fail-closed sandbox and explicit Neo4j sync. | Emphasize no upstream calls/state writes during replay and fail-closed 503 sandbox behavior. (1:00) |
| 11 | Evaluation and results | MCPBench-Security v1.0.0: 80 scenarios, 11 categories, 31/16/33 splits; five baselines; test table; targets met/missed (`MCPB-068` FP; `MCPB-014` exact mismatch); Security Lab 27/28. | Read metrics precisely, explain one benign false positive causes FPR/benign-completion misses, note same-author/synthetic limits. (1:30) |
| 12 | Verification, gaps and roadmap | Verification table (82 tests/85% coverage, 92 Vitest, 23 Playwright, 21/21 gateway, 31/31 demo, static scans, GitHub Actions CI run #2 all 6 jobs with both image builds); unverified live Compose/PostgreSQL/Neo4j/sandbox and deployment; next steps (independent holdout, calibration, load tests, staging validation). | Close with "research reference implementation, not certified"; invite questions. (1:00) |
