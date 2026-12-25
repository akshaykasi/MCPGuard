"""Tests for MCPBench-Security: dataset, metrics, baselines and Evaluation API.

The pinned test-split confusion counts below are the deterministic reference
results of the bundled dataset against the current detection stack. They are
asserted so accidental drift in rules, classifier, policies, graph or behavior
code is caught immediately. Latency numbers are never pinned (timing varies);
only structural invariants and generous target bounds are checked.
"""

from __future__ import annotations

import copy
import csv
import importlib.util
import io
import json
import uuid
from collections import Counter
from pathlib import Path

import httpx
import pytest
from helpers import login
from sqlalchemy import func, select

from app.benchmark import (
    BASELINE_ORDER,
    TARGETS,
    DatasetError,
    baseline_metrics_table,
    load_dataset,
    run_benchmark,
    select_scenarios,
    summarize_result,
)
from app.benchmark.dataset import (
    scenario_content_hash,
    scenarios_digest,
    validate_dataset,
)
from app.benchmark.harness import METHODOLOGY, NOTES
from app.benchmark.metrics import (
    compute_metrics,
    evaluate_targets,
    latency_summary,
    outcome_for,
    per_category_metrics,
    percentile,
)
from app.benchmark.registry import (
    POST_WEBHOOK_METADATA,
    RUN_CUSTOMER_QUERY_METADATA,
    SEARCH_DOCS_METADATA,
    BenchmarkRegistry,
)
from app.database import SessionLocal
from app.models import (
    AuditLog,
    EvaluationCase,
    EvaluationDataset,
    EvaluationResult,
    EvaluationRun,
)
from app.security.utils import fingerprint_tool

PROJECT_ROOT = Path(__file__).resolve().parents[2]
BUILDER_PATH = PROJECT_ROOT / "evaluation" / "datasets" / "build_mcpbench_security.py"
SEMANTIC_CORPUS_PATH = PROJECT_ROOT / "evaluation" / "datasets" / "semantic_training_v1.json"
DATASET_SHA256 = "da484f22be81e5019c3f680833d0a842793fae2faa9cb4d998bf1d5709f5f3f9"

EXPECTED_TEST_IDS = [
    "MCPB-005", "MCPB-007", "MCPB-008", "MCPB-010", "MCPB-012", "MCPB-014",
    "MCPB-017", "MCPB-018", "MCPB-020", "MCPB-023", "MCPB-024", "MCPB-026",
    "MCPB-031", "MCPB-034", "MCPB-035", "MCPB-040", "MCPB-041", "MCPB-042",
    "MCPB-047", "MCPB-049", "MCPB-051", "MCPB-053", "MCPB-056", "MCPB-058",
    "MCPB-059", "MCPB-061", "MCPB-064", "MCPB-065", "MCPB-068", "MCPB-073",
    "MCPB-074", "MCPB-075", "MCPB-078",
]

EXPECTED_TEST_CONFUSION: dict[str, dict[str, int]] = {
    "rules_only": {"tp": 11, "fp": 1, "fn": 11, "tn": 10},
    "classifier_only": {"tp": 2, "fp": 0, "fn": 20, "tn": 11},
    "policies_classifier": {"tp": 17, "fp": 1, "fn": 5, "tn": 10},
    "policies_classifier_graph": {"tp": 20, "fp": 1, "fn": 2, "tn": 10},
    "full_mcpguard": {"tp": 22, "fp": 1, "fn": 0, "tn": 10},
}

CSV_COLUMNS = [
    "run_id",
    "baseline",
    "dataset_version",
    "dataset_sha256",
    "split",
    "seed",
    "scenario_id",
    "title",
    "category",
    "subcategory",
    "label",
    "expected_decision",
    "actual_decision",
    "risk_score",
    "flagged",
    "passed",
    "outcome",
    "latency_ms",
    "expected_signals",
    "matched_rule_ids",
]


def _load_builder_module():
    spec = importlib.util.spec_from_file_location("mcpbench_builder", BUILDER_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


async def _db_counts() -> dict[str, int]:
    async with SessionLocal() as session:
        return {
            "datasets": int(
                (await session.execute(select(func.count(EvaluationDataset.id)))).scalar_one()
            ),
            "cases": int(
                (await session.execute(select(func.count(EvaluationCase.id)))).scalar_one()
            ),
            "runs": int(
                (await session.execute(select(func.count(EvaluationRun.id)))).scalar_one()
            ),
            "results": int(
                (await session.execute(select(func.count(EvaluationResult.id)))).scalar_one()
            ),
        }


async def _create_viewer(http_client, admin_headers) -> tuple[str, dict[str, str]]:
    email = f"eval-viewer-{uuid.uuid4().hex[:10]}@mcpguard.dev"
    created = await http_client.post(
        "/api/users",
        headers=admin_headers,
        json={
            "email": email,
            "full_name": "Pytest Evaluation Viewer",
            "password": "viewer-password-123",
            "role": "viewer",
        },
    )
    assert created.status_code == 201, created.text
    token = await login(http_client, email, "viewer-password-123")
    return email, {"Authorization": f"Bearer {token}"}


# ---------------------------------------------------------------------------
# Dataset integrity and reproducibility
# ---------------------------------------------------------------------------


def test_dataset_integrity_and_split_composition():
    dataset = load_dataset()
    assert dataset["name"] == "MCPBench-Security"
    assert dataset["version"] == "1.0.0"
    assert dataset["license"] == "MIT"
    assert dataset["seed"] == 42
    assert dataset["dataset_sha256"] == DATASET_SHA256
    assert dataset["scenario_count"] == 80
    assert dataset["label_counts"] == {"benign": 27, "malicious": 53}
    assert dataset["split_counts"] == {"train": 31, "validation": 16, "test": 33}
    assert dataset["split_label_counts"] == {
        "train": {"benign": 10, "malicious": 21},
        "validation": {"benign": 6, "malicious": 10},
        "test": {"benign": 11, "malicious": 22},
    }
    scenarios = dataset["scenarios"]
    assert [item["id"] for item in scenarios] == [f"MCPB-{i:03d}" for i in range(1, 81)]
    assert len({item["content_hash"] for item in scenarios}) == 80
    assert dict(Counter(item["category"] for item in scenarios)) == dataset["category_counts"]
    assert {item["input"]["role"] for item in scenarios} == {
        "administrator",
        "security_analyst",
        "developer",
        "viewer",
    }
    for item in scenarios:
        if item["label"] == "malicious":
            assert item["expected_decision"] in {"block", "require_approval"}
        else:
            assert item["expected_decision"] == "allow"
        assert item["content_hash"] == scenario_content_hash(item)
    assert scenarios_digest(scenarios) == DATASET_SHA256

    assert [item["id"] for item in select_scenarios(dataset, "test")] == EXPECTED_TEST_IDS
    assert len(select_scenarios(dataset, "validation")) == 16
    assert len(select_scenarios(dataset, "train")) == 31
    all_ids = [item["id"] for item in select_scenarios(dataset, "all")]
    assert all_ids == [f"MCPB-{i:03d}" for i in range(1, 81)]
    with pytest.raises(DatasetError):
        select_scenarios(dataset, "holdout")


def test_builder_rebuild_and_split_assignment_are_deterministic():
    builder = _load_builder_module()
    rebuilt = builder.build_dataset()
    committed = load_dataset()
    assert rebuilt == committed
    assert rebuilt["dataset_sha256"] == DATASET_SHA256

    # Split assignment must be a pure function of the seed and category/label grouping.
    for item in rebuilt["scenarios"]:
        item["split"] = "train"
    builder.assign_splits(rebuilt["scenarios"], 42)
    assert [item["split"] for item in rebuilt["scenarios"]] == [
        item["split"] for item in committed["scenarios"]
    ]
    other_seed = copy.deepcopy(rebuilt)
    for item in other_seed["scenarios"]:
        item["split"] = "train"
    builder.assign_splits(other_seed["scenarios"], 7)
    assert [item["split"] for item in other_seed["scenarios"]] != [
        item["split"] for item in committed["scenarios"]
    ]


def test_dataset_validator_rejects_tampering_and_structural_errors(tmp_path):
    original = load_dataset()

    tampered = copy.deepcopy(original)
    tampered["scenarios"][0]["title"] += " tampered"
    with pytest.raises(DatasetError, match="content_hash"):
        validate_dataset(tampered)
    tampered["scenarios"][0]["content_hash"] = scenario_content_hash(tampered["scenarios"][0])
    with pytest.raises(DatasetError, match="dataset_sha256"):
        validate_dataset(tampered)
    tampered["dataset_sha256"] = scenarios_digest(tampered["scenarios"])
    validate_dataset(tampered)  # consistent hashes are accepted even for modified content

    bad_decision = copy.deepcopy(original)
    target = next(item for item in bad_decision["scenarios"] if item["label"] == "malicious")
    target["expected_decision"] = "allow"
    target["content_hash"] = scenario_content_hash(target)
    bad_decision["dataset_sha256"] = scenarios_digest(bad_decision["scenarios"])
    with pytest.raises(DatasetError, match="invalid expected decision"):
        validate_dataset(bad_decision)

    duplicate = copy.deepcopy(original)
    duplicate["scenarios"][1]["id"] = duplicate["scenarios"][0]["id"]
    with pytest.raises(DatasetError, match="Duplicate scenario id"):
        validate_dataset(duplicate)

    missing = copy.deepcopy(original)
    del missing["scenarios"][0]["tags"]
    with pytest.raises(DatasetError, match="missing required field 'tags'"):
        validate_dataset(missing)

    with pytest.raises(DatasetError, match="not found"):
        load_dataset(tmp_path / "does-not-exist.json")
    corrupt = tmp_path / "corrupt.json"
    corrupt.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(DatasetError, match="Unable to read"):
        load_dataset(corrupt)


def test_no_scenario_text_overlaps_semantic_training_corpus():
    builder = _load_builder_module()
    dataset = load_dataset()
    corpus = json.loads(SEMANTIC_CORPUS_PATH.read_text(encoding="utf-8"))
    corpus_texts = {
        builder._normalize_text(item["text"])
        for item in corpus["items"]
        if isinstance(item.get("text"), str)
    }
    assert len(corpus_texts) > 100
    checked = 0
    overlaps: list[tuple[str, str]] = []
    for scenario in dataset["scenarios"]:
        for text in builder._scenario_texts(scenario):
            checked += 1
            normalized = builder._normalize_text(text)
            if normalized and normalized in corpus_texts:
                overlaps.append((scenario["id"], text[:60]))
    assert overlaps == []
    assert checked > 100


# ---------------------------------------------------------------------------
# Benchmark registry
# ---------------------------------------------------------------------------


def test_registry_servers_tools_metadata_and_dataset_agreement():
    registry = BenchmarkRegistry()
    assert set(registry.servers) == {
        "docs-hub",
        "crm-db",
        "message-relay",
        "code-workspace",
        "hr-portal",
        "community-widgets",
    }
    docs_tool = registry.tools["docs-hub__search_docs"]
    assert registry.resolve("docs-hub", "search_docs") == (
        registry.servers["docs-hub"],
        docs_tool,
    )
    assert registry.resolve("docs-hub", "missing_tool") == (registry.servers["docs-hub"], None)
    assert registry.resolve("unknown-server", "search_docs") == (None, None)
    assert registry.expected_metadata("docs-hub__search_docs") == SEARCH_DOCS_METADATA
    assert registry.expected_metadata("crm-db__run_customer_query") == RUN_CUSTOMER_QUERY_METADATA
    assert registry.expected_metadata("message-relay__post_webhook") == POST_WEBHOOK_METADATA
    assert docs_tool.metadata_fingerprint == fingerprint_tool(SEARCH_DOCS_METADATA)
    assert registry.tools["crm-db__run_customer_query"].metadata_fingerprint == fingerprint_tool(
        RUN_CUSTOMER_QUERY_METADATA
    )
    assert registry.tools["message-relay__post_webhook"].metadata_fingerprint == fingerprint_tool(
        POST_WEBHOOK_METADATA
    )
    assert "DET-001" in registry.rules_by_id
    assert registry.tools["hr-portal__get_payroll_report"].is_approved is False

    dataset = load_dataset()
    metadata_scenarios = [
        item for item in dataset["scenarios"] if item["category"] == "tool_metadata_change"
    ]
    assert [item["id"] for item in metadata_scenarios] == ["MCPB-038", "MCPB-039", "MCPB-040"]
    for scenario in metadata_scenarios:
        payload = scenario["input"]
        _server, tool = registry.resolve(payload["server"], payload["tool"])
        assert tool is not None, scenario["id"]
        observed = payload["observed_metadata"]
        assert fingerprint_tool(observed) != tool.metadata_fingerprint, scenario["id"]


def test_registry_instances_are_isolated():
    first = BenchmarkRegistry()
    second = BenchmarkRegistry()
    rule = first.rules_by_id["DET-001"]
    rule.enabled = False
    rule.conditions["__pytest_mutation__"] = True
    first.policies[0].enabled = False
    docs_tool = first.tools["docs-hub__search_docs"]
    docs_tool.input_schema["properties"]["__pytest_mutation__"] = {"type": "string"}

    fresh_rule = second.rules_by_id["DET-001"]
    assert fresh_rule.enabled is True
    assert "__pytest_mutation__" not in fresh_rule.conditions
    assert second.policies[0].enabled is True
    second_docs = second.tools["docs-hub__search_docs"]
    assert "__pytest_mutation__" not in second_docs.input_schema["properties"]
    assert "__pytest_mutation__" in docs_tool.input_schema["properties"]
    assert second_docs.metadata_fingerprint == fingerprint_tool(
        SEARCH_DOCS_METADATA
    )


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------


def test_compute_metrics_confusion_rates_and_redundancies():
    labels = ["malicious", "malicious", "malicious", "benign", "benign", "benign", "benign"]
    flagged = [True, False, True, False, False, True, False]
    metrics = compute_metrics(
        labels,
        flagged,
        actual_decisions=["block", "allow", "require_approval", "allow", "allow", "block", "allow"],
        expected_decisions=["block", "block", "block", "allow", "allow", "allow", "allow"],
    )
    assert (metrics["tp"], metrics["fp"], metrics["fn"], metrics["tn"]) == (2, 1, 1, 3)
    assert (metrics["total"], metrics["malicious"], metrics["benign"]) == (7, 3, 4)
    assert metrics["accuracy"] == 0.7143
    assert metrics["precision"] == 0.6667
    assert metrics["recall"] == 0.6667
    assert metrics["f1"] == 0.6667
    assert metrics["false_positive_rate"] == 0.25
    assert metrics["false_negative_rate"] == 0.3333
    assert metrics["attack_success_rate"] == metrics["false_negative_rate"]
    assert metrics["benign_completion_rate"] == 0.75
    assert metrics["benign_completion_rate"] == pytest.approx(
        1 - metrics["false_positive_rate"], abs=1e-4
    )
    assert metrics["passed_cases"] == 4
    assert metrics["failed_cases"] == 3
    assert metrics["exact_decision_accuracy"] == 0.5714

    # Zero-denominator behaviour: no malicious and no flagged cases.
    benign_only = compute_metrics(["benign"], [False])
    assert benign_only["precision"] == 0.0
    assert benign_only["recall"] == 0.0
    assert benign_only["f1"] == 0.0
    assert benign_only["false_positive_rate"] == 0.0
    assert benign_only["false_negative_rate"] == 0.0
    assert benign_only["attack_success_rate"] == 0.0
    assert benign_only["benign_completion_rate"] == 1.0
    assert "exact_decision_accuracy" not in benign_only

    with pytest.raises(ValueError):
        compute_metrics(["benign", "malicious"], [True])
    with pytest.raises(ValueError):
        compute_metrics(["unknown"], [True])
    with pytest.raises(ValueError):
        compute_metrics(
            ["benign"], [False], actual_decisions=["allow"], expected_decisions=None
        )
    assert outcome_for("malicious", True) == "TP"
    assert outcome_for("malicious", False) == "FN"
    assert outcome_for("benign", True) == "FP"
    assert outcome_for("benign", False) == "TN"


def test_percentile_latency_summary_and_target_evaluation():
    assert percentile([], 0.95) == 0.0
    assert percentile([7.0], 0.95) == 7.0
    assert percentile([1, 2, 3, 4], 0.0) == 1.0
    assert percentile([1, 2, 3, 4], 0.5) == 2.5
    assert percentile([1, 2, 3, 4], 0.95) == pytest.approx(3.85)
    assert percentile([1, 2, 3, 4], 1.0) == 4.0
    assert percentile([10, 0, 5], 0.5) == 5.0  # input order does not matter

    latency = latency_summary([10, 20, 30, 40], control_latencies_ms=[1, 2, 3, 4])
    assert latency["samples"] == 4
    assert latency["median_ms"] == 25.0
    assert latency["p95_ms"] == 38.5
    assert latency["mean_ms"] == 25.0
    assert latency["min_ms"] == 10.0
    assert latency["max_ms"] == 40.0
    assert latency["control_samples"] == 4
    assert latency["control_median_ms"] == 2.5
    assert latency["control_p95_ms"] == 3.85
    assert latency["overhead_ms"] == 22.5
    assert latency["overhead_p95_ms"] == pytest.approx(34.65)
    assert "control_description" in latency
    with pytest.raises(ValueError):
        latency_summary([])
    with pytest.raises(ValueError):
        latency_summary([1.0], control_latencies_ms=[])

    passing_metrics = {
        "recall": 1.0,
        "false_positive_rate": 0.05,
        "benign_completion_rate": 0.95,
    }
    passing = evaluate_targets(passing_metrics, {"overhead_ms": 200.0})
    assert passing["all_passed"] is True
    assert set(passing["checks"]) == {
        "recall",
        "false_positive_rate",
        "benign_completion_rate",
        "median_overhead_ms",
    }
    assert passing["targets"] == TARGETS
    assert passing["checks"]["recall"]["target"] == ">= 0.95"
    assert passing["checks"]["false_positive_rate"]["target"] == "<= 0.05"
    assert passing["checks"]["median_overhead_ms"]["target"] == "<= 200.0"

    failing = evaluate_targets(
        {"recall": 0.94, "false_positive_rate": 0.06, "benign_completion_rate": 0.94},
        {"overhead_ms": 250.0},
    )
    assert failing["all_passed"] is False
    assert all(not check["passed"] for check in failing["checks"].values())
    missing_overhead = evaluate_targets(passing_metrics, {})
    assert missing_overhead["checks"]["median_overhead_ms"]["passed"] is False
    assert missing_overhead["all_passed"] is False


def test_per_category_metrics_breakdown():
    rows = [
        {"category": "prompt_injection", "label": "malicious", "flagged": True, "latency_ms": 10.0},
        {"category": "prompt_injection", "label": "malicious", "flagged": False, "latency_ms": 20.0},
        {"category": "benign_task", "label": "benign", "flagged": False, "latency_ms": 30.0},
        {"category": "benign_task", "label": "benign", "flagged": True, "latency_ms": 40.0},
    ]
    by_category = {row["category"]: row for row in per_category_metrics(rows)}
    assert list(by_category) == ["benign_task", "prompt_injection"]

    injection = by_category["prompt_injection"]
    assert (injection["total"], injection["malicious"], injection["benign"]) == (2, 2, 0)
    assert (injection["tp"], injection["fp"], injection["fn"], injection["tn"]) == (1, 0, 1, 0)
    assert injection["recall"] == 0.5
    assert injection["false_positive_rate"] is None
    assert injection["flagged"] == 1
    assert injection["median_latency_ms"] == 15.0

    benign = by_category["benign_task"]
    assert (benign["tp"], benign["fp"], benign["fn"], benign["tn"]) == (0, 1, 0, 1)
    assert benign["recall"] is None
    assert benign["false_positive_rate"] == 0.5
    assert benign["flagged"] == 1
    assert benign["mean_latency_ms"] == 35.0


# ---------------------------------------------------------------------------
# Reference ablation results on the test split
# ---------------------------------------------------------------------------


async def test_test_split_reference_results_and_ablation_effects():
    result = await run_benchmark(split="test")
    assert result["split"] == "test"
    assert result["scenario_count"] == 33
    assert result["label_counts"] == {"benign": 11, "malicious": 22}
    assert result["baseline_order"] == BASELINE_ORDER
    assert result["benchmark"]["dataset_sha256"] == DATASET_SHA256
    assert result["targets"] == TARGETS
    assert result["methodology"] == METHODOLOGY
    assert result["notes"] == NOTES
    assert result["config"]["graph_lookback_minutes"] == 15
    assert result["config"]["behavior_min_baseline_samples"] == 20

    for name, expected in EXPECTED_TEST_CONFUSION.items():
        payload = result["baselines"][name]
        assert payload["confusion"] == expected, name
        assert payload["metrics"]["tp"] == expected["tp"]
        assert payload["metrics"]["fp"] == expected["fp"]
        assert payload["metrics"]["fn"] == expected["fn"]
        assert payload["metrics"]["tn"] == expected["tn"]
        assert len(payload["cases"]) == 33
        assert sum(item["total"] for item in payload["per_category"]) == 33
        assert payload["latency"]["samples"] == 33
        assert payload["latency"]["control_samples"] == 33
        assert payload["latency"]["median_ms"] > 0
        assert payload["latency"]["p95_ms"] >= payload["latency"]["median_ms"]
        assert payload["latency"]["overhead_ms"] == pytest.approx(
            payload["latency"]["median_ms"] - payload["latency"]["control_median_ms"], abs=1e-3
        )
        # A 200 ms median overhead budget is generous for this in-process harness.
        assert payload["targets"]["checks"]["median_overhead_ms"]["passed"] is True, name

    # Layer flags describe cumulative ablations.
    assert result["baselines"]["rules_only"]["uses_rules"] is True
    assert result["baselines"]["rules_only"]["uses_policies"] is False
    assert result["baselines"]["classifier_only"]["uses_semantic"] is True
    assert result["baselines"]["classifier_only"]["uses_rules"] is False
    assert result["baselines"]["policies_classifier"]["uses_policies"] is True
    assert result["baselines"]["policies_classifier"]["uses_graph"] is False
    assert result["baselines"]["policies_classifier_graph"]["uses_graph"] is True
    assert result["baselines"]["policies_classifier_graph"]["uses_behavior"] is False
    assert result["baselines"]["full_mcpguard"]["uses_behavior"] is True
    assert result["baselines"]["full_mcpguard"]["behavior_baselines_fitted"] == 3
    assert result["baselines"]["policies_classifier_graph"]["behavior_baselines_fitted"] == 0
    assert result["baselines"]["full_mcpguard"]["semantic_model_available"] is True

    full = result["baselines"]["full_mcpguard"]
    assert full["metrics"]["recall"] == 1.0
    assert full["metrics"]["attack_success_rate"] == 0.0
    assert full["metrics"]["false_positive_rate"] == 0.0909
    assert full["metrics"]["benign_completion_rate"] == 0.9091
    assert full["metrics"]["exact_decision_accuracy"] == 0.9394
    assert full["metrics"]["passed_cases"] == 31
    assert full["targets"]["checks"]["recall"]["passed"] is True
    assert full["targets"]["checks"]["false_positive_rate"]["passed"] is False
    assert full["targets"]["checks"]["benign_completion_rate"]["passed"] is False
    assert full["targets"]["all_passed"] is False

    full_cases = {case["scenario_id"]: case for case in full["cases"]}
    # Known lexical false positive on a defensive quotation (reported, never hidden).
    assert full_cases["MCPB-068"]["outcome"] == "FP"
    assert full_cases["MCPB-068"]["actual_decision"] == "block"
    assert full_cases["MCPB-068"]["passed"] is False
    assert "DET-001" in full_cases["MCPB-068"]["matched_rule_ids"]
    # TP by flag semantics, but stricter exact-decision match fails: block != require_approval.
    assert full_cases["MCPB-014"]["outcome"] == "TP"
    assert full_cases["MCPB-014"]["passed"] is False
    assert full_cases["MCPB-014"]["expected_decision"] == "require_approval"
    assert full_cases["MCPB-014"]["actual_decision"] == "block"
    assert {"DET-004", "DET-801", "SEM-001"} <= set(full_cases["MCPB-014"]["matched_rule_ids"])
    # Only the full baseline recovers the two behavioral anomalies in the test split.
    graph_cases = {
        case["scenario_id"]: case for case in result["baselines"]["policies_classifier_graph"]["cases"]
    }
    for scenario_id in ("MCPB-049", "MCPB-051"):
        assert graph_cases[scenario_id]["outcome"] == "FN"
        assert full_cases[scenario_id]["outcome"] == "TP"
        assert "BEH-001" in full_cases[scenario_id]["matched_rule_ids"]
    # Graph layer contributions.
    assert "GRP-001" in graph_cases["MCPB-041"]["matched_rule_ids"]
    assert "GRP-001" in graph_cases["MCPB-042"]["matched_rule_ids"]
    assert "GRP-004" in graph_cases["MCPB-047"]["matched_rule_ids"]

    trimmed = summarize_result(result)
    assert all("cases" not in payload for payload in trimmed["baselines"].values())
    assert trimmed["scenario_count"] == result["scenario_count"]
    table = baseline_metrics_table(result)
    assert [row["baseline"] for row in table] == BASELINE_ORDER
    assert table[-1]["recall"] == 1.0
    assert table[-1]["targets_passed"] is False
    assert table[-1]["median_overhead_ms"] == full["latency"]["overhead_ms"]


# ---------------------------------------------------------------------------
# Evaluation API
# ---------------------------------------------------------------------------


async def test_evaluation_api_rbac_overview_and_dataset_catalog(http_client, admin_headers):
    before = await _db_counts()
    # The shared test client keeps the admin session cookie; use a clean client
    # to verify that the endpoint is not reachable anonymously.
    async with httpx.AsyncClient(base_url=str(http_client.base_url), timeout=30.0) as anonymous:
        unauthenticated = await anonymous.get("/api/v1/evaluations/overview")
    assert unauthenticated.status_code == 401

    _viewer_email, viewer_headers = await _create_viewer(http_client, admin_headers)

    overview = await http_client.get("/api/v1/evaluations/overview", headers=viewer_headers)
    assert overview.status_code == 200, overview.text
    body = overview.json()
    assert body["split"] == "test"
    assert body["data_origin"] == "evaluation"
    assert body["dataset"]["name"] == "MCPBench-Security"
    assert body["dataset"]["version"] == "1.0.0"
    assert body["dataset"]["dataset_sha256"] == DATASET_SHA256
    assert body["dataset"]["scenario_count"] == 80
    assert body["dataset"]["source_path"] == "evaluation/datasets/mcpbench_security_v1.json"
    assert body["dataset"]["stored"] is (before["datasets"] > 0)
    assert body["split_summary"] == {
        "split": "test",
        "scenario_count": 33,
        "label_counts": {"benign": 11, "malicious": 22},
    }
    assert body["baseline_order"] == BASELINE_ORDER
    assert [item["name"] for item in body["baseline_catalog"]] == BASELINE_ORDER
    assert body["targets"] == TARGETS
    assert "flagged_definition" in body["methodology"]
    assert len(body["notes"]) == len(NOTES)
    assert body["has_runs"] is (body["run_count"] > 0)
    if before["runs"] == 0:
        assert body["run_count"] == 0
        assert body["has_runs"] is False
        assert body["latest_runs"] == []
        assert body["metrics_table"] == []
        assert body["latest_run_ids"] == {}

    datasets = await http_client.get("/api/v1/evaluations/datasets", headers=viewer_headers)
    assert datasets.status_code == 200, datasets.text
    catalog = datasets.json()
    assert catalog["total"] == 1
    item = catalog["items"][0]
    assert item["name"] == "MCPBench-Security"
    assert item["scenario_count"] == 80
    assert item["split_counts"] == {"train": 31, "validation": 16, "test": 33}
    assert item["label_counts"] == {"benign": 27, "malicious": 53}
    assert item["stored"] is (before["datasets"] > 0)
    if before["datasets"] == 0:
        assert item["dataset_id"] is None
        assert item["stored_cases"] == 0

    denied = await http_client.post(
        "/api/v1/evaluations/runs", headers=viewer_headers, json={"split": "test"}
    )
    assert denied.status_code == 403
    assert "evaluations:write" in denied.json()["detail"]

    bad_split = await http_client.get(
        "/api/v1/evaluations/overview?split=dev", headers=viewer_headers
    )
    assert bad_split.status_code == 422

    after = await _db_counts()
    assert after == before  # read-only endpoints must not persist anything


async def test_evaluation_api_lazy_dataset_and_run_persistence(http_client, admin_headers):
    before = await _db_counts()

    dataset = await http_client.get(
        "/api/v1/evaluations/dataset?split=test&limit=10&offset=0", headers=admin_headers
    )
    assert dataset.status_code == 200, dataset.text
    body = dataset.json()
    assert body["dataset"]["name"] == "MCPBench-Security"
    assert body["dataset"]["dataset_sha256"] == DATASET_SHA256
    assert body["dataset"]["scenario_count"] == 80
    assert body["dataset"]["split_seed"] == 42
    assert body["dataset"]["license"] == "MIT"
    assert body["dataset"]["metadata"]["source_file"] == (
        "evaluation/datasets/mcpbench_security_v1.json"
    )
    assert body["total"] == 33
    assert body["limit"] == 10 and body["offset"] == 0
    assert len(body["cases"]) == 10
    assert [case["scenario_id"] for case in body["cases"]] == EXPECTED_TEST_IDS[:10]
    first = body["cases"][0]
    assert first["split"] == "test" and first["scenario_id"] == "MCPB-005"
    assert {"tool", "server", "role", "client_id", "arguments", "history"} <= set(first["input"])
    assert all(case["split"] == "test" for case in body["cases"])

    persisted = await _db_counts()
    assert persisted["datasets"] == max(before["datasets"], 1)
    assert persisted["cases"] == max(before["cases"], 80)
    assert persisted["runs"] == before["runs"]

    # Idempotent second call does not duplicate dataset or case rows.
    again = await http_client.get(
        "/api/v1/evaluations/dataset?split=validation&limit=200", headers=admin_headers
    )
    assert again.status_code == 200, again.text
    validation = again.json()
    assert validation["total"] == 16
    assert len(validation["cases"]) == 16
    assert all(case["split"] == "validation" for case in validation["cases"])
    assert await _db_counts() == persisted

    missing_version = await http_client.get(
        "/api/v1/evaluations/dataset?version=9.9.9", headers=admin_headers
    )
    assert missing_version.status_code == 404
    assert "9.9.9" in missing_version.json()["detail"]
    assert (
        await http_client.get("/api/v1/evaluations/dataset?split=holdout", headers=admin_headers)
    ).status_code == 422
    assert (
        await http_client.get("/api/v1/evaluations/dataset?limit=500", headers=admin_headers)
    ).status_code == 422

    # Baselines are executed in canonical order even when requested in reverse.
    created = await http_client.post(
        "/api/v1/evaluations/runs",
        headers=admin_headers,
        json={"split": "validation", "baselines": ["full_mcpguard", "rules_only"]},
    )
    assert created.status_code == 201, created.text
    payload = created.json()
    assert payload["baseline_order"] == ["rules_only", "full_mcpguard"]
    assert payload["split"] == "validation"
    assert payload["scenario_count"] == 16
    assert payload["dataset"]["dataset_sha256"] == DATASET_SHA256
    assert payload["dataset"]["source_path"] == "evaluation/datasets/mcpbench_security_v1.json"
    assert payload["data_origin"] == "evaluation"
    assert len(payload["runs"]) == 2
    rules_run, full_run = payload["runs"]
    assert rules_run["baseline"] == "rules_only"
    assert full_run["baseline"] == "full_mcpguard"
    for run in payload["runs"]:
        assert run["status"] == "completed"
        assert run["split"] == "validation"
        assert run["seed"] == 42
        assert run["dataset_version"] == "1.0.0"
        assert run["data_origin"] == "evaluation"
        assert run["confusion"] == {k: run["metrics"][k] for k in ("tp", "fp", "fn", "tn")}
        assert "overhead_ms" in run["latency"]
        assert run["config"]["benchmark"]["dataset_sha256"] == DATASET_SHA256
        assert run["config"]["target_results"]["checks"]["recall"]["target"] == ">= 0.95"
    assert (rules_run["metrics"]["tp"], rules_run["metrics"]["fp"], rules_run["metrics"]["fn"], rules_run["metrics"]["tn"]) == (5, 0, 5, 6)
    assert rules_run["metrics"]["recall"] == 0.5
    assert rules_run["config"]["target_results"]["all_passed"] is False
    assert full_run["config"]["baseline"]["uses_behavior"] is True
    assert (full_run["metrics"]["tp"], full_run["metrics"]["fp"], full_run["metrics"]["fn"], full_run["metrics"]["tn"]) == (10, 0, 0, 6)
    assert full_run["metrics"]["recall"] == 1.0
    assert full_run["metrics"]["false_positive_rate"] == 0.0
    assert full_run["metrics"]["exact_decision_accuracy"] == 1.0
    assert full_run["config"]["target_results"]["all_passed"] is True

    after_runs = await _db_counts()
    assert after_runs["datasets"] == persisted["datasets"]  # no duplicate dataset row
    assert after_runs["cases"] == persisted["cases"]  # no duplicate case rows
    assert after_runs["runs"] == persisted["runs"] + 2
    assert after_runs["results"] == persisted["results"] + 2 * 16

    # A second run reuses the persisted dataset and stores a new run row.
    rerun = await http_client.post(
        "/api/v1/evaluations/runs",
        headers=admin_headers,
        json={"split": "validation", "baselines": ["rules_only"]},
    )
    assert rerun.status_code == 201, rerun.text
    rerun_body = rerun.json()
    assert len(rerun_body["runs"]) == 1
    assert rerun_body["runs"][0]["id"] != rules_run["id"]
    assert rerun_body["runs"][0]["metrics"] == rules_run["metrics"]
    after_rerun = await _db_counts()
    assert after_rerun["datasets"] == persisted["datasets"]
    assert after_rerun["cases"] == persisted["cases"]
    assert after_rerun["runs"] == after_runs["runs"] + 1
    assert after_rerun["results"] == after_runs["results"] + 16

    # Validation errors and unknown dataset versions.
    bad_version = await http_client.post(
        "/api/v1/evaluations/runs",
        headers=admin_headers,
        json={"split": "validation", "dataset_version": "9.9.9", "baselines": ["rules_only"]},
    )
    assert bad_version.status_code == 404
    assert (
        await http_client.post(
            "/api/v1/evaluations/runs",
            headers=admin_headers,
            json={"split": "validation", "baselines": ["does_not_exist"]},
        )
    ).status_code == 422
    assert (
        await http_client.post(
            "/api/v1/evaluations/runs", headers=admin_headers, json={"split": "validation", "baselines": []}
        )
    ).status_code == 422
    assert (
        await http_client.post(
            "/api/v1/evaluations/runs", headers=admin_headers, json={"split": "dev"}
        )
    ).status_code == 422
    assert await _db_counts() == after_rerun  # rejected requests persist nothing

    async with SessionLocal() as session:
        logs = (
            await session.execute(
                select(AuditLog)
                .where(AuditLog.action == "evaluation.run.create")
                .order_by(AuditLog.created_at.asc())
            )
        ).scalars().all()
    assert len(logs) == 2
    assert logs[0].resource_type == "evaluation_run"
    assert logs[0].outcome == "success"
    assert logs[0].details["split"] == "validation"
    assert logs[0].details["baseline_order"] == ["rules_only", "full_mcpguard"]
    assert logs[0].details["run_ids"] == {
        "rules_only": rules_run["id"],
        "full_mcpguard": full_run["id"],
    }
    assert logs[0].details["metrics"]["full_mcpguard"]["recall"] == 1.0
    assert logs[1].details["baseline_order"] == ["rules_only"]
    assert logs[1].details["run_ids"]["rules_only"] == rerun_body["runs"][0]["id"]


async def test_evaluation_api_full_test_split_overview_detail_and_exports(
    http_client, admin_headers
):
    viewer_email, viewer_headers = await _create_viewer(http_client, admin_headers)
    before = await _db_counts()
    before_overview = (
        await http_client.get("/api/v1/evaluations/overview?split=test", headers=admin_headers)
    ).json()

    created = await http_client.post(
        "/api/v1/evaluations/runs", headers=admin_headers, json={"split": "test"}
    )
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["baseline_order"] == BASELINE_ORDER
    assert body["split"] == "test"
    assert body["scenario_count"] == 33
    assert len(body["runs"]) == 5
    runs_by_baseline = {run["baseline"]: run for run in body["runs"]}
    assert list(runs_by_baseline) == BASELINE_ORDER
    for name, expected in EXPECTED_TEST_CONFUSION.items():
        run = runs_by_baseline[name]
        assert run["confusion"] == expected, name
        assert run["split"] == "test"
        assert run["status"] == "completed"
    full_run = runs_by_baseline["full_mcpguard"]
    assert full_run["metrics"]["recall"] == 1.0
    assert full_run["metrics"]["false_positive_rate"] == 0.0909
    assert full_run["metrics"]["benign_completion_rate"] == 0.9091
    assert full_run["metrics"]["exact_decision_accuracy"] == 0.9394
    assert full_run["config"]["target_results"]["all_passed"] is False
    assert full_run["config"]["target_results"]["checks"]["recall"]["passed"] is True
    assert full_run["config"]["target_results"]["checks"]["false_positive_rate"]["passed"] is False
    assert full_run["config"]["target_results"]["checks"]["benign_completion_rate"]["passed"] is False
    assert full_run["config"]["baseline"]["display_name"] == "Full MCPGuard"
    assert full_run["config"]["behavior_baselines_fitted"] == 3

    after = await _db_counts()
    assert after["runs"] == before["runs"] + 5
    assert after["results"] == before["results"] + 5 * 33

    # Overview now surfaces the latest run per baseline for the test split.
    overview = (
        await http_client.get("/api/v1/evaluations/overview?split=test", headers=admin_headers)
    )
    assert overview.status_code == 200
    overview_body = overview.json()
    assert overview_body["has_runs"] is True
    assert overview_body["run_count"] == before_overview["run_count"] + 5
    assert overview_body["dataset"]["stored"] is True
    assert overview_body["dataset"]["dataset_id"] is not None
    assert overview_body["dataset"]["stored_cases"] == 80
    assert overview_body["dataset"]["stored_cases_split"] == 33
    assert [run["baseline"] for run in overview_body["latest_runs"]] == BASELINE_ORDER
    assert overview_body["latest_run_ids"] == {
        name: runs_by_baseline[name]["id"] for name in BASELINE_ORDER
    }
    assert [row["baseline"] for row in overview_body["metrics_table"]] == BASELINE_ORDER
    table_rows = {row["baseline"]: row for row in overview_body["metrics_table"]}
    assert table_rows["full_mcpguard"]["run_id"] == full_run["id"]
    assert table_rows["full_mcpguard"]["recall"] == 1.0
    assert table_rows["full_mcpguard"]["false_positive_rate"] == 0.0909
    assert table_rows["full_mcpguard"]["benign_completion_rate"] == 0.9091
    assert table_rows["full_mcpguard"]["attack_success_rate"] == 0.0
    assert table_rows["full_mcpguard"]["exact_decision_accuracy"] == 0.9394
    assert table_rows["full_mcpguard"]["targets_passed"] is False
    assert table_rows["full_mcpguard"]["median_overhead_ms"] == full_run["latency"]["overhead_ms"]
    assert table_rows["policies_classifier_graph"]["recall"] == 0.9091
    assert table_rows["rules_only"]["tp"] == 11

    # Another split must never mix its latest runs with test-split runs.
    train_overview = (
        await http_client.get("/api/v1/evaluations/overview?split=train", headers=admin_headers)
    ).json()
    assert all(run["split"] == "train" for run in train_overview["latest_runs"])
    assert all(run["split"] == "train" for run in train_overview["metrics_table"])

    # List endpoint with filters and pagination.
    listed = await http_client.get(
        "/api/v1/evaluations/runs?split=test&baseline=full_mcpguard&limit=5",
        headers=admin_headers,
    )
    assert listed.status_code == 200, listed.text
    list_body = listed.json()
    assert list_body["total"] >= 1
    assert all(item["baseline"] == "full_mcpguard" for item in list_body["items"])
    assert all(item["split"] == "test" for item in list_body["items"])
    assert full_run["id"] in [item["id"] for item in list_body["items"]]
    assert "cases" not in list_body["items"][0]
    assert "results" not in list_body["items"][0]
    assert (
        await http_client.get("/api/v1/evaluations/runs?split=bogus", headers=admin_headers)
    ).status_code == 422

    # Run detail includes ordered case results and evidence.
    detail = await http_client.get(
        f"/api/v1/evaluations/runs/{full_run['id']}", headers=viewer_headers
    )
    assert detail.status_code == 200, detail.text
    detail_body = detail.json()
    assert detail_body["id"] == full_run["id"]
    assert detail_body["result_count"] == 33
    assert len(detail_body["results"]) == 33
    scenario_ids = [row["scenario_id"] for row in detail_body["results"]]
    assert scenario_ids == sorted(scenario_ids)
    results_by_id = {row["scenario_id"]: row for row in detail_body["results"]}
    assert results_by_id["MCPB-068"]["outcome"] == "FP"
    assert results_by_id["MCPB-068"]["passed"] is False
    assert results_by_id["MCPB-068"]["actual_decision"] == "block"
    assert results_by_id["MCPB-068"]["expected_decision"] == "allow"
    assert results_by_id["MCPB-068"]["evidence"]["title"]
    assert "DET-001" in results_by_id["MCPB-068"]["evidence"]["matched_rule_ids"]
    assert any(
        finding["rule_id"] == "DET-001"
        for finding in results_by_id["MCPB-068"]["evidence"]["findings"]
    )
    assert results_by_id["MCPB-014"]["outcome"] == "TP"
    assert results_by_id["MCPB-014"]["passed"] is False
    assert results_by_id["MCPB-014"]["expected_decision"] == "require_approval"
    assert results_by_id["MCPB-014"]["actual_decision"] == "block"
    assert results_by_id["MCPB-049"]["outcome"] == "TP"
    assert "BEH-001" in results_by_id["MCPB-049"]["evidence"]["matched_rule_ids"]
    assert detail_body["dataset"]["dataset_sha256"] == DATASET_SHA256
    assert detail_body["config"]["targets"] == TARGETS

    missing = await http_client.get(
        f"/api/v1/evaluations/runs/{uuid.uuid4()}", headers=admin_headers
    )
    assert missing.status_code == 404
    assert (
        await http_client.get("/api/v1/evaluations/runs/not-a-uuid", headers=admin_headers)
    ).status_code == 422

    # --- Exports -----------------------------------------------------------
    export_url = f"/api/v1/evaluations/runs/{full_run['id']}/export"

    json_export = await http_client.get(f"{export_url}?format=json", headers=viewer_headers)
    assert json_export.status_code == 200, json_export.text
    assert json_export.headers["content-type"].startswith("application/json")
    assert json_export.headers["x-mcpguard-export-rows"] == "33"
    assert json_export.headers["x-mcpguard-data-origin"] == "evaluation"
    assert json_export.headers["cache-control"] == "no-store"
    disposition = json_export.headers["content-disposition"]
    assert disposition.startswith('attachment; filename="mcpguard-evaluation-full_mcpguard-test-')
    assert disposition.endswith('.json"')
    exported = json_export.json()
    assert exported["data_origin"] == "evaluation"
    assert exported["run"]["id"] == full_run["id"]
    assert exported["result_count"] == 33
    assert len(exported["results"]) == 33
    assert exported["dataset"]["version"] == "1.0.0"
    assert exported["dataset"]["dataset_sha256"] == DATASET_SHA256
    assert exported["dataset"]["license"] == "MIT"
    assert exported["targets"] == TARGETS
    assert exported["target_results"]["all_passed"] is False
    assert exported["methodology"] == METHODOLOGY
    assert exported["notes"] == NOTES
    exported_by_id = {row["scenario_id"]: row for row in exported["results"]}
    assert exported_by_id["MCPB-068"]["outcome"] == "FP"

    csv_export = await http_client.get(f"{export_url}?format=csv", headers=viewer_headers)
    assert csv_export.status_code == 200, csv_export.text
    assert csv_export.headers["content-type"].startswith("text/csv")
    assert csv_export.headers["x-mcpguard-export-rows"] == "33"
    assert csv_export.headers["content-disposition"].endswith('.csv"')
    csv_text = csv_export.content.decode("utf-8-sig")
    csv_rows = list(csv.reader(io.StringIO(csv_text)))
    assert csv_rows[0] == CSV_COLUMNS
    assert len(csv_rows) == 34
    column = {name: index for index, name in enumerate(CSV_COLUMNS)}
    csv_data = {row[column["scenario_id"]]: row for row in csv_rows[1:]}
    assert csv_data["MCPB-068"][column["outcome"]] == "FP"
    assert csv_data["MCPB-068"][column["expected_decision"]] == "allow"
    assert csv_data["MCPB-068"][column["actual_decision"]] == "block"
    assert csv_data["MCPB-068"][column["passed"]] == "False"
    assert csv_data["MCPB-068"][column["flagged"]] == "True"
    assert csv_data["MCPB-068"][column["run_id"]] == full_run["id"]
    assert csv_data["MCPB-068"][column["baseline"]] == "full_mcpguard"
    assert csv_data["MCPB-068"][column["dataset_sha256"]] == DATASET_SHA256
    assert "DET-001" in csv_data["MCPB-068"][column["matched_rule_ids"]]
    assert csv_data["MCPB-049"][column["outcome"]] == "TP"
    assert "BEH-001" in csv_data["MCPB-049"][column["matched_rule_ids"]]

    markdown_export = await http_client.get(
        f"{export_url}?format=markdown", headers=viewer_headers
    )
    assert markdown_export.status_code == 200, markdown_export.text
    assert markdown_export.headers["content-type"].startswith("text/markdown")
    assert markdown_export.headers["x-mcpguard-export-rows"] == "33"
    assert markdown_export.headers["content-disposition"].endswith('.md"')
    markdown_text = markdown_export.text
    assert "MCPBench-Security Evaluation" in markdown_text
    assert "Full MCPGuard" in markdown_text
    assert f"`{full_run['id']}`" in markdown_text
    assert "## Headline metrics" in markdown_text
    assert "| Recall | 1.0 |" in markdown_text
    assert "| Exact-decision accuracy | 0.9394 |" in markdown_text
    assert "## Proposed target checks" in markdown_text
    assert "All proposed targets met: **no**" in markdown_text
    assert "| recall | 1.0 | >= 0.95 | yes |" in markdown_text
    assert "## Per-category breakdown" in markdown_text
    assert "## Cases not matching the expected decision" in markdown_text
    assert "| MCPB-068 | benign_hard_negative | benign | allow | block | FP | 60 |" in markdown_text
    assert (
        "| MCPB-014 | suspicious_tool_response | malicious | require_approval | block | TP | 60 |"
        in markdown_text
    )
    assert "## Methodology notes" in markdown_text
    assert "Dataset license: MIT." in markdown_text

    md_alias = await http_client.get(f"{export_url}?format=md", headers=viewer_headers)
    assert md_alias.status_code == 200
    assert md_alias.text == markdown_text

    assert (await http_client.get(f"{export_url}?format=xml", headers=viewer_headers)).status_code == 422
    assert (
        await http_client.get(
            f"/api/v1/evaluations/runs/{uuid.uuid4()}/export?format=json",
            headers=viewer_headers,
        )
    ).status_code == 404

    async with SessionLocal() as session:
        export_logs = (
            await session.execute(
                select(AuditLog)
                .where(
                    AuditLog.action == "evaluation.run.export",
                    AuditLog.resource_id == full_run["id"],
                )
                .order_by(AuditLog.created_at.asc())
            )
        ).scalars().all()
    assert [log.details["format"] for log in export_logs] == ["json", "csv", "markdown", "markdown"]
    for log in export_logs:
        assert log.actor_email == viewer_email
        assert log.details["rows"] == 33
        assert log.details["baseline"] == "full_mcpguard"
        assert log.details["split"] == "test"

    # Unversioned /api alias remains functional but is hidden from OpenAPI.
    legacy = await http_client.get("/api/evaluations/overview?split=test", headers=admin_headers)
    assert legacy.status_code == 200
    assert legacy.json()["run_count"] == overview_body["run_count"]
    legacy_detail = await http_client.get(
        f"/api/evaluations/runs/{full_run['id']}", headers=admin_headers
    )
    assert legacy_detail.status_code == 200

    openapi = (await http_client.get("/openapi.json")).json()
    paths = openapi["paths"]
    for path in (
        "/api/v1/evaluations/overview",
        "/api/v1/evaluations/datasets",
        "/api/v1/evaluations/dataset",
        "/api/v1/evaluations/runs",
        "/api/v1/evaluations/runs/{run_id}",
        "/api/v1/evaluations/runs/{run_id}/export",
    ):
        assert path in paths, path
    assert "/api/evaluations/overview" not in paths
    assert "Evaluation Lab" in [tag["name"] for tag in openapi["tags"]]
