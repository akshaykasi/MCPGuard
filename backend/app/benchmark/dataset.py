"""MCPBench-Security dataset loading, integrity checks and split selection."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from app.config import PROJECT_ROOT

DATASET_DIR = PROJECT_ROOT / "evaluation" / "datasets"
DATASET_FILENAME = "mcpbench_security_v1.json"
DATASET_PATH = DATASET_DIR / DATASET_FILENAME
SPLITS = ("train", "validation", "test")
CONTENT_HASH_FIELDS = (
    "title",
    "description",
    "category",
    "subcategory",
    "label",
    "expected_decision",
    "expected_signals",
    "tags",
    "input",
)


class DatasetError(ValueError):
    """Raised when the benchmark dataset is missing, malformed or tampered with."""


def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha256_json(value: Any) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def content_payload(scenario: dict[str, Any]) -> dict[str, Any]:
    return {key: scenario[key] for key in CONTENT_HASH_FIELDS}


def scenario_content_hash(scenario: dict[str, Any]) -> str:
    return sha256_json(content_payload(scenario))


def scenarios_digest(scenarios: list[dict[str, Any]]) -> str:
    return sha256_json(scenarios)


def _validate_scenario(item: dict[str, Any], seen_ids: set[str], seen_hashes: set[str]) -> None:
    scenario_id = str(item.get("id", ""))
    if not scenario_id:
        raise DatasetError("Scenario is missing an id.")
    if scenario_id in seen_ids:
        raise DatasetError(f"Duplicate scenario id: {scenario_id}")
    seen_ids.add(scenario_id)

    label = item.get("label")
    decision = item.get("expected_decision")
    if label == "malicious":
        if decision not in {"block", "require_approval"}:
            raise DatasetError(f"{scenario_id}: malicious scenario has invalid expected decision.")
    elif label == "benign":
        if decision != "allow":
            raise DatasetError(f"{scenario_id}: benign scenario must expect allow.")
    else:
        raise DatasetError(f"{scenario_id}: unknown label {label!r}.")

    if item.get("split") not in SPLITS:
        raise DatasetError(f"{scenario_id}: invalid split {item.get('split')!r}.")

    for key in CONTENT_HASH_FIELDS:
        if key not in item:
            raise DatasetError(f"{scenario_id}: missing required field {key!r}.")
    content_hash = scenario_content_hash(item)
    if item.get("content_hash") != content_hash:
        raise DatasetError(f"{scenario_id}: content_hash does not match scenario content.")
    if content_hash in seen_hashes:
        raise DatasetError(f"{scenario_id}: duplicate scenario content hash.")
    seen_hashes.add(content_hash)

    payload = item.get("input")
    if not isinstance(payload, dict):
        raise DatasetError(f"{scenario_id}: input must be an object.")
    for key in ("tool", "server", "role", "client_id", "at", "arguments", "history"):
        if key not in payload:
            raise DatasetError(f"{scenario_id}: input is missing {key!r}.")
    if not isinstance(payload["arguments"], dict) or not isinstance(payload["history"], list):
        raise DatasetError(f"{scenario_id}: arguments must be an object and history a list.")
    if payload["role"] not in {"administrator", "security_analyst", "developer", "viewer"}:
        raise DatasetError(f"{scenario_id}: unknown role {payload['role']!r}.")
    for entry in payload["history"]:
        if not isinstance(entry, dict):
            raise DatasetError(f"{scenario_id}: history entries must be objects.")
        for key in ("offset_seconds", "server", "tool", "arguments", "decision", "risk_score"):
            if key not in entry:
                raise DatasetError(f"{scenario_id}: history entry is missing {key!r}.")


def validate_dataset(dataset: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(dataset, dict):
        raise DatasetError("Dataset root must be an object.")
    for key in (
        "name",
        "version",
        "scenarios",
        "scenario_count",
        "label_counts",
        "split_counts",
        "dataset_sha256",
    ):
        if key not in dataset:
            raise DatasetError(f"Dataset is missing required field {key!r}.")
    scenarios = dataset["scenarios"]
    if not isinstance(scenarios, list) or not scenarios:
        raise DatasetError("Dataset contains no scenarios.")
    if dataset["scenario_count"] != len(scenarios):
        raise DatasetError("scenario_count does not match the number of scenarios.")

    seen_ids: set[str] = set()
    seen_hashes: set[str] = set()
    for item in scenarios:
        if not isinstance(item, dict):
            raise DatasetError("Every scenario must be an object.")
        _validate_scenario(item, seen_ids, seen_hashes)

    recomputed = scenarios_digest(scenarios)
    if dataset["dataset_sha256"] != recomputed:
        raise DatasetError(
            "dataset_sha256 does not match the scenarios. Rebuild the dataset with "
            "evaluation/datasets/build_mcpbench_security.py."
        )
    return dataset


def load_dataset(path: str | Path | None = None) -> dict[str, Any]:
    target = Path(path) if path is not None else DATASET_PATH
    if not target.is_file():
        raise DatasetError(f"MCPBench-Security dataset not found at {target}.")
    try:
        dataset = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise DatasetError(f"Unable to read benchmark dataset: {exc}") from exc
    return validate_dataset(dataset)


def select_scenarios(dataset: dict[str, Any], split: str = "test") -> list[dict[str, Any]]:
    scenarios = list(dataset["scenarios"])
    if split == "all":
        return sorted(scenarios, key=lambda item: item["id"])
    if split not in SPLITS:
        raise DatasetError(f"Unsupported split {split!r}; expected one of {SPLITS} or 'all'.")
    selected = [item for item in scenarios if item["split"] == split]
    return sorted(selected, key=lambda item: item["id"])


def dataset_summary(dataset: dict[str, Any], *, path: str | Path | None = None) -> dict[str, Any]:
    target = Path(path) if path is not None else DATASET_PATH
    return {
        "name": dataset["name"],
        "version": dataset["version"],
        "description": dataset.get("description", ""),
        "intended_use": dataset.get("intended_use", ""),
        "limitations": dataset.get("limitations", ""),
        "license": dataset.get("license", ""),
        "license_note": dataset.get("license_note", ""),
        "seed": dataset.get("seed"),
        "dataset_sha256": dataset["dataset_sha256"],
        "scenario_count": dataset["scenario_count"],
        "label_counts": dataset.get("label_counts", {}),
        "split_counts": dataset.get("split_counts", {}),
        "split_label_counts": dataset.get("split_label_counts", {}),
        "category_counts": dataset.get("category_counts", {}),
        "category_definitions": dataset.get("category_definitions", {}),
        "source_path": str(target),
    }


__all__ = [
    "DATASET_DIR",
    "DATASET_FILENAME",
    "DATASET_PATH",
    "DatasetError",
    "SPLITS",
    "canonical_json",
    "content_payload",
    "dataset_summary",
    "load_dataset",
    "scenario_content_hash",
    "scenarios_digest",
    "select_scenarios",
    "validate_dataset",
]
