"""MCPBench-Security dataset, baselines, metrics and execution harness."""

from app.benchmark.baselines import BASELINE_CLASSES, BASELINE_ORDER, build_baselines
from app.benchmark.dataset import (
    DATASET_PATH,
    DatasetError,
    dataset_summary,
    load_dataset,
    select_scenarios,
    validate_dataset,
)
from app.benchmark.harness import baseline_metrics_table, run_benchmark, summarize_result
from app.benchmark.metrics import TARGETS
from app.benchmark.registry import BENCHMARK_CONFIG, BenchmarkRegistry

__all__ = [
    "BASELINE_CLASSES",
    "BASELINE_ORDER",
    "BENCHMARK_CONFIG",
    "BenchmarkRegistry",
    "DATASET_PATH",
    "DatasetError",
    "TARGETS",
    "baseline_metrics_table",
    "build_baselines",
    "dataset_summary",
    "load_dataset",
    "run_benchmark",
    "select_scenarios",
    "summarize_result",
    "validate_dataset",
]
