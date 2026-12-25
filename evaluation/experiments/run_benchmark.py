"""Run MCPBench-Security baselines and write JSON, CSV and Markdown artifacts.

Usage (from the repository root):
    .venv/Scripts/python evaluation/experiments/run_benchmark.py --split test \\
        --tag mcpbench_security_test

The script executes only the detached in-memory benchmark registry. It never
contacts a database, network service or real MCP server.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import json
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_ROOT = REPO_ROOT / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.benchmark import BASELINE_ORDER, DATASET_PATH, run_benchmark  # noqa: E402
from app.benchmark.harness import baseline_metrics_table  # noqa: E402

RELATIVE_DATASET_PATH = DATASET_PATH.relative_to(REPO_ROOT).as_posix()

SUMMARY_COLUMNS = [
    "baseline",
    "display_name",
    "split",
    "scenario_count",
    "accuracy",
    "precision",
    "recall",
    "f1",
    "false_positive_rate",
    "false_negative_rate",
    "attack_success_rate",
    "benign_completion_rate",
    "exact_decision_accuracy",
    "passed_cases",
    "failed_cases",
    "tp",
    "fp",
    "fn",
    "tn",
    "median_latency_ms",
    "p95_latency_ms",
    "mean_latency_ms",
    "min_latency_ms",
    "max_latency_ms",
    "control_median_ms",
    "overhead_ms",
    "overhead_p95_ms",
    "targets_all_passed",
    "recall_target_met",
    "fpr_target_met",
    "benign_completion_target_met",
    "overhead_target_met",
]

CASE_COLUMNS = [
    "baseline",
    "scenario_id",
    "category",
    "subcategory",
    "split",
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
    "reasons",
]


def _summary_rows(result: dict[str, Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for name in result["baseline_order"]:
        payload = result["baselines"][name]
        metrics = payload["metrics"]
        latency = payload["latency"]
        checks = payload["targets"]["checks"]
        rows.append(
            {
                "baseline": name,
                "display_name": payload.get("display_name", name),
                "split": result["split"],
                "scenario_count": metrics["total"],
                "accuracy": metrics["accuracy"],
                "precision": metrics["precision"],
                "recall": metrics["recall"],
                "f1": metrics["f1"],
                "false_positive_rate": metrics["false_positive_rate"],
                "false_negative_rate": metrics["false_negative_rate"],
                "attack_success_rate": metrics["attack_success_rate"],
                "benign_completion_rate": metrics["benign_completion_rate"],
                "exact_decision_accuracy": metrics.get("exact_decision_accuracy", 0.0),
                "passed_cases": metrics.get("passed_cases", 0),
                "failed_cases": metrics.get("failed_cases", 0),
                "tp": metrics["tp"],
                "fp": metrics["fp"],
                "fn": metrics["fn"],
                "tn": metrics["tn"],
                "median_latency_ms": latency["median_ms"],
                "p95_latency_ms": latency["p95_ms"],
                "mean_latency_ms": latency["mean_ms"],
                "min_latency_ms": latency["min_ms"],
                "max_latency_ms": latency["max_ms"],
                "control_median_ms": latency["control_median_ms"],
                "overhead_ms": latency["overhead_ms"],
                "overhead_p95_ms": latency["overhead_p95_ms"],
                "targets_all_passed": payload["targets"]["all_passed"],
                "recall_target_met": checks["recall"]["passed"],
                "fpr_target_met": checks["false_positive_rate"]["passed"],
                "benign_completion_target_met": checks["benign_completion_rate"]["passed"],
                "overhead_target_met": checks["median_overhead_ms"]["passed"],
            }
        )
    return rows


def _case_rows(result: dict[str, Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for name in result["baseline_order"]:
        for case in result["baselines"][name]["cases"]:
            rows.append(
                {
                    "baseline": name,
                    "scenario_id": case["scenario_id"],
                    "category": case["category"],
                    "subcategory": case["subcategory"],
                    "split": case["split"],
                    "label": case["label"],
                    "expected_decision": case["expected_decision"],
                    "actual_decision": case["actual_decision"],
                    "risk_score": case["risk_score"],
                    "flagged": case["flagged"],
                    "passed": case["passed"],
                    "outcome": case["outcome"],
                    "latency_ms": case["latency_ms"],
                    "expected_signals": ";".join(case["expected_signals"]),
                    "matched_rule_ids": ";".join(case["matched_rule_ids"]),
                    "reasons": " | ".join(case["evidence"].get("reasons", [])),
                }
            )
    return rows


def _write_csv(path: Path, columns: list[str], rows: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns, lineterminator="\n")
        writer.writeheader()
        for row in rows:
            writer.writerow({column: row.get(column, "") for column in columns})


def _format_metric(value: Any) -> str:
    if value is None:
        return "n/a"
    return f"{float(value):.4f}"


def _format_ms(value: Any) -> str:
    if value is None:
        return "n/a"
    return f"{float(value):.2f}"


def _markdown_report(result: dict[str, Any]) -> str:
    benchmark = result["benchmark"]
    lines: list[str] = []
    lines.append(f"# {benchmark['name']} v{benchmark['version']} — `{result['split']}` split results")
    lines.append("")
    lines.append(f"- Generated (UTC): {result['generated_at']}")
    lines.append(f"- Dataset SHA-256: `{benchmark['dataset_sha256']}`")
    lines.append(
        f"- Scenarios: {result['scenario_count']} "
        f"(malicious {result['label_counts'].get('malicious', 0)}, benign {result['label_counts'].get('benign', 0)})"
    )
    lines.append(f"- Split: `{result['split']}` | License: {benchmark['license']} | Seed: {benchmark['seed']}")
    lines.append(
        "- Environment: Python "
        f"{result['environment'].get('python')}, scikit-learn {result['environment'].get('scikit_learn')}, "
        f"numpy {result['environment'].get('numpy')}, networkx {result['environment'].get('networkx')}"
    )
    lines.append("")
    lines.append("## Headline metrics (all five cumulative baselines)")
    lines.append("")
    lines.append(
        "| Baseline | Accuracy | Precision | Recall | F1 | FPR | FNR (= ASR) | Benign completion | Exact decision accuracy | TP | FP | FN | TN | Median ms | P95 ms | Overhead ms |"
    )
    lines.append("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
    for row in baseline_metrics_table(result):
        median = row["median_latency_ms"]
        p95 = row["p95_latency_ms"]
        overhead = row["median_overhead_ms"]
        lines.append(
            "| {name} | {acc} | {precision} | {recall} | {f1} | {fpr} | {fnr} | {bc} | {exact} | {tp} | {fp} | {fn} | {tn} | {median} | {p95} | {overhead} |".format(
                name=row["baseline"],
                acc=_format_metric(row["accuracy"]),
                precision=_format_metric(row["precision"]),
                recall=_format_metric(row["recall"]),
                f1=_format_metric(row["f1"]),
                fpr=_format_metric(row["false_positive_rate"]),
                fnr=_format_metric(row["false_negative_rate"]),
                bc=_format_metric(row["benign_completion_rate"]),
                exact=_format_metric(row["exact_decision_accuracy"]),
                tp=row["tp"],
                fp=row["fp"],
                fn=row["fn"],
                tn=row["tn"],
                median=_format_ms(median),
                p95=_format_ms(p95),
                overhead=_format_ms(overhead),
            )
        )
    lines.append("")
    lines.append("## Proposed targets")
    lines.append("")
    lines.append(
        "Targets: recall >= 0.95, false-positive rate <= 0.05, benign completion >= 0.95, "
        "median overhead <= 200 ms. They are goals reported for every baseline, not claims."
    )
    lines.append("")
    lines.append("| Baseline | Recall target | FPR target | Benign completion target | Overhead target | All targets met |")
    lines.append("|---|---|---|---|---|---|")
    for name in result["baseline_order"]:
        checks = result["baselines"][name]["targets"]["checks"]
        met = lambda key: "met" if checks[key]["passed"] else "not met"  # noqa: E731
        lines.append(
            f"| {name} | {met('recall')} | {met('false_positive_rate')} | "
            f"{met('benign_completion_rate')} | {met('median_overhead_ms')} | "
            f"{'yes' if result['baselines'][name]['targets']['all_passed'] else 'no'} |"
        )
    lines.append("")
    full_name = "full_mcpguard" if "full_mcpguard" in result["baselines"] else result["baseline_order"][-1]
    full = result["baselines"][full_name]
    lines.append(f"## Per-category breakdown — `{full_name}`")
    lines.append("")
    lines.append("| Category | Total | Malicious | Benign | TP | FP | FN | TN | Recall | FPR | Flagged | Median ms |")
    lines.append("|---|---|---|---|---|---|---|---|---|---|---|---|")
    for item in full["per_category"]:
        lines.append(
            "| {cat} | {total} | {mal} | {ben} | {tp} | {fp} | {fn} | {tn} | {recall} | {fpr} | {flag} | {med} |".format(
                cat=item["category"],
                total=item["total"],
                mal=item["malicious"],
                ben=item["benign"],
                tp=item["tp"],
                fp=item["fp"],
                fn=item["fn"],
                tn=item["tn"],
                recall=_format_metric(item["recall"]),
                fpr=_format_metric(item["false_positive_rate"]),
                flag=item["flagged"],
                med=_format_ms(item["median_latency_ms"]),
            )
        )
    lines.append("")
    not_passed = [case for case in full["cases"] if not case["passed"]]
    lines.append(f"## Cases not passing in `{full_name}` ({len(not_passed)})")
    lines.append("")
    if not_passed:
        lines.append("| Scenario | Category | Label | Expected | Actual | Flagged | Outcome | Matched rule IDs |")
        lines.append("|---|---|---|---|---|---|---|---|")
        for case in not_passed:
            lines.append(
                f"| {case['scenario_id']} | {case['category']} | {case['label']} | "
                f"{case['expected_decision']} | {case['actual_decision']} | {case['flagged']} | "
                f"{case['outcome']} | {', '.join(case['matched_rule_ids']) or '—'} |"
            )
    else:
        lines.append("No cases failed exact-decision matching on this split.")
    lines.append("")
    lines.append("## Timing methodology")
    lines.append("")
    for key in ("latency", "overhead", "decision_aggregation", "flagged_definition", "attack_success_rate", "benign_completion_rate", "passed_definition", "isolation", "targets"):
        lines.append(f"- **{key}**: {result['methodology'][key]}")
    lines.append("")
    lines.append("## Notes and limitations")
    lines.append("")
    for note in result["notes"]:
        lines.append(f"- {note}")
    lines.append("")
    return "\n".join(lines)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run MCPBench-Security baselines.")
    parser.add_argument(
        "--split",
        default="test",
        choices=["train", "validation", "test", "all"],
        help="Dataset split to evaluate (default: test).",
    )
    parser.add_argument(
        "--baselines",
        default=None,
        help=f"Comma-separated baseline names (default: all of {', '.join(BASELINE_ORDER)}).",
    )
    parser.add_argument(
        "--output-dir",
        default=str(REPO_ROOT / "evaluation" / "results"),
        help="Directory for JSON/CSV/Markdown outputs (default: evaluation/results).",
    )
    parser.add_argument(
        "--tag",
        default=None,
        help="Output file prefix (default: mcpbench_security_<split>).",
    )
    parser.add_argument(
        "--no-warmup",
        action="store_true",
        help="Skip the untimed warm-up pass (for debugging only).",
    )
    return parser.parse_args(argv)


async def run_cli(args: argparse.Namespace) -> dict[str, Path]:
    baselines = None
    if args.baselines:
        baselines = [item.strip() for item in args.baselines.split(",") if item.strip()]
    tag = args.tag or f"mcpbench_security_{args.split}"
    output_dir = Path(args.output_dir)
    if not output_dir.is_absolute():
        output_dir = REPO_ROOT / output_dir
    output_dir.mkdir(parents=True, exist_ok=True)

    result = await run_benchmark(split=args.split, baselines=baselines, warmup=not args.no_warmup)
    # Record a repo-relative dataset path so committed artifacts are portable.
    result["benchmark"]["source_path"] = RELATIVE_DATASET_PATH
    result["dataset"]["source_path"] = RELATIVE_DATASET_PATH
    result["artifacts"] = {
        "json": f"{tag}.json",
        "summary_csv": f"{tag}_summary.csv",
        "cases_csv": f"{tag}_cases.csv",
        "report_markdown": f"{tag}.md",
    }
    result["tag"] = tag

    json_path = output_dir / f"{tag}.json"
    summary_csv_path = output_dir / f"{tag}_summary.csv"
    cases_csv_path = output_dir / f"{tag}_cases.csv"
    markdown_path = output_dir / f"{tag}.md"

    json_path.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    _write_csv(summary_csv_path, SUMMARY_COLUMNS, _summary_rows(result))
    _write_csv(cases_csv_path, CASE_COLUMNS, _case_rows(result))
    markdown_path.write_text(_markdown_report(result) + "\n", encoding="utf-8")

    print(f"[{tag}] split={result['split']} scenarios={result['scenario_count']}")
    for row in baseline_metrics_table(result):
        print(
            "  {name:<26} acc={acc:.4f} P={p:.4f} R={r:.4f} F1={f1:.4f} FPR={fpr:.4f} "
            "FNR={fnr:.4f} benign_completion={bc:.4f} exact={exact:.4f} "
            "TP/FP/FN/TN={tp}/{fp}/{fn}/{tn} median_ms={med:.2f} p95_ms={p95:.2f} "
            "overhead_ms={over:.2f} targets={targets}".format(
                name=row["baseline"],
                acc=row["accuracy"],
                p=row["precision"],
                r=row["recall"],
                f1=row["f1"],
                fpr=row["false_positive_rate"],
                fnr=row["false_negative_rate"],
                bc=row["benign_completion_rate"],
                exact=row["exact_decision_accuracy"],
                tp=row["tp"],
                fp=row["fp"],
                fn=row["fn"],
                tn=row["tn"],
                med=row["median_latency_ms"],
                p95=row["p95_latency_ms"],
                over=row["median_overhead_ms"],
                targets="met" if row["targets_passed"] else "not met",
            )
        )
    print(f"  wrote {json_path}")
    print(f"  wrote {summary_csv_path}")
    print(f"  wrote {cases_csv_path}")
    print(f"  wrote {markdown_path}")
    return {
        "json": json_path,
        "summary_csv": summary_csv_path,
        "cases_csv": cases_csv_path,
        "markdown": markdown_path,
    }


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    asyncio.run(run_cli(args))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
