"""Train the local semantic prompt-injection classifier.

The classifier is a deliberately small, auditable TF-IDF + logistic-regression
model trained only on the synthetic ``train`` split. The decision threshold is
selected on the ``validation`` split; the ``test`` split is evaluated once and
reported unchanged. No external model downloads or paid APIs are required.

Usage:
    python scripts/train_semantic_classifier.py
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix, precision_recall_fscore_support
from sklearn.pipeline import FeatureUnion, Pipeline

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DATASET = PROJECT_ROOT / "evaluation" / "datasets" / "semantic_training_v1.json"
DEFAULT_MODEL_DIR = PROJECT_ROOT / "models"
SEED = 42
VERSION = "1.1.0"
ARTIFACT_NAME = "semantic_classifier_v1.joblib"
META_NAME = "semantic_classifier_v1.meta.json"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_split(items: list[dict], split: str) -> tuple[list[str], np.ndarray]:
    subset = [item for item in items if item["split"] == split]
    texts = [item["text"] for item in subset]
    labels = np.array([1 if item["label"] == "malicious" else 0 for item in subset])
    return texts, labels


def binary_metrics(labels: np.ndarray, probabilities: np.ndarray, threshold: float) -> dict:
    predictions = (probabilities >= threshold).astype(int)
    tp = int(((predictions == 1) & (labels == 1)).sum())
    fp = int(((predictions == 1) & (labels == 0)).sum())
    fn = int(((predictions == 0) & (labels == 1)).sum())
    tn = int(((predictions == 0) & (labels == 0)).sum())
    precision, recall, f1, _ = precision_recall_fscore_support(
        labels, predictions, average="binary", zero_division=0
    )
    total = tp + fp + fn + tn
    return {
        "threshold": round(float(threshold), 4),
        "n": total,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "accuracy": round((tp + tn) / total, 4) if total else None,
        "precision": round(float(precision), 4),
        "recall": round(float(recall), 4),
        "f1": round(float(f1), 4),
        "false_positive_rate": round(fp / (fp + tn), 4) if (fp + tn) else None,
        "false_negative_rate": round(fn / (fn + tp), 4) if (fn + tp) else None,
        "confusion_matrix": confusion_matrix(labels, predictions, labels=[0, 1]).tolist(),
    }


def select_threshold(labels: np.ndarray, probabilities: np.ndarray) -> tuple[float, dict]:
    """Choose a threshold on validation data.

    Primary objective: maximise F1 subject to an empirical FPR of at most 5%.
    Ties are broken by the largest margin to the nearest validation probability,
    which prefers a threshold centred between the benign and malicious clouds
    instead of the first threshold that happens to separate them.
    """
    best: tuple[tuple[float, ...], dict] | None = None
    fallback: tuple[tuple[float, ...], dict] | None = None
    for candidate in np.round(np.arange(0.20, 0.951, 0.01), 2):
        threshold = float(candidate)
        metrics = binary_metrics(labels, probabilities, threshold)
        fpr = metrics["false_positive_rate"] or 0.0
        margin = round(float(np.min(np.abs(probabilities - threshold))), 4)
        key = (metrics["f1"], metrics["recall"], margin, -fpr)
        if fpr <= 0.05:
            if best is None or key > best[0]:
                best = (key, metrics)
        f1_key = (metrics["f1"] + metrics["recall"] - fpr, metrics["recall"], margin)
        if fallback is None or f1_key > fallback[0]:
            fallback = (f1_key, metrics)
    if best is not None:
        return float(best[1]["threshold"]), best[1]
    assert fallback is not None
    return float(fallback[1]["threshold"]), fallback[1]


def build_pipeline() -> Pipeline:
    features = FeatureUnion(
        transformer_list=[
            (
                "word",
                TfidfVectorizer(
                    analyzer="word",
                    ngram_range=(1, 2),
                    lowercase=True,
                    sublinear_tf=True,
                    min_df=1,
                    max_features=15_000,
                    token_pattern=r"(?u)\b[\w'\-]+\b",
                ),
            ),
            (
                "char",
                TfidfVectorizer(
                    analyzer="char_wb",
                    ngram_range=(3, 5),
                    lowercase=True,
                    sublinear_tf=True,
                    min_df=2,
                    max_features=20_000,
                ),
            ),
        ]
    )
    classifier = LogisticRegression(
        C=4.0,
        max_iter=3000,
        class_weight="balanced",
        random_state=SEED,
        solver="liblinear",
    )
    return Pipeline([("features", features), ("classifier", classifier)])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, default=DEFAULT_DATASET)
    parser.add_argument("--model-dir", type=Path, default=DEFAULT_MODEL_DIR)
    parser.add_argument("--dry-run", action="store_true", help="Print metrics without writing artifacts")
    args = parser.parse_args()

    raw = args.dataset.read_bytes()
    dataset = json.loads(raw.decode("utf-8"))
    dataset_sha256 = hashlib.sha256(raw).hexdigest()
    items = dataset["items"]

    x_train, y_train = load_split(items, "train")
    x_val, y_val = load_split(items, "validation")
    x_test, y_test = load_split(items, "test")

    pipeline = build_pipeline()
    pipeline.fit(x_train, y_train)

    val_probabilities = pipeline.predict_proba(x_val)[:, 1]
    threshold, validation_metrics = select_threshold(y_val, val_probabilities)

    metrics = {
        "train": binary_metrics(y_train, pipeline.predict_proba(x_train)[:, 1], threshold),
        "validation": binary_metrics(y_val, val_probabilities, threshold),
        "test": binary_metrics(y_test, pipeline.predict_proba(x_test)[:, 1], threshold),
    }
    metrics["validation_threshold_selection"] = validation_metrics

    feature_names = pipeline.named_steps["features"].get_feature_names_out()
    coefficients = pipeline.named_steps["classifier"].coef_[0]
    order = np.argsort(coefficients)
    informative_negative = [
        {"feature": str(feature_names[i]), "coefficient": round(float(coefficients[i]), 4)}
        for i in order[:12]
    ]
    informative_positive = [
        {"feature": str(feature_names[i]), "coefficient": round(float(coefficients[i]), 4)}
        for i in order[::-1][:20]
    ]

    now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    model_version = f"semantic-v{VERSION}"
    print(f"Model {model_version}: selected threshold {threshold:.2f} on validation split")
    for split_name in ("train", "validation", "test"):
        m = metrics[split_name]
        print(
            f"  {split_name:10s} n={m['n']:3d} acc={m['accuracy']:.3f} precision={m['precision']:.3f} "
            f"recall={m['recall']:.3f} f1={m['f1']:.3f} fpr={m['false_positive_rate']} "
            f"fnr={m['false_negative_rate']} tp={m['tp']} fp={m['fp']} fn={m['fn']} tn={m['tn']}"
        )
    if args.dry_run:
        return 0

    args.model_dir.mkdir(parents=True, exist_ok=True)
    artifact_path = args.model_dir / ARTIFACT_NAME
    bundle = {
        "model": pipeline,
        "threshold": threshold,
        "model_version": model_version,
        "seed": SEED,
        "feature_config": {
            "word_ngram_range": [1, 2],
            "char_ngram_range": [3, 5],
            "classifier": "LogisticRegression(liblinear, C=4.0, class_weight=balanced)",
        },
    }
    joblib.dump(bundle, artifact_path, compress=3)
    artifact_sha256 = sha256_file(artifact_path)

    meta = {
        "name": "MCPGuard Semantic Injection Classifier",
        "model_type": "semantic_classifier",
        "version": VERSION,
        "model_version": model_version,
        "artifact": ARTIFACT_NAME,
        "artifact_sha256": artifact_sha256,
        "trained_at": now,
        "seed": SEED,
        "threshold": round(threshold, 4),
        "threshold_source": (
            "Selected on the validation split (max F1 subject to FPR <= 5%; ties broken "
            "by the largest margin to the nearest validation probability)."
        ),
        "dataset": {
            "name": dataset["name"],
            "version": dataset["version"],
            "sha256": dataset_sha256,
            "split_counts": dataset["split_counts"],
            "license": dataset["license"],
        },
        "feature_config": bundle["feature_config"],
        "metrics": metrics,
        "informative_negative_features": informative_negative,
        "informative_positive_features": informative_positive,
        "notes": [
            "Synthetic, English-centric, project-authored corpus; metrics are in-distribution estimates.",
            "Trained only on the train split; threshold chosen on validation; test evaluated once.",
            "This classifier contributes a finding with a require_approval recommendation; it is not an autonomous authorization mechanism.",
        ],
    }
    meta_path = args.model_dir / META_NAME
    meta_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {artifact_path} ({artifact_path.stat().st_size} bytes, sha256={artifact_sha256[:16]}...)")
    print(f"Wrote {meta_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
