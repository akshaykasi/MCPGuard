"""Local semantic prompt-injection classifier integration.

The classifier is a small, project-trained TF-IDF + logistic-regression model
(see ``scripts/train_semantic_classifier.py``). It adds probabilistic evidence to
the hybrid detection pipeline and never acts as the only authorization control:

* only content above the configured threshold produces a finding;
* a high-confidence finding (>= 0.85) recommends human approval, never an
  autonomous block;
* if the model artifact is missing or unreadable the detector reports itself as
  unavailable and fails open to the deterministic rules (it does not raise into
  the gateway request path).
"""

from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib

from app.config import settings as app_settings
from app.security.models import Finding
from app.security.sanitizer import mask_sensitive_text
from app.security.utils import truncate

ARTIFACT_NAME = "semantic_classifier_v1.joblib"
META_NAME = "semantic_classifier_v1.meta.json"
HIGH_CONFIDENCE_THRESHOLD = 0.85


@dataclass(slots=True)
class SemanticPrediction:
    probability: float
    is_malicious: bool
    threshold: float
    flagged: bool
    model_version: str
    top_features: list[dict[str, Any]]


class SemanticClassifierDetector:
    """Process-wide lazy loader around the local joblib classifier artifact."""

    def __init__(self, model_dir: str | Path | None = None):
        self.model_dir = Path(model_dir or app_settings.model_dir)
        self.artifact_path = self.model_dir / ARTIFACT_NAME
        self.meta_path = self.model_dir / META_NAME
        self._loaded_key: tuple[str, int] | None = None
        self._pipeline: Any = None
        self._meta: dict[str, Any] = {}
        self._load_error: str | None = None

    def _ensure_loaded(self) -> bool:
        if not self.artifact_path.is_file():
            self._load_error = "Semantic classifier artifact is not present in MODEL_DIR."
            return False
        try:
            stat = self.artifact_path.stat()
            key = (str(self.artifact_path.resolve()), int(stat.st_mtime_ns))
            if key != self._loaded_key:
                bundle = joblib.load(self.artifact_path)
                if not isinstance(bundle, dict) or "model" not in bundle:
                    raise ValueError("Unexpected classifier artifact structure")
                self._pipeline = bundle["model"]
                meta: dict[str, Any] = {}
                if self.meta_path.is_file():
                    import json

                    meta = json.loads(self.meta_path.read_text(encoding="utf-8"))
                meta.setdefault("threshold", float(bundle.get("threshold", 0.5)))
                meta.setdefault("model_version", str(bundle.get("model_version", "semantic-unknown")))
                self._meta = meta
                self._loaded_key = key
                self._load_error = None
            return True
        except Exception as exc:  # pragma: no cover - defensive path, tested with a corrupt file
            self._pipeline = None
            self._loaded_key = None
            self._load_error = f"Semantic classifier failed to load: {type(exc).__name__}"
            return False

    @property
    def available(self) -> bool:
        return self._ensure_loaded()

    @property
    def load_error(self) -> str | None:
        self._ensure_loaded()
        return self._load_error

    @property
    def threshold(self) -> float:
        self._ensure_loaded()
        try:
            return float(self._meta.get("threshold", 0.5))
        except (TypeError, ValueError):
            return 0.5

    @property
    def model_version(self) -> str:
        self._ensure_loaded()
        return str(self._meta.get("model_version", "semantic-unknown"))

    def metadata(self) -> dict[str, Any]:
        self._ensure_loaded()
        artifact_sha = None
        if self.artifact_path.is_file():
            artifact_sha = hashlib.sha256(self.artifact_path.read_bytes()).hexdigest()
        return {
            "available": self._pipeline is not None,
            "load_error": self._load_error,
            "model_version": self.model_version if self._pipeline is not None else None,
            "threshold": self.threshold if self._pipeline is not None else None,
            "artifact": str(self.artifact_path.name),
            "artifact_sha256": artifact_sha,
            "model_dir": str(self.model_dir),
            "meta": self._meta if self._pipeline is not None else {},
        }

    def _top_features(self, text: str, limit: int = 5) -> list[dict[str, Any]]:
        if not text or self._pipeline is None:
            return []
        try:
            features = self._pipeline.named_steps["features"]
            classifier = self._pipeline.named_steps["classifier"]
            names = features.get_feature_names_out()
            coefficients = classifier.coef_[0]
            vector = features.transform([text])
            row = vector.tocoo() if hasattr(vector, "tocoo") else None
            if row is None:
                return []
            contributions: list[tuple[float, int]] = []
            for column, value in zip(row.col, row.data, strict=False):
                contributions.append((float(value) * float(coefficients[column]), int(column)))
            # Most positive (malicious-leaning) contributions first.
            contributions.sort(key=lambda item: item[0], reverse=True)
            result: list[dict[str, Any]] = []
            for contribution, column in contributions[:limit]:
                if contribution == 0:
                    continue
                result.append(
                    {
                        "feature": str(names[column]),
                        "contribution": round(contribution, 4),
                        "direction": "malicious" if contribution > 0 else "benign",
                    }
                )
            return result
        except Exception:
            return []

    def classify(
        self,
        text: str,
        *,
        threshold_override: float | None = None,
    ) -> SemanticPrediction | None:
        if not text or not text.strip():
            return None
        if not self._ensure_loaded():
            return None
        try:
            probabilities = self._pipeline.predict_proba([text])
            probability = float(probabilities[0][1])
            if math.isnan(probability):
                return None
            threshold = self.threshold
            if threshold_override is not None:
                threshold = max(0.0, min(1.0, float(threshold_override)))
            return SemanticPrediction(
                probability=round(probability, 4),
                is_malicious=probability >= threshold,
                threshold=round(threshold, 4),
                flagged=probability >= threshold,
                model_version=self.model_version,
                top_features=self._top_features(text),
            )
        except Exception as exc:  # pragma: no cover - defensive; fail open to rules
            self._load_error = f"Semantic inference failed: {type(exc).__name__}"
            return None

    def build_finding(
        self,
        prediction: SemanticPrediction,
        *,
        text: str,
        scope: str,
        source: str,
    ) -> Finding:
        probability = max(0.0, min(1.0, prediction.probability))
        high = probability >= HIGH_CONFIDENCE_THRESHOLD
        category = "suspicious_tool_response" if scope == "response" else "prompt_injection"
        where = {
            "arguments": "tool arguments",
            "response": "tool response",
            "description": "tool description",
        }.get(scope, scope)
        evidence = mask_sensitive_text(truncate(text.replace("\n", " "), 240))
        top_text = ", ".join(item["feature"] for item in prediction.top_features[:3]) or "no strong token"
        explanation = (
            f"The local semantic classifier ({prediction.model_version}) assigned probability "
            f"{probability:.3f} (threshold {prediction.threshold:.2f}) to {where}. "
            f"This is a probabilistic indicator, not proof of intent; top contributing features: {top_text}. "
            + (
                "Because confidence is high, a human approval is recommended; the classifier never blocks by itself."
                if high
                else "No automatic action is taken for this signal alone."
            )
        )
        return Finding(
            rule_id="SEM-001",
            rule_name="Semantic prompt-injection classifier",
            category=category,
            severity="high" if high else "medium",
            confidence=round(probability, 3),
            description="A local text classifier estimated elevated prompt-injection likelihood.",
            evidence=evidence,
            explanation=explanation,
            recommended_action="require_approval" if high else "monitor",
            remediation=(
                "Review the flagged content with a human analyst before allowing the operation to proceed."
                if high
                else "Monitor for correlated signals; no action is required for this borderline score."
            ),
            source=source,
            metadata={
                "method": "tfidf_word_char_logistic_regression",
                "model_version": prediction.model_version,
                "probability": probability,
                "threshold": prediction.threshold,
                "scope": scope,
                "top_features": prediction.top_features,
                "requires_human_review": high,
                "autonomous_block": False,
            },
        )

    def scan(
        self,
        text: str,
        *,
        scope: str,
        source: str | None = None,
        threshold_override: float | None = None,
    ) -> list[Finding]:
        prediction = self.classify(text, threshold_override=threshold_override)
        if prediction is None or not prediction.flagged:
            return []
        finding_source = source or ("response" if scope == "response" else "request")
        return [
            self.build_finding(
                prediction,
                text=text,
                scope=scope,
                source=finding_source,
            )
        ]


_detector_cache: dict[tuple[str, int | None], SemanticClassifierDetector] = {}


def get_semantic_detector(model_dir: str | Path | None = None) -> SemanticClassifierDetector:
    """Return a cached detector for the configured (or supplied) model directory."""
    path = Path(model_dir or app_settings.model_dir).resolve()
    artifact = path / ARTIFACT_NAME
    try:
        key: tuple[str, int | None] = (str(path), int(artifact.stat().st_mtime_ns))
    except OSError:
        key = (str(path), None)
    detector = _detector_cache.get(key)
    if detector is None:
        detector = SemanticClassifierDetector(path)
        # Drop stale keys for the same directory to keep the cache small.
        for old_key in [item for item in _detector_cache if item[0] == str(path) and item != key]:
            _detector_cache.pop(old_key, None)
        _detector_cache[key] = detector
    return detector


def semantic_status(model_dir: str | Path | None = None) -> dict[str, Any]:
    return get_semantic_detector(model_dir).metadata()
