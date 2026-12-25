"""Hybrid Isolation Forest behavioral baseline model.

All features are causal (computed from the current and preceding events only).
The detector has two explainable components that are combined with ``max``:

1. **Isolation Forest component.** A 200-tree Isolation Forest is fitted on the
   subject's standardized baseline vectors, winsorized to the baseline's
   5th-95th percentile envelope per feature. The query vector is winsorized to
   the same envelope before scoring. The raw ``decision_function`` output is
   calibrated so that the baseline median maps to 0.35 and the 5th percentile
   maps to 0.65. Envelope clipping matters for small per-client baselines:
   without it, monotonic features such as ``session_duration_seconds`` dominate
   the tree splits and any call after the end of the training window becomes
   "extreme", while features that never varied in training receive no splits at
   all and are invisible to the forest.

2. **Robust deviation evidence.** For every feature, the directional excursion
   of the query value beyond the baseline is measured in baseline standard
   deviations: upward excursions for activity, diversity, payload, novelty and
   failure features, and downward excursions for ``seconds_since_previous``
   (calls arriving faster than the baseline cadence). Evidence starts beyond
   ``DEVIATION_Z_MARGIN`` standard deviations; the first departure from a
   feature that was *constant* in the baseline contributes a fixed
   ``NOVELTY_EVIDENCE`` because deviation magnitude is undefined at zero
   variance. Per-feature evidence is combined into an L2 norm ``D`` and mapped
   to ``1 - exp(-(D / DEVIATION_SCALE)^2)``. This keeps the detector sensitive
   to a client suddenly crossing servers, failing calls or calling new tools,
   even when those features never varied during training.

The combined score is a relative prioritization signal, not a probability of
maliciousness. A finding is emitted when it reaches the configured threshold
and never blocks autonomously.
"""

from __future__ import annotations

from typing import Any

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from app.behavior.features import FEATURE_NAMES

MODEL_KIND = "behavioral_isolation_forest"
SCORING_SCHEMA = "hybrid_iforest_deviation_v1"
MODEL_VERSION_PREFIX = "iforest-v1.1.0"
SEED = 42
N_ESTIMATORS = 200
DEFAULT_THRESHOLD = 0.65
MIN_DECISION_SPREAD = 0.02

ENVELOPE_PERCENTILES = (5.0, 95.0)
DEVIATION_Z_MARGIN = 2.5
NOVELTY_EVIDENCE = 2.0
DEVIATION_SCALE = 4.0
# For every feature except these, higher-than-baseline values are the risky
# direction. ``seconds_since_previous`` is riskier when it drops (rapid-fire
# cadence); a long idle gap before a call is not treated as risk evidence.
LOWER_IS_RISKIER: frozenset[str] = frozenset({"seconds_since_previous"})


class IsolationForestBaseline:
    def __init__(self, *, threshold: float = DEFAULT_THRESHOLD):
        self.threshold = float(threshold)
        self.feature_names: list[str] = list(FEATURE_NAMES)
        self.feature_stats: dict[str, dict[str, float]] = {}
        self.decision_stats: dict[str, float] = {}
        self.scaler: StandardScaler | None = None
        self.model: IsolationForest | None = None
        self.envelope_lower: np.ndarray | None = None
        self.envelope_upper: np.ndarray | None = None
        self.n_samples: int = 0

    @property
    def is_fitted(self) -> bool:
        return (
            self.model is not None
            and self.scaler is not None
            and self.envelope_lower is not None
            and self.envelope_upper is not None
            and bool(self.feature_stats)
        )

    # ------------------------------------------------------------------
    # Training
    # ------------------------------------------------------------------
    def fit(
        self,
        matrix: list[list[float]] | np.ndarray,
        *,
        threshold: float | None = None,
    ) -> IsolationForestBaseline:
        data = np.asarray(matrix, dtype=float)
        if data.ndim != 2 or data.shape[0] == 0 or data.shape[1] != len(self.feature_names):
            raise ValueError(f"Training matrix must have shape (n, {len(self.feature_names)}).")
        if not np.isfinite(data).all():
            raise ValueError("Training matrix contains non-finite values.")
        if threshold is not None:
            self.threshold = float(threshold)
        self.n_samples = int(data.shape[0])

        self.scaler = StandardScaler()
        scaled = self.scaler.fit_transform(data)
        lower_pct, upper_pct = ENVELOPE_PERCENTILES
        self.envelope_lower = np.percentile(scaled, lower_pct, axis=0)
        self.envelope_upper = np.percentile(scaled, upper_pct, axis=0)
        bounded = np.clip(scaled, self.envelope_lower, self.envelope_upper)

        self.model = IsolationForest(
            n_estimators=N_ESTIMATORS,
            random_state=SEED,
            contamination="auto",
            max_samples="auto",
        )
        self.model.fit(bounded)
        decisions = self.model.decision_function(bounded)

        self.feature_stats = {}
        for index, name in enumerate(self.feature_names):
            column = data[:, index]
            self.feature_stats[name] = {
                "median": float(np.median(column)),
                "p05": float(np.percentile(column, 5)),
                "p95": float(np.percentile(column, 95)),
                "mean": float(np.mean(column)),
                "std": float(np.std(column)),
                "min": float(np.min(column)),
                "max": float(np.max(column)),
            }
        self.decision_stats = {
            "median": float(np.median(decisions)),
            "p05": float(np.percentile(decisions, 5)),
            "p95": float(np.percentile(decisions, 95)),
            "mean": float(np.mean(decisions)),
            "std": float(np.std(decisions)),
        }
        # Evaluate the full hybrid score on the baseline itself so drift
        # statistics describe the score that is actually reported.
        training_scores: list[float] = []
        for row in data:
            components = self._components_from_vector(row)
            training_scores.append(components["anomaly_score"])
        scores_array = np.asarray(training_scores, dtype=float)
        self.decision_stats["baseline_anomaly_mean"] = round(float(np.mean(scores_array)), 4)
        self.decision_stats["baseline_flag_rate"] = round(
            float(np.mean(scores_array >= self.threshold)), 4
        )
        return self

    # ------------------------------------------------------------------
    # Scoring
    # ------------------------------------------------------------------
    def _calibrate(self, decision: float) -> float:
        median = float(self.decision_stats.get("median", 0.0))
        p05 = float(self.decision_stats.get("p05", -0.1))
        spread = max(median - p05, MIN_DECISION_SPREAD)
        value = 0.35 + 0.3 * (median - decision) / spread
        return float(max(0.0, min(1.0, value)))

    def _iforest_component(self, scaled_vector: np.ndarray) -> tuple[float, float]:
        """Return (raw decision, calibrated score) inside the baseline envelope."""
        assert self.model is not None
        assert self.envelope_lower is not None and self.envelope_upper is not None
        bounded = np.clip(scaled_vector, self.envelope_lower, self.envelope_upper)
        raw_score = float(self.model.decision_function(bounded.reshape(1, -1))[0])
        return raw_score, self._calibrate(raw_score)

    def deviation_evidence(self, features: dict[str, float]) -> dict[str, Any]:
        """Directional per-feature excursion beyond the baseline envelope."""
        items: list[dict[str, Any]] = []
        norm_squared = 0.0
        for name in self.feature_names:
            stats = self.feature_stats.get(name)
            if not stats or name not in features:
                continue
            value = float(features[name])
            median = float(stats.get("median", 0.0))
            std = float(stats.get("std", 0.0))
            lower_is_riskier = name in LOWER_IS_RISKIER
            risky_delta = (median - value) if lower_is_riskier else (value - median)
            direction = "below_baseline" if risky_delta > 0 else "above_baseline"
            if std < 1e-9:
                evidence = NOVELTY_EVIDENCE if risky_delta > 1e-9 else 0.0
                z_score = None
            else:
                z_score = risky_delta / std
                evidence = max(0.0, z_score - DEVIATION_Z_MARGIN)
            if evidence <= 0.0:
                continue
            norm_squared += evidence * evidence
            items.append(
                {
                    "feature": name,
                    "value": round(value, 4),
                    "baseline_median": round(median, 4),
                    "baseline_std": round(std, 4),
                    "z_score": round(float(z_score), 3) if z_score is not None else None,
                    "evidence": round(float(evidence), 3),
                    "constant_in_baseline": std < 1e-9,
                    "direction": direction,
                }
            )
        norm = float(np.sqrt(norm_squared))
        score = 1.0 - float(np.exp(-((norm / DEVIATION_SCALE) ** 2)))
        items.sort(key=lambda item: float(item["evidence"]), reverse=True)
        return {"score": float(score), "norm": norm, "features": items}

    def _components_from_vector(self, vector: np.ndarray) -> dict[str, Any]:
        assert self.scaler is not None
        raw_score, iforest_score = self._iforest_component(self.scaler.transform(vector.reshape(1, -1))[0])
        feature_dict = {name: float(vector[index]) for index, name in enumerate(self.feature_names)}
        deviation = self.deviation_evidence(feature_dict)
        anomaly_score = round(float(max(iforest_score, float(deviation["score"]))), 4)
        return {
            "raw_score": raw_score,
            "iforest_score": round(float(iforest_score), 4),
            "deviation_score": round(float(deviation["score"]), 4),
            "deviation_norm": round(float(deviation["norm"]), 4),
            "deviation_features": deviation["features"],
            "anomaly_score": anomaly_score,
        }

    def top_drivers(self, features: dict[str, float], limit: int = 3) -> list[dict[str, Any]]:
        drivers: list[dict[str, Any]] = []
        for name in self.feature_names:
            if name not in features:
                continue
            stats = self.feature_stats.get(name, {})
            median = float(stats.get("median", 0.0))
            std = float(stats.get("std", 0.0))
            value = float(features[name])
            if std < 1e-9:
                deviation = 0.0 if abs(value - median) < 1e-9 else (10.0 if value > median else -10.0)
            else:
                deviation = (value - median) / std
            if abs(deviation) < 0.25 and not (std < 1e-9 and abs(value - median) >= 1e-9):
                continue
            drivers.append(
                {
                    "feature": name,
                    "value": round(value, 4),
                    "baseline_median": round(median, 4),
                    "baseline_p05": round(float(stats.get("p05", 0.0)), 4),
                    "baseline_p95": round(float(stats.get("p95", 0.0)), 4),
                    "standardized_deviation": round(float(deviation), 3),
                    "direction": "above_baseline" if deviation > 0 else "below_baseline",
                }
            )
        drivers.sort(key=lambda item: abs(float(item["standardized_deviation"])), reverse=True)
        return drivers[:limit]

    def score(
        self,
        features: dict[str, float],
        *,
        threshold: float | None = None,
    ) -> dict[str, Any]:
        if not self.is_fitted:
            raise RuntimeError("IsolationForestBaseline must be fitted before scoring.")
        assert self.model is not None and self.scaler is not None
        vector = np.asarray([[float(features.get(name, 0.0)) for name in self.feature_names]], dtype=float)
        components = self._components_from_vector(vector[0])
        effective_threshold = self.threshold if threshold is None else max(0.0, min(1.0, float(threshold)))
        return {
            "anomaly_score": components["anomaly_score"],
            "raw_score": round(float(components["raw_score"]), 5),
            "iforest_score": components["iforest_score"],
            "deviation_score": components["deviation_score"],
            "deviation_norm": components["deviation_norm"],
            "deviation_features": components["deviation_features"],
            "is_anomaly": components["anomaly_score"] >= effective_threshold,
            "threshold": round(effective_threshold, 4),
            "top_drivers": self.top_drivers(features),
            "decision_median": round(float(self.decision_stats.get("median", 0.0)), 5),
            "decision_p05": round(float(self.decision_stats.get("p05", 0.0)), 5),
        }

    # ------------------------------------------------------------------
    # Serialization
    # ------------------------------------------------------------------
    def to_bundle(self, *, version: str) -> dict[str, Any]:
        if not self.is_fitted:
            raise RuntimeError("Cannot serialize an unfitted behavioral baseline.")
        return {
            "model_kind": MODEL_KIND,
            "scoring_schema": SCORING_SCHEMA,
            "version": version,
            "threshold": self.threshold,
            "feature_names": list(self.feature_names),
            "feature_stats": self.feature_stats,
            "decision_stats": self.decision_stats,
            "scaler": self.scaler,
            "model": self.model,
            "envelope_lower": self.envelope_lower,
            "envelope_upper": self.envelope_upper,
            "n_samples": self.n_samples,
            "seed": SEED,
            "n_estimators": N_ESTIMATORS,
        }

    @classmethod
    def from_bundle(cls, bundle: dict[str, Any]) -> IsolationForestBaseline:
        if bundle.get("model_kind") != MODEL_KIND:
            raise ValueError("Artifact is not a behavioral Isolation Forest bundle.")
        if bundle.get("scoring_schema") != SCORING_SCHEMA:
            raise ValueError(
                f"Unsupported behavioral baseline scoring schema: {bundle.get('scoring_schema')!r}."
            )
        feature_names = list(bundle.get("feature_names") or FEATURE_NAMES)
        instance = cls(threshold=float(bundle.get("threshold", DEFAULT_THRESHOLD)))
        instance.feature_names = feature_names
        instance.feature_stats = dict(bundle.get("feature_stats") or {})
        instance.decision_stats = dict(bundle.get("decision_stats") or {})
        instance.scaler = bundle.get("scaler")
        instance.model = bundle.get("model")
        instance.n_samples = int(bundle.get("n_samples") or 0)
        lower = bundle.get("envelope_lower")
        upper = bundle.get("envelope_upper")
        if lower is None or upper is None:
            raise ValueError("Behavioral baseline artifact is missing envelope bounds.")
        lower_array = np.asarray(lower, dtype=float)
        upper_array = np.asarray(upper, dtype=float)
        if lower_array.shape != (len(feature_names),) or upper_array.shape != (len(feature_names),):
            raise ValueError("Behavioral baseline envelope bounds do not match the feature list.")
        if not (np.isfinite(lower_array).all() and np.isfinite(upper_array).all()):
            raise ValueError("Behavioral baseline envelope bounds contain non-finite values.")
        if (lower_array > upper_array).any():
            raise ValueError("Behavioral baseline envelope bounds are inverted.")
        instance.envelope_lower = lower_array
        instance.envelope_upper = upper_array
        if instance.model is None or instance.scaler is None:
            raise ValueError("Behavioral baseline artifact is incomplete.")
        return instance
