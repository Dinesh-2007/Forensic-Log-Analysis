"""
Anomaly Detection Engine.

This detector uses an ensemble of unsupervised methods for mixed forensic
telemetry (process, registry, network, and events):
- Isolation Forest
- Local Outlier Factor
- Robust MAD z-score profile

Improvements in this version:
- adaptive contamination + thresholding for more stable outputs
- dynamic ensemble weighting based on score spread
- per-anomaly confidence + top contributing feature drivers
- richer model statistics for downstream risk calibration
"""

from __future__ import annotations

from datetime import datetime, timezone
import math
import os
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import RobustScaler


class AnomalyDetector:
    """Ensemble anomaly detector for generic datasets."""

    def __init__(
        self,
        contamination: float = 0.05,
        max_rows: int = 50000,
        max_feature_columns: int = 120,
    ):
        self.contamination = float(min(0.3, max(0.005, contamination)))
        self.max_rows = int(max(500, min(250000, max_rows)))
        self.max_feature_columns = int(max(12, min(300, max_feature_columns)))
        self.scaler = RobustScaler(quantile_range=(15.0, 85.0))
        self._last_feature_importance: List[Dict[str, Any]] = []
        self._last_algorithm_summary: Dict[str, Any] = {}

    def detect(self, dataset_name: str, features: Optional[List[str]] = None) -> Dict[str, Any]:
        """Run ensemble anomaly detection on a dataset."""
        try:
            dataset_path = self._resolve_dataset_path(dataset_name)
            if not dataset_path:
                return {"error": f"Dataset not found: {dataset_name}"}

            df = pd.read_csv(dataset_path)
            if df.empty:
                return {"error": "Dataset is empty"}

            if len(df) > self.max_rows:
                # Keep newest rows when timestamp exists, otherwise tail rows.
                ts_col = self._best_timestamp_column(df.columns.tolist())
                if ts_col:
                    ordered = df.sort_values(by=ts_col, ascending=True, na_position="last")
                    df = ordered.tail(self.max_rows).copy()
                else:
                    df = df.tail(self.max_rows).copy()

            feature_frame, feature_names = self._build_feature_frame(df, include_columns=features)
            if feature_frame.empty:
                return {"error": "No usable features found in dataset for anomaly detection"}

            n_rows = len(feature_frame)
            if n_rows < 12:
                return {
                    "status": "detection_complete",
                    "algorithm": "ensemble_iforest_lof_mad",
                    "anomalies": [],
                    "total_anomalies": 0,
                    "contamination_rate": 0.0,
                    "severity_breakdown": {"critical": 0, "high": 0, "medium": 0, "low": 0},
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "note": "Dataset too small for stable unsupervised anomaly detection",
                }

            effective_contamination = self._effective_contamination(n_rows)

            X = feature_frame.to_numpy(dtype=np.float64, copy=True)
            X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)
            X_scaled = self.scaler.fit_transform(X)

            # Model 1: Isolation Forest
            iforest = IsolationForest(
                contamination=effective_contamination,
                n_estimators=320,
                max_samples="auto",
                bootstrap=True,
                random_state=42,
                n_jobs=-1,
            )
            if_pred = iforest.fit_predict(X_scaled)
            if_raw = -iforest.score_samples(X_scaled)
            if_risk = self._normalize_scores(if_raw)

            # Model 2: Local Outlier Factor
            n_neighbors = min(40, max(10, int(math.sqrt(n_rows))))
            lof = LocalOutlierFactor(
                n_neighbors=n_neighbors,
                contamination=effective_contamination,
                metric="minkowski",
                p=2,
            )
            lof_pred = lof.fit_predict(X_scaled)
            lof_raw = -lof.negative_outlier_factor_
            lof_risk = self._normalize_scores(lof_raw)

            # Model 3: Robust MAD z-score profile
            med = np.median(X_scaled, axis=0)
            mad = np.median(np.abs(X_scaled - med), axis=0)
            mad = np.where(mad < 1e-6, 1e-6, mad)
            robust_z = 0.6745 * np.abs((X_scaled - med) / mad)
            row_z = np.max(robust_z, axis=1)
            z_risk = np.clip(1.0 - np.exp(-(row_z / 4.5)), 0.0, 1.0)

            weights = self._adaptive_weights(if_risk=if_risk, lof_risk=lof_risk, z_risk=z_risk)
            combined_risk = np.clip(
                (weights["iforest"] * if_risk)
                + (weights["lof"] * lof_risk)
                + (weights["mad_profile"] * z_risk),
                0.0,
                1.0,
            )

            z_pred = np.where(z_risk >= 0.84, -1, 1)
            vote_count = (if_pred == -1).astype(int) + (lof_pred == -1).astype(int) + (z_pred == -1).astype(int)

            q25 = float(np.quantile(combined_risk, 0.25))
            q50 = float(np.quantile(combined_risk, 0.50))
            q75 = float(np.quantile(combined_risk, 0.75))
            base_threshold = float(np.quantile(combined_risk, max(0.0, 1.0 - effective_contamination)))
            iqr = max(1e-6, q75 - q25)
            adaptive_floor = min(0.78, max(0.46, q50 + (0.55 * iqr)))
            threshold = max(adaptive_floor, min(0.98, base_threshold))
            flags = (combined_risk >= threshold) | (vote_count >= 2)

            # Keep anomaly count practical and stable.
            priority = np.asarray(combined_risk + (0.08 * (vote_count / 3.0)), dtype=np.float64)
            min_expected = max(1, int(round(effective_contamination * n_rows)))
            max_expected = max(min_expected, int(round(min(0.35, effective_contamination * 2.8) * n_rows)))
            current_count = int(np.sum(flags))
            if current_count < min_expected:
                top_idx = np.argsort(priority)[::-1][:min_expected]
                flags[top_idx] = True
            elif current_count > max_expected:
                keep_idx = np.argsort(priority)[::-1][:max_expected]
                trimmed = np.zeros_like(flags, dtype=bool)
                trimmed[keep_idx] = True
                flags = trimmed

            anomalies = self._build_anomaly_rows(
                original_df=df.reset_index(drop=True),
                feature_names=feature_names,
                combined_risk=combined_risk,
                if_risk=if_risk,
                lof_risk=lof_risk,
                z_risk=z_risk,
                robust_z=robust_z,
                votes=vote_count,
                flags=flags,
            )

            self._last_feature_importance = self._estimate_feature_importance(
                robust_z=robust_z,
                feature_names=feature_names,
                flags=flags,
                combined_risk=combined_risk,
            )
            grouped_features = self._group_feature_importance(self._last_feature_importance)
            severity_breakdown = self._severity_breakdown(anomalies)
            high_confidence_count = sum(1 for row in anomalies if float(row.get("confidence") or 0.0) >= 0.78)

            self._last_algorithm_summary = {
                "algorithm": "ensemble_iforest_lof_mad",
                "rows_analyzed": int(n_rows),
                "features_used": int(len(feature_names)),
                "contamination_requested": round(float(self.contamination), 6),
                "contamination_effective": round(float(effective_contamination), 6),
                "iforest_weight": round(float(weights["iforest"]), 4),
                "lof_weight": round(float(weights["lof"]), 4),
                "mad_weight": round(float(weights["mad_profile"]), 4),
                "threshold": round(float(threshold), 6),
                "risk_stats": {
                    "median": round(q50, 6),
                    "q75": round(q75, 6),
                    "q95": round(float(np.quantile(combined_risk, 0.95)), 6),
                    "max": round(float(np.max(combined_risk)), 6),
                },
                "anomaly_count": len(anomalies),
                "high_confidence_anomalies": int(high_confidence_count),
            }

            return {
                "status": "detection_complete",
                "algorithm": "ensemble_iforest_lof_mad",
                "anomalies": anomalies,
                "total_anomalies": len(anomalies),
                "contamination_rate": round(float(len(anomalies) / max(1, n_rows)), 6),
                "severity_breakdown": severity_breakdown,
                "high_confidence_anomalies": int(high_confidence_count),
                "top_feature_groups": grouped_features[:15],
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "model_stats": self._last_algorithm_summary,
            }
        except Exception as exc:
            return {"error": f"Anomaly detection failed: {exc}"}

    def get_feature_importance(self) -> Dict[str, Any]:
        """Return top feature contribution summary from the last run."""
        if not self._last_feature_importance:
            return {
                "status": "unavailable",
                "interpretation": "Run anomaly detection first to compute feature influence.",
                "top_features": [],
                "top_fields": [],
            }
        grouped = self._group_feature_importance(self._last_feature_importance)
        return {
            "status": "ok",
            "algorithm": "ensemble_iforest_lof_mad",
            "top_features": self._last_feature_importance[:30],
            "top_fields": grouped[:20],
            "model_stats": self._last_algorithm_summary,
        }

    def _resolve_dataset_path(self, dataset_name: str) -> str:
        name = str(dataset_name or "").strip()
        if not name:
            return ""

        candidates: List[str] = []
        if os.path.isabs(name):
            candidates.append(name)
        else:
            candidates.extend(
                [
                    os.path.join(os.getcwd(), "datasets", name),
                    os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "datasets", name),
                    os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "datasets", name),
                    os.path.join(os.getcwd(), name),
                ]
            )

        for path in candidates:
            if os.path.isfile(path):
                return path
        return ""

    def _best_timestamp_column(self, columns: List[str]) -> str:
        lowered = {str(col).strip().lower(): str(col) for col in columns}
        for candidate in ("timestamp", "timecreated", "datetime", "date", "time"):
            if candidate in lowered:
                return lowered[candidate]
        return ""

    def _build_feature_frame(
        self,
        df: pd.DataFrame,
        include_columns: Optional[List[str]] = None,
    ) -> Tuple[pd.DataFrame, List[str]]:
        use_cols: List[str]
        if include_columns:
            requested = [str(c) for c in include_columns if isinstance(c, str)]
            use_cols = [c for c in requested if c in df.columns]
        else:
            use_cols = list(df.columns)

        features: Dict[str, pd.Series] = {}
        row_count = len(df)
        suspicious_regex = (
            r"(powershell|mimikatz|rundll32|regsvr32|encodedcommand|certutil|mshta|"
            r"wget|curl|wmic|bitsadmin|invoke-expression|frombase64string|nc\s+|nmap)"
        )

        for col in use_cols:
            series = df[col]
            col_name = str(col)
            lower = col_name.lower()

            if pd.api.types.is_bool_dtype(series):
                features[f"{col_name}__bool"] = series.fillna(False).astype(int)
                continue

            if pd.api.types.is_numeric_dtype(series):
                numeric = pd.to_numeric(series, errors="coerce")
                median = float(numeric.median()) if numeric.notna().any() else 0.0
                features[f"{col_name}__num"] = numeric.fillna(median)
                continue

            # Datetime expansion where possible.
            if any(token in lower for token in ("time", "date", "created", "modified")):
                parsed = pd.to_datetime(series, errors="coerce", utc=True)
                valid = int(parsed.notna().sum())
                if valid >= max(5, int(0.08 * row_count)):
                    epoch = parsed.astype("int64", copy=False).astype("float64") / 1_000_000_000.0
                    epoch = epoch.where(parsed.notna(), np.nan)
                    epoch_values = epoch.to_numpy(dtype=np.float64, copy=False)
                    finite_epoch = epoch_values[np.isfinite(epoch_values)]
                    epoch_median = float(np.median(finite_epoch)) if finite_epoch.size else 0.0
                    features[f"{col_name}__epoch"] = epoch.fillna(epoch_median)
                    features[f"{col_name}__hour"] = parsed.dt.hour.fillna(0).astype(float)
                    features[f"{col_name}__dow"] = parsed.dt.dayofweek.fillna(0).astype(float)
                    features[f"{col_name}__month"] = parsed.dt.month.fillna(0).astype(float)
                    continue

            text = series.fillna("").astype(str).str.slice(0, 4096)
            lower_text = text.str.lower()
            lengths = text.str.len().clip(0, 4096).astype(float)
            lengths_nonzero = lengths.replace(0.0, 1.0)

            value_counts = text.value_counts(dropna=False)
            occurrences = text.map(value_counts).astype(float)
            freqs = (occurrences / max(1, row_count)).astype(float)
            rare_cutoff = max(1.0 / max(1000, row_count), 0.003)

            hashes = (
                pd.util.hash_pandas_object(text, index=False)
                .astype("uint64")
                .astype("float64")
                .mod(1_000_003)
                / 1_000_003.0
            )

            keyword_hits = lower_text.str.count(suspicious_regex).astype(float)
            has_ip = lower_text.str.contains(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", regex=True).astype(float)
            token_count = text.str.count(r"\S+").clip(0, 200).astype(float)
            digit_ratio = (text.str.count(r"\d").astype(float) / lengths_nonzero).clip(0.0, 1.0)
            special_ratio = (text.str.count(r"[^A-Za-z0-9\s]").astype(float) / lengths_nonzero).clip(0.0, 1.0)
            has_path = lower_text.str.contains(
                r"[a-z]:\\|/usr/|/bin/|/tmp/|\\windows\\|\\system32\\|\\appdata\\",
                regex=True,
            ).astype(float)
            has_url = lower_text.str.contains(r"https?://|ftp://", regex=True).astype(float)
            base64_like = text.str.contains(r"(?:[A-Za-z0-9+/]{24,}={0,2})", regex=True).astype(float)
            is_rare = (freqs <= rare_cutoff).astype(float)
            is_empty = (lengths <= 0.0).astype(float)

            features[f"{col_name}__len"] = lengths
            features[f"{col_name}__freq"] = freqs.fillna(0.0)
            features[f"{col_name}__uniq_count"] = occurrences.fillna(0.0)
            features[f"{col_name}__hash"] = hashes.fillna(0.0)
            features[f"{col_name}__keyword_hits"] = keyword_hits.fillna(0.0)
            features[f"{col_name}__has_ip"] = has_ip.fillna(0.0)
            features[f"{col_name}__token_count"] = token_count.fillna(0.0)
            features[f"{col_name}__digit_ratio"] = digit_ratio.fillna(0.0)
            features[f"{col_name}__special_ratio"] = special_ratio.fillna(0.0)
            features[f"{col_name}__has_path"] = has_path.fillna(0.0)
            features[f"{col_name}__has_url"] = has_url.fillna(0.0)
            features[f"{col_name}__base64_like"] = base64_like.fillna(0.0)
            features[f"{col_name}__rare"] = is_rare.fillna(0.0)
            features[f"{col_name}__empty"] = is_empty.fillna(0.0)

        if not features:
            return pd.DataFrame(), []

        out = pd.DataFrame(features)
        out = out.replace([np.inf, -np.inf], np.nan)
        for col in out.columns:
            numeric_col = pd.to_numeric(out[col], errors="coerce")
            median = float(numeric_col.median()) if numeric_col.notna().any() else 0.0
            out[col] = numeric_col.fillna(median)

        # Keep strongest varying features if dimensionality is large.
        if out.shape[1] > self.max_feature_columns:
            variances = out.var(axis=0, numeric_only=True).sort_values(ascending=False)
            keep = list(variances.head(self.max_feature_columns).index)
            out = out[keep]

        return out, list(out.columns)

    def _normalize_scores(self, values: np.ndarray) -> np.ndarray:
        arr = np.asarray(values, dtype=np.float64)
        if arr.size == 0:
            return arr
        p2 = float(np.percentile(arr, 2))
        p98 = float(np.percentile(arr, 98))
        if abs(p98 - p2) < 1e-12:
            p2 = float(np.min(arr))
            p98 = float(np.max(arr))
        if abs(p98 - p2) < 1e-12:
            return np.zeros_like(arr)
        clipped = np.clip(arr, p2, p98)
        norm = (clipped - p2) / (p98 - p2)
        return np.clip(norm, 0.0, 1.0)

    def _effective_contamination(self, n_rows: int) -> float:
        n = max(12, int(n_rows or 12))
        min_by_size = 3.0 / float(n)
        if n < 200:
            upper = 0.18
            floor = 0.04
        elif n < 1200:
            upper = 0.12
            floor = 0.025
        else:
            upper = 0.08
            floor = 0.01
        return float(min(upper, max(floor, self.contamination, min_by_size)))

    def _adaptive_weights(self, if_risk: np.ndarray, lof_risk: np.ndarray, z_risk: np.ndarray) -> Dict[str, float]:
        base = np.asarray([0.5, 0.3, 0.2], dtype=np.float64)
        spread = np.asarray(
            [
                max(1e-6, float(np.std(if_risk))),
                max(1e-6, float(np.std(lof_risk))),
                max(1e-6, float(np.std(z_risk))),
            ],
            dtype=np.float64,
        )
        weights = base * spread
        denom = float(np.sum(weights))
        if denom <= 1e-9:
            return {"iforest": 0.5, "lof": 0.3, "mad_profile": 0.2}
        weights = weights / denom
        return {
            "iforest": float(weights[0]),
            "lof": float(weights[1]),
            "mad_profile": float(weights[2]),
        }

    def _risk_to_severity(self, risk: float, votes: int, confidence: float) -> str:
        if risk >= 0.88 or (votes >= 3 and confidence >= 0.80):
            return "critical"
        if risk >= 0.70 or confidence >= 0.75:
            return "high"
        if risk >= 0.50:
            return "medium"
        return "low"

    def _find_timestamp_value(self, row: pd.Series) -> Any:
        for candidate in ("timestamp", "Timestamp", "time", "TimeCreated", "datetime", "date"):
            if candidate in row:
                return row.get(candidate)
        return "N/A"

    def _build_anomaly_rows(
        self,
        original_df: pd.DataFrame,
        feature_names: List[str],
        combined_risk: np.ndarray,
        if_risk: np.ndarray,
        lof_risk: np.ndarray,
        z_risk: np.ndarray,
        robust_z: np.ndarray,
        votes: np.ndarray,
        flags: np.ndarray,
    ) -> List[Dict[str, Any]]:
        anomalies: List[Dict[str, Any]] = []
        indices = np.where(flags)[0].tolist()
        if not indices:
            return anomalies

        preview_cols = list(original_df.columns)[:12]
        for idx in indices:
            row = original_df.iloc[idx]
            risk_value = float(combined_risk[idx])
            vote_count = int(votes[idx])
            top_contributors = self._top_feature_contributors(
                row_z=robust_z[idx],
                feature_names=feature_names,
                limit=6,
            )
            confidence = self._anomaly_confidence(
                risk=risk_value,
                votes=vote_count,
                contributors=top_contributors,
            )
            severity = self._risk_to_severity(risk=risk_value, votes=vote_count, confidence=confidence)
            preview = {str(col): self._json_safe_value(row.get(col)) for col in preview_cols}
            anomalies.append(
                {
                    "row_index": int(idx),
                    "risk_score": round(risk_value, 6),
                    "confidence": round(confidence, 6),
                    "severity": severity,
                    "ensemble_votes": vote_count,
                    "model_scores": {
                        "iforest": round(float(if_risk[idx]), 6),
                        "lof": round(float(lof_risk[idx]), 6),
                        "mad_profile": round(float(z_risk[idx]), 6),
                    },
                    "reason": self._anomaly_reason(top_contributors),
                    "top_contributors": top_contributors,
                    "features": preview,
                    "timestamp": self._json_safe_value(self._find_timestamp_value(row)),
                }
            )

        anomalies.sort(
            key=lambda item: (
                float(item.get("risk_score") or 0.0),
                float(item.get("confidence") or 0.0),
            ),
            reverse=True,
        )
        # Keep output practical for API payload size.
        return anomalies[:1200]

    def _estimate_feature_importance(
        self,
        robust_z: np.ndarray,
        feature_names: List[str],
        flags: np.ndarray,
        combined_risk: Optional[np.ndarray] = None,
    ) -> List[Dict[str, Any]]:
        if robust_z.size == 0 or not feature_names:
            return []

        flagged_idx = np.where(flags)[0]
        if flagged_idx.size == 0:
            mean_contrib = np.mean(robust_z, axis=0)
        else:
            if combined_risk is not None and len(combined_risk) == robust_z.shape[0]:
                weights = np.clip(np.asarray(combined_risk[flagged_idx], dtype=np.float64), 1e-6, 1.0)
                mean_contrib = np.average(robust_z[flagged_idx], axis=0, weights=weights)
            else:
                mean_contrib = np.mean(robust_z[flagged_idx], axis=0)

        ranked = np.argsort(mean_contrib)[::-1]
        result: List[Dict[str, Any]] = []
        for idx in ranked[:60]:
            feature = str(feature_names[int(idx)])
            result.append(
                {
                    "feature": feature,
                    "field": feature.split("__", 1)[0],
                    "impact": round(float(mean_contrib[int(idx)]), 6),
                }
            )
        return result

    def _group_feature_importance(self, features: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        grouped: Dict[str, float] = {}
        for item in features or []:
            field = str(item.get("field") or "").strip() or str(item.get("feature") or "").split("__", 1)[0]
            impact = float(item.get("impact") or 0.0)
            grouped[field] = grouped.get(field, 0.0) + impact
        rows = [{"field": k, "impact": round(v, 6)} for k, v in grouped.items()]
        rows.sort(key=lambda x: float(x.get("impact") or 0.0), reverse=True)
        return rows

    def _top_feature_contributors(
        self,
        row_z: np.ndarray,
        feature_names: List[str],
        limit: int = 5,
    ) -> List[Dict[str, Any]]:
        arr = np.asarray(row_z, dtype=np.float64)
        if arr.size == 0 or not feature_names:
            return []
        ranked = np.argsort(arr)[::-1]
        contributors: List[Dict[str, Any]] = []
        for idx in ranked:
            score = float(arr[int(idx)])
            if score <= 0.15:
                continue
            feature = str(feature_names[int(idx)])
            contributors.append(
                {
                    "feature": feature,
                    "field": feature.split("__", 1)[0],
                    "impact": round(score, 6),
                }
            )
            if len(contributors) >= max(1, int(limit or 5)):
                break
        return contributors

    def _anomaly_confidence(self, risk: float, votes: int, contributors: List[Dict[str, Any]]) -> float:
        vote_score = min(1.0, max(0.0, float(votes) / 3.0))
        contributor_impact = 0.0
        if contributors:
            impacts = [float(item.get("impact") or 0.0) for item in contributors[:4]]
            contributor_impact = min(1.0, (sum(impacts) / max(1, len(impacts))) / 4.0)
        confidence = (0.55 * max(0.0, min(1.0, float(risk)))) + (0.30 * vote_score) + (0.15 * contributor_impact)
        return max(0.0, min(1.0, float(confidence)))

    def _anomaly_reason(self, contributors: List[Dict[str, Any]]) -> str:
        if not contributors:
            return "Ensemble model identified outlier behavior across multiple dimensions."
        fields: List[str] = []
        for item in contributors:
            field = str(item.get("field") or "").strip()
            if field and field not in fields:
                fields.append(field)
            if len(fields) >= 3:
                break
        if not fields:
            return "Ensemble model identified outlier behavior across multiple dimensions."
        return f"Outlier behavior concentrated in: {', '.join(fields)}."

    def _severity_breakdown(self, anomalies: List[Dict[str, Any]]) -> Dict[str, int]:
        out = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for item in anomalies or []:
            sev = str(item.get("severity") or "low").lower()
            if sev not in out:
                sev = "low"
            out[sev] = int(out.get(sev, 0)) + 1
        return out

    def _json_safe_value(self, value: Any) -> Any:
        if value is None:
            return None
        if isinstance(value, (int, float, bool, np.integer, np.floating)):
            return value
        text = str(value)
        if len(text) > 220:
            return text[:220] + "...<truncated>"
        return text

