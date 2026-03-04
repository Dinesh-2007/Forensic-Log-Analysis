"""
Sequence Analyzer: Detect multi-step attack behavior from event streams.

This module uses lightweight rule-based sequence detection (not LSTM) with:
- canonical event tokenization from mixed columns
- ordered fuzzy matching against ATT&CK-style patterns
- confidence scoring + overlap deduplication
"""

from __future__ import annotations

from datetime import datetime, timezone
import os
from typing import Any, Dict, List, Optional

import pandas as pd


class SequenceAnalyzer:
    """Analyzes sequences of events to detect multi-step attack patterns."""

    ATTACK_SEQUENCES = {
        "persistence_run_key": {
            "pattern": ["process_spawn", "registry_modification", "system_restart"],
            "mitre": "T1547.001",
            "severity": "critical",
            "description": "Potential persistence via Registry Run key",
        },
        "fileless_malware": {
            "pattern": ["powershell_execution", "script_block_logging", "network_connection"],
            "mitre": "T1059.001",
            "severity": "critical",
            "description": "Potential fileless execution chain",
        },
        "lateral_movement": {
            "pattern": ["logon_activity", "process_spawn", "network_connection"],
            "mitre": "T1021",
            "severity": "high",
            "description": "Potential lateral movement indicators",
        },
        "privilege_escalation": {
            "pattern": ["process_spawn", "token_impersonation", "registry_modification"],
            "mitre": "T1134",
            "severity": "high",
            "description": "Potential privilege escalation sequence",
        },
    }

    def __init__(self):
        self.sequences: List[Dict[str, Any]] = []

    def analyze(self, dataset_name: str, window_size: int = 10, dataset_path: Optional[str] = None) -> Dict[str, Any]:
        """Analyze sequential patterns in logs."""
        try:
            resolved_path = str(dataset_path or self._resolve_dataset_path(dataset_name))
            if not resolved_path or not os.path.isfile(resolved_path):
                return {"error": f"Dataset not found: {dataset_name}"}

            df = pd.read_csv(resolved_path)
            if df.empty:
                return {
                    "status": "sequence_analysis_complete",
                    "sequences": [],
                    "total_sequences": 0,
                    "timeline_infection_probability": 0.0,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "note": "Dataset is empty",
                }

            effective_window = max(4, min(40, int(window_size or 10)))
            ts_col = self._best_timestamp_column(df.columns.tolist())
            if ts_col:
                parsed_ts = pd.to_datetime(df[ts_col], errors="coerce", utc=True)
            else:
                parsed_ts = pd.Series([pd.NaT] * len(df))
            if int(parsed_ts.notna().sum()) >= max(5, int(0.05 * len(df))):
                df = df.copy()
                df["_sequence_ts"] = parsed_ts
                df = df.sort_values("_sequence_ts", ascending=True, na_position="last").reset_index(drop=True)
            else:
                # Preserve row order when timestamp quality is poor.
                df = df.reset_index(drop=True).copy()
                df["_sequence_ts"] = pd.NaT

            df["_event_token"] = df.apply(self._canonical_event_token, axis=1)
            valid = df[df["_event_token"] != "generic_event"].copy()
            if len(valid) >= max(8, int(0.2 * len(df))):
                df = valid.reset_index(drop=True)

            if len(df) < effective_window:
                return {
                    "status": "sequence_analysis_complete",
                    "sequences": [],
                    "total_sequences": 0,
                    "timeline_infection_probability": 0.0,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "note": "Not enough events for sequence analysis",
                }

            candidates: List[Dict[str, Any]] = []
            for i in range(0, len(df) - effective_window + 1):
                window = df.iloc[i : i + effective_window]
                event_sequence = window["_event_token"].tolist()
                for seq_name, seq_def in self.ATTACK_SEQUENCES.items():
                    match_ratio = self._sequence_match_ratio(event_sequence, seq_def["pattern"])
                    if match_ratio < 0.67:
                        continue
                    confidence = self._calculate_sequence_confidence(window, match_ratio)
                    start_ts = self._safe_ts(window.iloc[0].get("_sequence_ts"))
                    end_ts = self._safe_ts(window.iloc[-1].get("_sequence_ts"))
                    candidates.append(
                        {
                            "attack_type": seq_name,
                            "description": seq_def["description"],
                            "severity": seq_def["severity"],
                            "mitre_technique": seq_def["mitre"],
                            "start_time": start_ts,
                            "end_time": end_ts,
                            "events_count": int(len(window)),
                            "confidence": float(round(confidence, 6)),
                            "_start_idx": int(i),
                            "_end_idx": int(i + effective_window - 1),
                            "_match_ratio": float(round(match_ratio, 6)),
                        }
                    )

            detected_sequences = self._deduplicate_sequences(candidates)
            for item in detected_sequences:
                item.pop("_start_idx", None)
                item.pop("_end_idx", None)
                item.pop("_match_ratio", None)

            severity_breakdown = {"critical": 0, "high": 0, "medium": 0, "low": 0}
            weighted_sum = 0.0
            severity_weight = {"critical": 1.4, "high": 1.0, "medium": 0.7, "low": 0.45}
            for item in detected_sequences:
                sev = str(item.get("severity") or "low").lower()
                if sev not in severity_breakdown:
                    sev = "low"
                severity_breakdown[sev] = int(severity_breakdown.get(sev, 0)) + 1
                weighted_sum += float(item.get("confidence") or 0.0) * float(severity_weight.get(sev, 0.5))

            normalization_base = max(1.0, len(df) / float(max(4, effective_window)))
            timeline_score = min(100.0, (weighted_sum / normalization_base) * 180.0)

            return {
                "status": "sequence_analysis_complete",
                "sequences": detected_sequences,
                "total_sequences": len(detected_sequences),
                "timeline_infection_probability": round(float(timeline_score), 2),
                "severity_breakdown": severity_breakdown,
                "window_size": int(effective_window),
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }

        except Exception as e:
            return {"error": f"Sequence analysis failed: {str(e)}"}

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
        lookup = {str(col).strip().lower(): str(col) for col in columns}
        for candidate in ("timestamp", "timecreated", "datetime", "date", "time"):
            if candidate in lookup:
                return lookup[candidate]
        return ""

    def _event_text(self, row: pd.Series) -> str:
        parts: List[str] = []
        for col in (
            "event_type",
            "EventType",
            "event",
            "action",
            "Action",
            "message",
            "Message",
            "detail",
            "details",
            "source",
            "Source",
            "EventID",
            "event_id",
        ):
            if col in row and row.get(col) is not None:
                parts.append(str(row.get(col)))
        return " ".join(parts).strip().lower()

    def _canonical_event_token(self, row: pd.Series) -> str:
        text = self._event_text(row)
        if not text:
            return "generic_event"

        checks = [
            ("powershell_execution", ["powershell", "pwsh", "encodedcommand", "script block", "4104"]),
            ("script_block_logging", ["script block", "4104", "powershell script"]),
            ("process_spawn", ["process create", "process spawn", "new process", "4688", "exec", "cmd.exe", "rundll32"]),
            ("registry_modification", ["registry", "currentversion\\run", "reg add", "autorun", "run key"]),
            ("network_connection", ["network", "tcp", "udp", "remote_ip", "dns", "connection"]),
            ("logon_activity", ["logon", "login", "authentication", "4624", "4625"]),
            ("token_impersonation", ["token impersonation", "privilege", "4672"]),
            ("system_restart", ["restart", "reboot", "shutdown", "1074", "system start"]),
        ]
        for token, keywords in checks:
            if any(keyword in text for keyword in keywords):
                return token
        return "generic_event"

    def _sequence_match_ratio(self, observed: List[str], pattern: List[str]) -> float:
        if not pattern:
            return 0.0
        pattern_idx = 0
        for event in observed:
            if pattern_idx < len(pattern) and self._event_match(event, pattern[pattern_idx]):
                pattern_idx += 1
        return float(pattern_idx) / float(max(1, len(pattern)))

    def _event_match(self, event: str, pattern_element: str) -> bool:
        return str(event or "").strip().lower() == str(pattern_element or "").strip().lower()

    def _calculate_sequence_confidence(self, window: pd.DataFrame, match_ratio: float) -> float:
        confidence = 0.35 + (0.45 * max(0.0, min(1.0, float(match_ratio))))

        if "_sequence_ts" in window.columns:
            ts_valid = window["_sequence_ts"].dropna()
            if len(ts_valid) >= 2:
                span_seconds = float((ts_valid.iloc[-1] - ts_valid.iloc[0]).total_seconds())
                if span_seconds <= 90:
                    confidence += 0.18
                elif span_seconds <= 600:
                    confidence += 0.10
                else:
                    confidence += 0.04

        # Confidence boost when window itself carries elevated risk markers.
        if "risk_score" in window.columns:
            numeric_risk = pd.to_numeric(window["risk_score"], errors="coerce")
            if numeric_risk.notna().any():
                avg_risk = float(numeric_risk.fillna(0.0).mean())
                confidence += min(0.22, max(0.0, avg_risk * 0.25))

        return float(min(1.0, max(0.0, confidence)))

    def _deduplicate_sequences(self, candidates: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        if not candidates:
            return []

        ordered = sorted(
            candidates,
            key=lambda row: (float(row.get("confidence") or 0.0), float(row.get("_match_ratio") or 0.0)),
            reverse=True,
        )
        kept: List[Dict[str, Any]] = []
        for cand in ordered:
            c_type = str(cand.get("attack_type") or "")
            c_start = int(cand.get("_start_idx") or 0)
            c_end = int(cand.get("_end_idx") or 0)
            overlapped = False
            for existing in kept:
                if str(existing.get("attack_type") or "") != c_type:
                    continue
                e_start = int(existing.get("_start_idx") or 0)
                e_end = int(existing.get("_end_idx") or 0)
                inter = max(0, min(c_end, e_end) - max(c_start, e_start) + 1)
                union = max(1, max(c_end, e_end) - min(c_start, e_start) + 1)
                overlap_ratio = float(inter) / float(union)
                if overlap_ratio >= 0.55:
                    overlapped = True
                    break
            if not overlapped:
                kept.append(cand)

        kept.sort(
            key=lambda row: (
                self._safe_sort_ts(str(row.get("start_time") or "")),
                float(row.get("confidence") or 0.0),
            ),
            reverse=False,
        )
        return kept

    def build_golden_thread(self, dataset_name: str, dataset_path: Optional[str] = None) -> List[Dict[str, Any]]:
        """Build timeline of event progression."""
        try:
            resolved_path = str(dataset_path or self._resolve_dataset_path(dataset_name))
            if not resolved_path or not os.path.isfile(resolved_path):
                return [{"error": f"Dataset not found: {dataset_name}"}]

            df = pd.read_csv(resolved_path)
            if df.empty:
                return []

            ts_col = self._best_timestamp_column(df.columns.tolist())
            if ts_col:
                parsed_ts = pd.to_datetime(df[ts_col], errors="coerce", utc=True)
                df = df.copy()
                df["_timeline_ts"] = parsed_ts
                df = df.sort_values("_timeline_ts", ascending=True, na_position="last")
            else:
                df = df.copy()
                df["_timeline_ts"] = pd.NaT

            timeline: List[Dict[str, Any]] = []
            for _, row in df.iterrows():
                token = self._canonical_event_token(row)
                timeline.append(
                    {
                        "timestamp": self._safe_ts(row.get("_timeline_ts")),
                        "event_type": row.get("event_type", row.get("EventType", token)),
                        "severity": self._row_severity(row),
                        "details": {
                            "event_token": token,
                        },
                    }
                )
            return timeline
        except Exception as e:
            return [{"error": str(e)}]

    def _row_severity(self, row: pd.Series) -> str:
        """Determine display severity from row risk markers."""
        value = row.get("risk_score")
        try:
            risk = float(value)
        except Exception:
            risk = 0.0
        if risk > 0.80:
            return "red"
        if risk > 0.50:
            return "yellow"
        return "green"

    def _safe_ts(self, value: Any) -> str:
        if value is None or value is pd.NaT:
            return datetime.now(timezone.utc).isoformat()
        try:
            if hasattr(value, "isoformat"):
                return value.isoformat()
            parsed = pd.to_datetime(value, errors="coerce", utc=True)
            if pd.isna(parsed):
                return datetime.now(timezone.utc).isoformat()
            return parsed.isoformat()
        except Exception:
            return datetime.now(timezone.utc).isoformat()

    def _safe_sort_ts(self, value: str) -> str:
        raw = str(value or "").strip()
        if not raw:
            return datetime.now(timezone.utc).isoformat()
        return raw
