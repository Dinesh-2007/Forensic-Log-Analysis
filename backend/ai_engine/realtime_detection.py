"""Realtime detection engine: rule-based evidence alerts + per-host baseline suppression."""

from __future__ import annotations

from datetime import datetime
import ipaddress
import re
from typing import Any, Dict, List, Optional, Tuple


SEVERITY_WEIGHTS = {
    "critical": 18,
    "high": 10,
    "medium": 5,
    "low": 2,
}


class RealtimeDetectionEngine:
    def __init__(self, min_baseline_runs: int = 3):
        self.min_baseline_runs = max(1, int(min_baseline_runs or 3))

    def analyze(
        self,
        artifacts: Dict[str, Any],
        host_key: str,
        baseline: Optional[Dict[str, Any]] = None,
        allowlists: Optional[Dict[str, List[str]]] = None,
        scrape_ts: Optional[str] = None,
    ) -> Dict[str, Any]:
        ts = str(scrape_ts or datetime.utcnow().isoformat())
        host = str(host_key or "unknown")
        baseline = baseline if isinstance(baseline, dict) else {}
        allowlists = allowlists if isinstance(allowlists, dict) else {}

        processes = self._flatten_processes(((artifacts.get("processes") or {}).get("root_processes") or []))
        events = ((artifacts.get("event_logs") or {}).get("critical_events") or [])
        network = ((artifacts.get("network") or {}).get("connections") or [])
        registry = (artifacts.get("registry") or {}).get("run_keys") or {}

        alerts: List[Dict[str, Any]] = []
        suppressed: List[Dict[str, Any]] = []
        logs: List[Dict[str, Any]] = []

        proc_allow = {x.lower() for x in (allowlists.get("process_names") or []) if isinstance(x, str)}
        source_allow = {x.lower() for x in (allowlists.get("event_sources") or []) if isinstance(x, str)}
        ip_allow = {x for x in (allowlists.get("remote_ips") or []) if isinstance(x, str)}

        # Build known sets from baseline counters.
        baseline_known_proc = {
            k for k, v in (baseline.get("process_name_counts") or {}).items()
            if isinstance(k, str) and int(v or 0) >= 3
        }
        baseline_known_sources = {
            k for k, v in (baseline.get("event_source_counts") or {}).items()
            if isinstance(k, str) and int(v or 0) >= 3
        }
        baseline_known_ips = {
            k for k, v in (baseline.get("remote_ip_counts") or {}).items()
            if isinstance(k, str) and int(v or 0) >= 3
        }

        logs.append(self._log(ts, "collector", "info", f"Collected processes={len(processes)}, events={len(events)}, network={len(network)}"))

        suspicious_process_pids = set()
        suspicious_network_pids = set()

        # ----------------------------
        # Process rules
        # ----------------------------
        suspicious_terms = [
            "-enc",
            "encodedcommand",
            "base64",
            "mimikatz",
            "rundll32",
            "regsvr32",
            "mshta",
            "certutil",
            "invoke-webrequest",
            "downloadstring",
        ]
        for proc in processes:
            pid = self._to_int(proc.get("pid"))
            name = str(proc.get("name") or "")
            exe = str(proc.get("exe") or "")
            cmd = str(proc.get("cmdline") or "")
            flags = [str(f) for f in (proc.get("forensic_flags") or []) if f]
            haystack = f"{name} {exe} {cmd}".lower()

            if not name and not exe and not cmd:
                continue

            matched_terms = [t for t in suspicious_terms if t in haystack]
            if matched_terms:
                sev = "high" if any(t in haystack for t in ["mimikatz", "encodedcommand", "downloadstring"]) else "medium"
                alert = self._alert(
                    rule_id="PROC_SUSPICIOUS_COMMAND",
                    module="process",
                    severity=sev,
                    alert_type="suspicious_process",
                    details=f"{name or 'unknown'} PID {pid} matched suspicious command indicators: {', '.join(sorted(set(matched_terms)))}",
                    evidence_ref=f"pid:{pid}",
                    evidence={"pid": pid, "name": name, "exe": exe, "cmdline": cmd[:220], "flags": flags},
                )
                if self._should_suppress_process(alert, name, proc_allow, baseline_known_proc):
                    suppressed.append(self._suppressed(alert, "baseline_process_allowlist"))
                else:
                    alerts.append(alert)
                    suspicious_process_pids.add(pid)

            elif flags:
                alert = self._alert(
                    rule_id="PROC_FLAGGED",
                    module="process",
                    severity="medium",
                    alert_type="process_flag",
                    details=f"{name or 'unknown'} PID {pid} reported forensic flags: {', '.join(sorted(set(flags)))}",
                    evidence_ref=f"pid:{pid}",
                    evidence={"pid": pid, "name": name, "exe": exe, "flags": flags},
                )
                if self._should_suppress_process(alert, name, proc_allow, baseline_known_proc):
                    suppressed.append(self._suppressed(alert, "baseline_process_allowlist"))
                else:
                    alerts.append(alert)
                    suspicious_process_pids.add(pid)

        # ----------------------------
        # Network rules
        # ----------------------------
        risky_ports = {23, 4444, 5555, 6666, 31337}
        script_engines = {"powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe"}
        external_connections = 0
        for conn in network:
            remote_ip = str(conn.get("remote_ip") or conn.get("remote_addr") or "")
            remote_port = self._to_int(conn.get("remote_port"))
            pid = self._to_int(conn.get("pid"))
            proc_name = str(conn.get("process_name") or "").lower()
            is_external = self._is_external_ip(remote_ip)

            if not remote_ip:
                continue

            if is_external:
                external_connections += 1

            if is_external and remote_port in risky_ports:
                alert = self._alert(
                    rule_id="NET_RISKY_EXTERNAL_PORT",
                    module="network",
                    severity="high",
                    alert_type="network_anomaly",
                    details=f"External connection on risky port: {remote_ip}:{remote_port} by PID {pid}",
                    evidence_ref=f"{remote_ip}:{remote_port}",
                    evidence={"remote_ip": remote_ip, "remote_port": remote_port, "pid": pid},
                )
                if self._should_suppress_network(alert, remote_ip, ip_allow, baseline_known_ips):
                    suppressed.append(self._suppressed(alert, "baseline_remote_ip_allowlist"))
                else:
                    alerts.append(alert)
                    suspicious_network_pids.add(pid)

            elif is_external and proc_name in script_engines and remote_port not in {80, 443, 53, 123}:
                alert = self._alert(
                    rule_id="NET_SCRIPT_ENGINE_EXTERNAL",
                    module="network",
                    severity="medium",
                    alert_type="network_anomaly",
                    details=f"Script engine network behavior: {proc_name} PID {pid} -> {remote_ip}:{remote_port}",
                    evidence_ref=f"{remote_ip}:{remote_port}",
                    evidence={"remote_ip": remote_ip, "remote_port": remote_port, "pid": pid, "process": proc_name},
                )
                if self._should_suppress_network(alert, remote_ip, ip_allow, baseline_known_ips):
                    suppressed.append(self._suppressed(alert, "baseline_remote_ip_allowlist"))
                else:
                    alerts.append(alert)
                    suspicious_network_pids.add(pid)

        # ----------------------------
        # Registry rules
        # ----------------------------
        suspicious_reg_terms = ["\\appdata\\", "\\temp\\", "powershell", "rundll32", "mshta", "wscript", "/tmp/"]
        if isinstance(registry, dict):
            for key_path, entry in registry.items():
                if isinstance(entry, dict) and entry.get("error"):
                    continue
                value = entry.get("value") if isinstance(entry, dict) else entry
                text = f"{key_path} {value}".lower()
                if any(t in text for t in suspicious_reg_terms):
                    alerts.append(
                        self._alert(
                            rule_id="REG_PERSISTENCE_SUSPICIOUS",
                            module="registry",
                            severity="high" if "run" in str(key_path).lower() else "medium",
                            alert_type="registry_persistence",
                            details=f"Suspicious persistence value: {str(key_path)} -> {str(value)[:180]}",
                            evidence_ref=str(key_path),
                            evidence={"key_path": key_path, "value": str(value)[:220]},
                        )
                    )
        elif isinstance(registry, list):
            for entry in registry:
                if not isinstance(entry, dict):
                    continue
                key_path = str(entry.get("path") or entry.get("key") or "")
                value = str(entry.get("value") or "")
                text = f"{key_path} {value}".lower()
                if any(t in text for t in suspicious_reg_terms):
                    alerts.append(
                        self._alert(
                            rule_id="REG_PERSISTENCE_SUSPICIOUS",
                            module="registry",
                            severity="medium",
                            alert_type="registry_persistence",
                            details=f"Suspicious persistence value: {key_path} -> {value[:180]}",
                            evidence_ref=key_path,
                            evidence={"key_path": key_path, "value": value[:220]},
                        )
                    )

        # ----------------------------
        # Event rules
        # ----------------------------
        event_rules = {
            1102: ("critical", "EVT_LOG_CLEARED"),
            4104: ("critical", "EVT_POWERSHELL_SCRIPTBLOCK"),
            7045: ("high", "EVT_NEW_SERVICE"),
            4698: ("high", "EVT_SCHEDULED_TASK_CREATED"),
            4719: ("high", "EVT_AUDIT_POLICY_CHANGED"),
            4625: ("medium", "EVT_LOGON_FAILURE"),
            4688: ("medium", "EVT_PROCESS_CREATE"),
        }
        auth_failures = 0
        system_error_count = 0
        system_error_sources: Dict[str, int] = {}
        system_error_patterns: Dict[str, int] = {}
        system_error_terms = [
            "out of memory",
            "nv_err",
            "nvrm",
            "acpi error",
            "kernel panic",
            "segfault",
            "i/o error",
            "call trace",
            "hardware error",
            "gpu",
            "oom-killer",
        ]
        for evt in events:
            raw_id = evt.get("event_id")
            if raw_id is None:
                raw_id = evt.get("EventID")
            event_id = self._to_int(raw_id, default=-1)
            source = str(evt.get("source") or evt.get("Source") or "")
            source_lower = source.lower()
            message = str(evt.get("message") or evt.get("Message") or evt.get("detail") or "")
            message_lower = message.lower()
            level_raw = evt.get("level") or evt.get("Level") or (evt.get("forensic_significance") or {}).get("severity")
            severity = self._normalize_event_severity(level_raw, (evt.get("forensic_significance") or {}).get("severity"))

            if event_id == 4625 or any(x in message_lower for x in ["failed password", "authentication failure", "invalid user", "login failed"]):
                auth_failures += 1

            source_is_system = any(
                token in source_lower
                for token in ["kernel", "systemd", "acpi", "nvrm", "gpu", "driver", "hardware"]
            )
            message_is_system_error = any(term in message_lower for term in system_error_terms)
            if (severity in {"high", "critical"} or event_id in {0, 1, 2, 3}) and (source_is_system or message_is_system_error):
                system_error_count += 1
                src_key = source.strip() or "unknown"
                system_error_sources[src_key] = int(system_error_sources.get(src_key) or 0) + 1
                signature = self._event_message_signature(message)
                if signature:
                    system_error_patterns[signature] = int(system_error_patterns.get(signature) or 0) + 1

            if event_id in event_rules:
                sev, rule_id = event_rules[event_id]
                alert = self._alert(
                    rule_id=rule_id,
                    module="event",
                    severity=sev,
                    alert_type="suspicious_event",
                    details=f"EventID {event_id} from {source}: {message[:180]}",
                    evidence_ref=f"event:{event_id}",
                    evidence={"event_id": event_id, "source": source, "message": message[:240]},
                )
                if self._should_suppress_event(alert, source_lower, source_allow, baseline_known_sources):
                    suppressed.append(self._suppressed(alert, "baseline_event_source_allowlist"))
                else:
                    alerts.append(alert)

        if auth_failures >= 5:
            alerts.append(
                self._alert(
                    rule_id="AUTH_FAILURE_SPIKE",
                    module="event",
                    severity="high" if auth_failures >= 15 else "medium",
                    alert_type="authentication_failures",
                    details=f"Detected {auth_failures} authentication failures in collected logs",
                    evidence_ref="event:4625",
                    evidence={"auth_failures": auth_failures},
                )
            )

        if system_error_count >= 8:
            top_source, top_source_count = ("unknown", 0)
            if system_error_sources:
                top_source, top_source_count = sorted(
                    system_error_sources.items(),
                    key=lambda item: item[1],
                    reverse=True,
                )[0]
            top_pattern, top_pattern_count = ("", 0)
            if system_error_patterns:
                top_pattern, top_pattern_count = sorted(
                    system_error_patterns.items(),
                    key=lambda item: item[1],
                    reverse=True,
                )[0]
            alerts.append(
                self._alert(
                    rule_id="EVT_SYSTEM_ERROR_CLUSTER",
                    module="event",
                    severity="medium" if system_error_count >= 30 else "low",
                    alert_type="system_error_cluster",
                    details=(
                        f"Detected {system_error_count} high-severity system error events "
                        f"(top source: {top_source}={top_source_count})."
                    ),
                    evidence_ref=f"source:{top_source}",
                    evidence={
                        "system_error_events": system_error_count,
                        "top_source": top_source,
                        "top_source_count": top_source_count,
                        "top_pattern": top_pattern[:120],
                        "top_pattern_count": top_pattern_count,
                    },
                )
            )

        if system_error_patterns:
            top_pattern, top_pattern_count = sorted(
                system_error_patterns.items(),
                key=lambda item: item[1],
                reverse=True,
            )[0]
            if top_pattern_count >= 5:
                alerts.append(
                    self._alert(
                        rule_id="EVT_REPEATED_ERROR_PATTERN",
                        module="event",
                        severity="medium" if top_pattern_count >= 12 else "low",
                        alert_type="system_error_pattern",
                        details=f"Repeated system error pattern detected ({top_pattern_count}x): {top_pattern[:140]}",
                        evidence_ref="event:system_error_pattern",
                        evidence={
                            "pattern": top_pattern[:180],
                            "count": top_pattern_count,
                        },
                    )
                )

        # Cross-artifact correlation.
        for pid in sorted({p for p in suspicious_process_pids if p > 0}.intersection({p for p in suspicious_network_pids if p > 0}))[:10]:
            alerts.append(
                self._alert(
                    rule_id="CORR_PROCESS_NETWORK",
                    module="correlation",
                    severity="high",
                    alert_type="cross_artifact_correlation",
                    details=f"PID {pid} appears in suspicious process and suspicious network activity",
                    evidence_ref=f"pid:{pid}",
                    evidence={"pid": pid},
                )
            )

        features = self._build_feature_vector(processes, events, network, registry, auth_failures, external_connections)
        baseline_alerts = self._baseline_spike_alerts(features, baseline)
        alerts.extend(baseline_alerts)

        final_alerts = self._dedupe_alerts(alerts)
        suppressed = self._dedupe_suppressed(suppressed)

        risk_score = min(100, sum(SEVERITY_WEIGHTS.get(str(a.get("severity") or "medium").lower(), 4) for a in final_alerts))
        risk_level = self._score_to_level(risk_score)

        for alert in final_alerts:
            logs.append(self._log(ts, "rule_engine", "warning", f"{alert.get('rule_id')}: {alert.get('details')}", alert.get("evidence_ref"), {
                "severity": alert.get("severity"),
                "module": alert.get("module"),
            }))
        for entry in suppressed:
            logs.append(self._log(ts, "rule_engine", "info", f"Suppressed {entry.get('rule_id')} ({entry.get('suppression_reason')})", entry.get("evidence_ref"), {
                "severity": entry.get("severity"),
            }))

        new_baseline = self._update_baseline(baseline, features, processes, events, network)

        return {
            "alerts": final_alerts,
            "suppressed_alerts": suppressed,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "feature_vector": features,
            "baseline": {
                "host_key": host,
                "runs_seen": int(new_baseline.get("runs_seen") or 0),
                "metrics": new_baseline.get("metric_means") or {},
                "updated_at": ts,
            },
            "baseline_profile": new_baseline,
            "scraper_logs": logs,
        }

    # ----------------------------
    # Helper methods
    # ----------------------------
    def _flatten_processes(self, roots: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        rows: List[Dict[str, Any]] = []

        def walk(nodes: List[Dict[str, Any]]):
            for node in nodes or []:
                if isinstance(node, dict):
                    rows.append(node)
                    walk(node.get("children") or [])

        walk(roots)
        return rows

    def _build_feature_vector(
        self,
        processes: List[Dict[str, Any]],
        events: List[Dict[str, Any]],
        network: List[Dict[str, Any]],
        registry: Any,
        auth_failures: int,
        external_connections: int,
    ) -> Dict[str, Any]:
        proc_names = [str(p.get("name") or "").lower() for p in processes if p.get("name")]
        event_sources = [str(e.get("source") or "").lower() for e in events if e.get("source")]
        remote_ips = [str(c.get("remote_ip") or c.get("remote_addr") or "") for c in network if (c.get("remote_ip") or c.get("remote_addr"))]

        if isinstance(registry, dict):
            registry_count = len(registry)
        elif isinstance(registry, list):
            registry_count = len(registry)
        else:
            registry_count = 0

        return {
            "process_count": len(processes),
            "event_count": len(events),
            "network_count": len(network),
            "registry_count": registry_count,
            "auth_failures": int(auth_failures or 0),
            "external_connections": int(external_connections or 0),
            "unique_process_names": len(set(proc_names)),
            "unique_event_sources": len(set(event_sources)),
            "unique_remote_ips": len(set(remote_ips)),
            "top_process_names": self._top_counts(proc_names, limit=30),
            "top_event_sources": self._top_counts(event_sources, limit=30),
            "top_remote_ips": self._top_counts(remote_ips, limit=30),
        }

    def _baseline_spike_alerts(self, features: Dict[str, Any], baseline: Dict[str, Any]) -> List[Dict[str, Any]]:
        alerts: List[Dict[str, Any]] = []
        runs_seen = int((baseline or {}).get("runs_seen") or 0)
        metric_means = (baseline or {}).get("metric_means") or {}
        if runs_seen < self.min_baseline_runs:
            return alerts

        def mean_of(metric: str) -> float:
            return float(metric_means.get(metric) or 0.0)

        event_count = int(features.get("event_count") or 0)
        external_connections = int(features.get("external_connections") or 0)
        auth_failures = int(features.get("auth_failures") or 0)

        if event_count > max(int(mean_of("event_count") * 2.2), int(mean_of("event_count") + 500)):
            alerts.append(
                self._alert(
                    rule_id="BASELINE_EVENT_SPIKE",
                    module="baseline",
                    severity="high",
                    alert_type="baseline_anomaly",
                    details=f"Event volume spike versus host baseline (current={event_count}, mean={int(mean_of('event_count'))})",
                    evidence_ref="feature:event_count",
                    evidence={"current": event_count, "mean": mean_of("event_count")},
                )
            )

        if external_connections > max(int(mean_of("external_connections") * 3.0), int(mean_of("external_connections") + 10)):
            alerts.append(
                self._alert(
                    rule_id="BASELINE_EXTERNAL_CONN_SPIKE",
                    module="baseline",
                    severity="medium",
                    alert_type="baseline_anomaly",
                    details=f"External connection spike versus baseline (current={external_connections}, mean={int(mean_of('external_connections'))})",
                    evidence_ref="feature:external_connections",
                    evidence={"current": external_connections, "mean": mean_of("external_connections")},
                )
            )

        if auth_failures > max(int(mean_of("auth_failures") * 3.0), 6):
            alerts.append(
                self._alert(
                    rule_id="BASELINE_AUTH_FAILURE_SPIKE",
                    module="baseline",
                    severity="high",
                    alert_type="baseline_anomaly",
                    details=f"Authentication failure spike versus baseline (current={auth_failures}, mean={int(mean_of('auth_failures'))})",
                    evidence_ref="feature:auth_failures",
                    evidence={"current": auth_failures, "mean": mean_of("auth_failures")},
                )
            )

        return alerts

    def _update_baseline(
        self,
        baseline: Dict[str, Any],
        features: Dict[str, Any],
        processes: List[Dict[str, Any]],
        events: List[Dict[str, Any]],
        network: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        profile = dict(baseline or {})
        runs_seen = int(profile.get("runs_seen") or 0)
        n = runs_seen
        metric_means = dict(profile.get("metric_means") or {})

        for key in ["process_count", "event_count", "network_count", "registry_count", "auth_failures", "external_connections"]:
            value = float(features.get(key) or 0.0)
            prev = float(metric_means.get(key) or 0.0)
            metric_means[key] = ((prev * n) + value) / float(n + 1)

        proc_counter = dict(profile.get("process_name_counts") or {})
        source_counter = dict(profile.get("event_source_counts") or {})
        ip_counter = dict(profile.get("remote_ip_counts") or {})

        for proc in processes:
            name = str(proc.get("name") or "").lower().strip()
            if name:
                proc_counter[name] = int(proc_counter.get(name) or 0) + 1

        for evt in events:
            source = str(evt.get("source") or "").lower().strip()
            if source:
                source_counter[source] = int(source_counter.get(source) or 0) + 1

        for conn in network:
            remote_ip = str(conn.get("remote_ip") or conn.get("remote_addr") or "").strip()
            if remote_ip:
                ip_counter[remote_ip] = int(ip_counter.get(remote_ip) or 0) + 1

        profile["runs_seen"] = n + 1
        profile["metric_means"] = metric_means
        profile["process_name_counts"] = self._compact_counter(proc_counter, limit=500)
        profile["event_source_counts"] = self._compact_counter(source_counter, limit=500)
        profile["remote_ip_counts"] = self._compact_counter(ip_counter, limit=500)
        profile["updated_at"] = datetime.utcnow().isoformat()
        return profile

    def _should_suppress_process(self, alert: Dict[str, Any], proc_name: str, allowlist: set, baseline_known: set) -> bool:
        lower_name = str(proc_name or "").lower().strip()
        if lower_name and lower_name in allowlist and str(alert.get("severity") or "").lower() != "critical":
            return True
        if lower_name and lower_name in baseline_known and str(alert.get("severity") or "").lower() in {"low", "medium"}:
            return True
        return False

    def _should_suppress_network(self, alert: Dict[str, Any], remote_ip: str, allowlist: set, baseline_known: set) -> bool:
        if remote_ip in allowlist and str(alert.get("severity") or "").lower() != "critical":
            return True
        if remote_ip in baseline_known and str(alert.get("severity") or "").lower() in {"low", "medium"}:
            return True
        return False

    def _should_suppress_event(self, alert: Dict[str, Any], source_lower: str, allowlist: set, baseline_known: set) -> bool:
        if source_lower and source_lower in allowlist and str(alert.get("severity") or "").lower() in {"low", "medium"}:
            return True
        if source_lower and source_lower in baseline_known and str(alert.get("severity") or "").lower() in {"low", "medium"}:
            return True
        return False

    def _alert(
        self,
        rule_id: str,
        module: str,
        severity: str,
        alert_type: str,
        details: str,
        evidence_ref: str,
        evidence: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        sev = str(severity or "medium").lower()
        return {
            "type": str(alert_type or "rule_alert"),
            "severity": sev if sev in {"critical", "high", "medium", "low"} else "medium",
            "details": str(details or ""),
            "evidence_ref": str(evidence_ref or ""),
            "rule_id": str(rule_id or "RULE"),
            "module": str(module or "rule_engine"),
            "evidence": evidence or {},
        }

    def _suppressed(self, alert: Dict[str, Any], reason: str) -> Dict[str, Any]:
        out = dict(alert or {})
        out["suppression_reason"] = reason
        return out

    def _dedupe_alerts(self, alerts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        seen = set()
        deduped = []
        for alert in alerts or []:
            key = (
                str(alert.get("rule_id") or ""),
                str(alert.get("evidence_ref") or ""),
                str(alert.get("details") or ""),
                str(alert.get("severity") or ""),
            )
            if key in seen:
                continue
            seen.add(key)
            deduped.append(alert)
        return deduped[:200]

    def _dedupe_suppressed(self, alerts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        seen = set()
        deduped = []
        for alert in alerts or []:
            key = (
                str(alert.get("rule_id") or ""),
                str(alert.get("evidence_ref") or ""),
                str(alert.get("suppression_reason") or ""),
            )
            if key in seen:
                continue
            seen.add(key)
            deduped.append(alert)
        return deduped[:200]

    def _top_counts(self, values: List[str], limit: int = 30) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for raw in values:
            key = str(raw or "").strip().lower()
            if not key:
                continue
            counts[key] = int(counts.get(key) or 0) + 1
        items = sorted(counts.items(), key=lambda x: x[1], reverse=True)[: max(1, int(limit or 30))]
        return {k: v for k, v in items}

    def _compact_counter(self, counter: Dict[str, Any], limit: int = 500) -> Dict[str, int]:
        items = sorted(((str(k), int(v or 0)) for k, v in (counter or {}).items() if k), key=lambda x: x[1], reverse=True)
        return {k: v for k, v in items[: max(1, int(limit or 500))]}

    def _score_to_level(self, score: int) -> str:
        value = int(score or 0)
        if value >= 75:
            return "critical"
        if value >= 50:
            return "high"
        if value >= 20:
            return "medium"
        return "low"

    def _is_external_ip(self, raw_ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(str(raw_ip or "").strip())
            return not (addr.is_private or addr.is_loopback or addr.is_link_local)
        except Exception:
            return False

    def _normalize_event_severity(self, level: Any, forensic_severity: Any = None) -> str:
        for raw in (level, forensic_severity):
            txt = str(raw or "").strip().lower()
            if txt in {"critical", "high", "medium", "low"}:
                return txt
            if txt == "error":
                return "high"
            if txt == "warning":
                return "medium"
            if txt in {"information", "info", "debug"}:
                return "low"
        return "low"

    def _event_message_signature(self, message: Any) -> str:
        text = str(message or "").strip().lower()
        if not text:
            return ""
        text = re.sub(r"\b0x[0-9a-f]+\b", "0x", text)
        text = re.sub(r"\b[0-9a-f]{8,}\b", "hex", text)
        text = re.sub(r"\d+", "n", text)
        text = re.sub(r"\s+", " ", text).strip()
        return text[:160]

    def _to_int(self, value: Any, default: int = 0) -> int:
        try:
            return int(str(value))
        except Exception:
            return int(default)

    def _log(
        self,
        timestamp: str,
        module: str,
        level: str,
        message: str,
        evidence_ref: str = "",
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        return {
            "timestamp": str(timestamp or datetime.utcnow().isoformat()),
            "module": str(module or "scraper"),
            "level": str(level or "info").lower(),
            "message": str(message or ""),
            "evidence_ref": str(evidence_ref or ""),
            "metadata": metadata or {},
        }
