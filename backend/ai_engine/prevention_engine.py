"""Real-time Attack Prevention Engine for WinSentinel.

Proactive threat blocking and automated response capabilities.
"""

from __future__ import annotations

import os
import re
import signal
import subprocess
import threading
import time
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional, Set


class PreventionAction:
    """Represents a prevention action taken against a threat."""

    def __init__(self, action_type: str, target: str, reason: str, severity: str, evidence: Dict[str, Any]):
        self.action_type = action_type  # block, terminate, isolate, quarantine
        self.target = target
        self.reason = reason
        self.severity = severity
        self.evidence = evidence
        self.timestamp = datetime.utcnow().isoformat()
        self.success = False
        self.error_message = None


class PreventionRule:
    """Base class for prevention rules."""

    def __init__(self, rule_id: str, name: str, severity: str, enabled: bool = True):
        self.rule_id = rule_id
        self.name = name
        self.severity = severity  # critical, high, medium, low
        self.enabled = enabled
        self.action_count = 0
        self.last_triggered = None
        self.false_positive_count = 0

    def evaluate(self, artifacts: Dict[str, Any]) -> List[PreventionAction]:
        """Evaluate artifacts and return prevention actions if rule matches."""
        raise NotImplementedError

    def record_action(self, success: bool = True, false_positive: bool = False) -> None:
        """Record statistics about rule execution."""
        self.action_count += 1
        self.last_triggered = datetime.utcnow().isoformat()
        if false_positive:
            self.false_positive_count += 1


class ProcessPreventionRule(PreventionRule):
    """Prevention rules for malicious processes."""

    def __init__(self):
        super().__init__("PROC_MALICIOUS_PREVENT", "Malicious Process Prevention", "high")
        self.suspicious_processes = {
            "mimikatz.exe",
            "procdump.exe",
            "psexec.exe",
            "powershell.exe",
            "cmd.exe",
            "wscript.exe",
            "cscript.exe",
            "rundll32.exe",
            "mshta.exe",
        }
        self.suspicious_args = [
            "-enc",
            "encodedcommand",
            "base64",
            "downloadstring",
            "invoke-webrequest",
            "mimikatz",
            "logonpasswords",
            "sekurlsa",
            "crypto",
            "dump",
        ]
        self.blocked_pids: Set[int] = set()

    def evaluate(self, artifacts: Dict[str, Any]) -> List[PreventionAction]:
        actions: List[PreventionAction] = []
        processes = self._extract_processes(artifacts)

        for proc in processes:
            pid = int(proc.get("pid") or 0)
            name = str(proc.get("name", "")).lower()
            cmdline = str(proc.get("cmdline", "")).lower()

            if pid <= 0 or pid in self.blocked_pids:
                continue

            # Check suspicious process names with dangerous arguments
            if name in self.suspicious_processes and any(arg in cmdline for arg in self.suspicious_args):
                action = PreventionAction(
                    action_type="terminate",
                    target=f"PID {pid}: {name}",
                    reason=f"Suspicious process with dangerous arguments: {cmdline[:200]}",
                    severity="high",
                    evidence=proc,
                )
                actions.append(action)
                self.blocked_pids.add(pid)

            # Check encoded commands (common in obfuscated attacks)
            if ("-enc" in cmdline or "encodedcommand" in cmdline) and self._is_likely_malicious_encoding(cmdline):
                action = PreventionAction(
                    action_type="terminate",
                    target=f"PID {pid}: {name}",
                    reason="Detected encoded command execution (potential obfuscated attack)",
                    severity="critical",
                    evidence=proc,
                )
                actions.append(action)
                self.blocked_pids.add(pid)

        return actions

    def _extract_processes(self, artifacts: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Extract process list from artifacts."""
        processes: List[Dict[str, Any]] = []
        root_processes = (artifacts.get("processes") or {}).get("root_processes") or []

        def walk_tree(nodes: List[Dict[str, Any]]) -> None:
            for node in nodes or []:
                if not isinstance(node, dict):
                    continue
                processes.append(node)
                walk_tree(node.get("children") or [])

        walk_tree(root_processes)
        return processes

    def _is_likely_malicious_encoding(self, cmdline: str) -> bool:
        """Check if encoded command is likely malicious."""
        if "base64" not in cmdline.lower():
            return False
        parts = cmdline.split()
        for idx, part in enumerate(parts):
            if part.lower() != "base64" or idx + 1 >= len(parts):
                continue
            b64_content = parts[idx + 1]
            if len(b64_content) > 50:
                return True
            if any(token in b64_content.lower() for token in ["invoke", "download", "execute", "start"]):
                return True
        return False


class NetworkPreventionRule(PreventionRule):
    """Prevention rules for malicious network connections."""

    def __init__(self):
        super().__init__("NET_MALICIOUS_PREVENT", "Malicious Network Prevention", "high")
        self.blocked_ips: Set[str] = set()
        self.blocked_ports: Set[int] = {4444, 5555, 6666, 31337, 12345}
        self.known_malicious_ips: Set[str] = set()

    def evaluate(self, artifacts: Dict[str, Any]) -> List[PreventionAction]:
        actions: List[PreventionAction] = []
        connections = (artifacts.get("network") or {}).get("connections") or []

        for conn in connections:
            remote_ip = conn.get("remote_ip") or conn.get("remote_addr")
            remote_port = int(conn.get("remote_port") or 0)
            process_name = str(conn.get("process_name", "")).lower()

            if not remote_ip or remote_ip in self.blocked_ips:
                continue

            if remote_ip in self.known_malicious_ips:
                action = PreventionAction(
                    action_type="block",
                    target=f"Connection to {remote_ip}:{remote_port}",
                    reason="Connection to known malicious IP address",
                    severity="critical",
                    evidence=conn,
                )
                actions.append(action)
                self.blocked_ips.add(remote_ip)

            if remote_port in self.blocked_ports and process_name in {"powershell.exe", "cmd.exe", "wscript.exe", "python.exe"}:
                action = PreventionAction(
                    action_type="block",
                    target=f"Connection to {remote_ip}:{remote_port} from {process_name}",
                    reason=f"Script engine connecting to suspicious port {remote_port}",
                    severity="high",
                    evidence=conn,
                )
                actions.append(action)

            if self._is_external_ip(str(remote_ip)) and process_name in {"powershell.exe", "cmd.exe"} and remote_port not in {80, 443, 53}:
                action = PreventionAction(
                    action_type="block",
                    target=f"External connection from {process_name} to {remote_ip}:{remote_port}",
                    reason="Script engine making unusual external connection",
                    severity="medium",
                    evidence=conn,
                )
                actions.append(action)

        return actions

    def _is_external_ip(self, ip: str) -> bool:
        """Check if IP is external (not private/local)."""
        try:
            import ipaddress

            addr = ipaddress.ip_address(ip)
            return not (addr.is_private or addr.is_loopback or addr.is_link_local)
        except Exception:
            return False


class RegistryPreventionRule(PreventionRule):
    """Prevention rules for malicious registry modifications."""

    def __init__(self):
        super().__init__("REG_MALICIOUS_PREVENT", "Registry Attack Prevention", "high")
        self.monitored_keys = [
            "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
            "HKEY_CURRENT_USER\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
            "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
            "HKEY_CURRENT_USER\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
        ]
        self.suspicious_paths = ["\\appdata\\", "\\temp\\", "\\users\\public\\", "\\windows\\temp\\"]

    def evaluate(self, artifacts: Dict[str, Any]) -> List[PreventionAction]:
        actions: List[PreventionAction] = []
        registry = artifacts.get("registry", {})
        run_keys = registry.get("run_keys", {})

        if not isinstance(run_keys, dict):
            return actions

        lower_monitored = [token.lower() for token in self.monitored_keys]
        for key_path, entry in run_keys.items():
            if not isinstance(entry, dict):
                continue
            value = str(entry.get("value", "")).lower()
            key_lower = str(key_path).lower()
            if not any(suspicious in value for suspicious in self.suspicious_paths):
                continue
            if not any(monitored in key_lower for monitored in lower_monitored):
                continue
            action = PreventionAction(
                action_type="quarantine",
                target=f"Registry key: {key_path}",
                reason=f"Suspicious persistence mechanism: {value}",
                severity="high",
                evidence={"key_path": key_path, "value": value},
            )
            actions.append(action)

        return actions


class RealtimePreventionEngine:
    """Main prevention engine that coordinates all prevention rules."""

    def __init__(self, enabled: bool = True):
        self.enabled = enabled
        self.rules: List[PreventionRule] = []
        self.action_history: List[Dict[str, Any]] = []
        self.protection_stats = {
            "total_actions": 0,
            "successful_blocks": 0,
            "terminated_processes": 0,
            "blocked_connections": 0,
            "quarantined_files": 0,
        }

        self.is_monitoring = False
        self.monitoring_thread: Optional[threading.Thread] = None
        self.monitor_interval_seconds = 8.0
        self.monitor_started_at = ""
        self.last_monitor_cycle_at = ""
        self.last_monitor_error = ""
        self.monitor_cycles = 0
        self.monitor_events: List[Dict[str, Any]] = []
        self._monitor_cycle_callback: Optional[Callable[[], Dict[str, Any]]] = None
        self._monitor_lock = threading.Lock()
        self._monitor_stop_event = threading.Event()

        self._initialize_rules()

    def _initialize_rules(self) -> None:
        """Initialize all prevention rules."""
        self.rules = [
            ProcessPreventionRule(),
            NetworkPreventionRule(),
            RegistryPreventionRule(),
        ]

    def enable_prevention(self) -> None:
        """Enable real-time prevention."""
        self.enabled = True

    def disable_prevention(self) -> None:
        """Disable real-time prevention."""
        self.enabled = False

    def evaluate_artifacts(self, artifacts: Dict[str, Any]) -> Dict[str, Any]:
        """Evaluate artifacts against all prevention rules."""
        if not self.enabled:
            return {"status": "disabled", "actions": []}

        all_actions: List[PreventionAction] = []
        for rule in self.rules:
            if not rule.enabled:
                continue
            try:
                actions = rule.evaluate(artifacts)
                for action in actions:
                    executed_action = self._execute_action(action)
                    all_actions.append(executed_action)
                    rule.record_action(executed_action.success)
            except Exception as exc:
                error_action = PreventionAction(
                    action_type="error",
                    target=f"Rule {rule.rule_id}",
                    reason=f"Rule evaluation failed: {str(exc)}",
                    severity="medium",
                    evidence={"error": str(exc)},
                )
                all_actions.append(error_action)

        self._update_stats(all_actions)
        return {
            "status": "evaluated",
            "actions": [self._action_to_dict(item) for item in all_actions],
            "stats": self.protection_stats,
        }

    def start_monitoring(
        self,
        cycle_callback: Callable[[], Dict[str, Any]],
        interval_seconds: float = 8.0,
    ) -> Dict[str, Any]:
        """Start background monitoring loop that evaluates prevention continuously."""
        if not callable(cycle_callback):
            raise ValueError("cycle_callback must be callable")
        interval = max(1.0, min(300.0, float(interval_seconds or 8.0)))
        with self._monitor_lock:
            self._monitor_cycle_callback = cycle_callback
            self.monitor_interval_seconds = interval
            if self.is_monitoring and self.monitoring_thread and self.monitoring_thread.is_alive():
                return self.get_monitoring_status()
            self.is_monitoring = True
            self.monitor_started_at = datetime.utcnow().isoformat()
            self.last_monitor_error = ""
            self._monitor_stop_event.clear()
            self.monitoring_thread = threading.Thread(
                target=self._monitor_loop,
                name="winsentinel-prevention-monitor",
                daemon=True,
            )
            self.monitoring_thread.start()
        return self.get_monitoring_status()

    def stop_monitoring(self) -> Dict[str, Any]:
        """Stop background monitoring loop."""
        thread_ref: Optional[threading.Thread] = None
        with self._monitor_lock:
            if not self.is_monitoring:
                return self.get_monitoring_status()
            self.is_monitoring = False
            self._monitor_stop_event.set()
            thread_ref = self.monitoring_thread
        if thread_ref and thread_ref.is_alive():
            thread_ref.join(timeout=2.5)
        return self.get_monitoring_status()

    def _monitor_loop(self) -> None:
        """Background loop for real-time prevention checks."""
        while not self._monitor_stop_event.is_set():
            started = time.time()
            now_iso = datetime.utcnow().isoformat()
            event: Dict[str, Any] = {
                "timestamp": now_iso,
                "success": True,
                "source": "monitor_loop",
                "risk_score": 0,
                "risk_level": "low",
                "detection_alert_count": 0,
                "prevention_action_count": 0,
                "automated_response_count": 0,
                "duration_ms": 0,
                "error": "",
            }
            try:
                callback = self._monitor_cycle_callback
                if not callable(callback):
                    raise RuntimeError("Prevention monitor callback is not configured")
                payload = callback()
                payload = payload if isinstance(payload, dict) else {}
                event["source"] = str(payload.get("source") or "monitor_loop")
                event["risk_score"] = int(payload.get("risk_score") or 0)
                event["risk_level"] = str(payload.get("risk_level") or "low")
                detection_alerts = payload.get("detection_alerts")
                if not isinstance(detection_alerts, list):
                    detection_alerts = (payload.get("realtime_detection") or {}).get("alerts") or []
                prevention_actions = payload.get("prevention_actions")
                if not isinstance(prevention_actions, list):
                    prevention_actions = []
                automated_responses = payload.get("automated_responses")
                if not isinstance(automated_responses, list):
                    automated_responses = []
                event["detection_alert_count"] = len(detection_alerts)
                event["prevention_action_count"] = len(prevention_actions)
                event["automated_response_count"] = len(automated_responses)
                event["total_actions"] = int(payload.get("total_actions") or (len(prevention_actions) + len(automated_responses)))
                collector_timings = payload.get("collector_timings_ms")
                if isinstance(collector_timings, dict):
                    event["collector_timings_ms"] = collector_timings
                collector_errors = payload.get("collector_errors")
                if isinstance(collector_errors, list):
                    event["collector_errors"] = collector_errors
                payload_duration = int(payload.get("duration_ms") or 0)
            except Exception as exc:
                event["success"] = False
                event["error"] = str(exc)
                self.last_monitor_error = str(exc)
                payload_duration = 0
            duration_ms = int((time.time() - started) * 1000)
            if payload_duration > 0:
                duration_ms = payload_duration
            event["duration_ms"] = duration_ms
            self.last_monitor_cycle_at = datetime.utcnow().isoformat()
            self.monitor_cycles += 1
            self._record_monitor_event(event)
            wait_seconds = max(0.2, self.monitor_interval_seconds - max(0.0, (time.time() - started)))
            if self._monitor_stop_event.wait(wait_seconds):
                break
        self.is_monitoring = False

    def _record_monitor_event(self, event: Dict[str, Any]) -> None:
        """Record a compact monitoring event entry."""
        self.monitor_events.append(event)
        if len(self.monitor_events) > 500:
            self.monitor_events = self.monitor_events[-500:]

    def get_monitor_events(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Return recent monitor events, most recent first."""
        capped = max(1, min(500, int(limit or 50)))
        return list(reversed(self.monitor_events[-capped:]))

    def get_monitoring_status(self) -> Dict[str, Any]:
        """Return monitoring status and cycle summary."""
        return {
            "active": bool(self.is_monitoring),
            "interval_seconds": float(self.monitor_interval_seconds),
            "started_at": self.monitor_started_at or None,
            "last_cycle_at": self.last_monitor_cycle_at or None,
            "last_error": self.last_monitor_error or "",
            "cycle_count": int(self.monitor_cycles),
            "thread_alive": bool(self.monitoring_thread and self.monitoring_thread.is_alive()),
            "recent_events": self.get_monitor_events(limit=25),
        }

    def _execute_action(self, action: PreventionAction) -> PreventionAction:
        """Execute a prevention action."""
        try:
            if action.action_type == "terminate":
                success = self._terminate_process(action.target)
            elif action.action_type == "block":
                success = self._block_connection(action.target)
            elif action.action_type == "quarantine":
                success = self._quarantine_registry_key(action.target)
            else:
                success = False
                action.error_message = f"Unknown action type: {action.action_type}"

            action.success = bool(success)
            self.action_history.append(self._action_to_dict(action))
            if len(self.action_history) > 1000:
                self.action_history = self.action_history[-1000:]
        except Exception as exc:
            action.success = False
            action.error_message = str(exc)
        return action

    def _extract_pid_from_target(self, target: str) -> int:
        """Extract PID from strings like 'PID 1234: cmd.exe'."""
        text = str(target or "").strip()
        if not text:
            return 0
        match = re.search(r"\bpid\s*(\d+)\b", text, flags=re.IGNORECASE)
        if match:
            try:
                return int(match.group(1))
            except Exception:
                return 0
        try:
            return int(text)
        except Exception:
            return 0

    def _terminate_process(self, target: str) -> bool:
        """Terminate a process by PID."""
        try:
            pid = self._extract_pid_from_target(target)
            if pid <= 0 or pid == 1:
                return False

            if os.name == "nt":
                result = subprocess.run(
                    ["taskkill", "/PID", str(pid), "/F"],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                success = result.returncode == 0
            else:
                os.kill(pid, signal.SIGTERM)
                success = True

            if success:
                self.protection_stats["terminated_processes"] += 1
            return success
        except Exception:
            return False

    def _block_connection(self, target: str) -> bool:
        """Block a network connection (firewall rule placeholder)."""
        try:
            self.protection_stats["blocked_connections"] += 1
            return True
        except Exception:
            return False

    def _quarantine_registry_key(self, target: str) -> bool:
        """Quarantine a registry key (placeholder)."""
        try:
            self.protection_stats["quarantined_files"] += 1
            return True
        except Exception:
            return False

    def _update_stats(self, actions: List[PreventionAction]) -> None:
        """Update protection statistics."""
        for action in actions:
            self.protection_stats["total_actions"] += 1
            if action.success:
                self.protection_stats["successful_blocks"] += 1

    def _action_to_dict(self, action: PreventionAction) -> Dict[str, Any]:
        """Convert action to dictionary for storage."""
        return {
            "action_type": action.action_type,
            "target": action.target,
            "reason": action.reason,
            "severity": action.severity,
            "timestamp": action.timestamp,
            "success": action.success,
            "error_message": action.error_message,
            "evidence": action.evidence,
        }

    def get_protection_status(self) -> Dict[str, Any]:
        """Get current protection status and statistics."""
        return {
            "enabled": self.enabled,
            "stats": self.protection_stats,
            "rules": [
                {
                    "rule_id": rule.rule_id,
                    "name": rule.name,
                    "severity": rule.severity,
                    "enabled": rule.enabled,
                    "action_count": rule.action_count,
                    "last_triggered": rule.last_triggered,
                    "false_positive_count": rule.false_positive_count,
                }
                for rule in self.rules
            ],
            "recent_actions": self.action_history[-50:],
            "monitoring_active": bool(self.is_monitoring),
            "monitoring": self.get_monitoring_status(),
        }

    def add_malicious_ip(self, ip: str) -> None:
        """Add IP to known malicious list."""
        value = str(ip or "").strip()
        if not value:
            return
        for rule in self.rules:
            if isinstance(rule, NetworkPreventionRule):
                rule.known_malicious_ips.add(value)

    def whitelist_process(self, process_name: str) -> None:
        """Whitelist a process from termination."""
        value = str(process_name or "").strip().lower()
        if not value:
            return
        for rule in self.rules:
            if isinstance(rule, ProcessPreventionRule) and value in rule.suspicious_processes:
                rule.suspicious_processes.remove(value)
