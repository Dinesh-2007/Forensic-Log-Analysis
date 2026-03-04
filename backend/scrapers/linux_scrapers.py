"""Linux-specific scrapers for WinSentinel."""

from __future__ import annotations

import glob
import heapq
import json
import os
import re
import stat
import subprocess
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set


def _read_command_output(cmd: List[str], timeout: int = 30) -> str:
    """Run a command and return stdout on success."""
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except Exception:
        return ""
    if result.returncode != 0:
        return ""
    return result.stdout or ""


def _to_iso_from_micros(raw_value: Any) -> str:
    """Convert journalctl microseconds timestamp to ISO8601."""
    try:
        ts_micros = int(str(raw_value or "0"))
        if ts_micros > 0:
            return datetime.fromtimestamp(ts_micros / 1_000_000, tz=timezone.utc).isoformat()
    except Exception:
        pass
    return datetime.now(timezone.utc).isoformat()


def _iso_from_epoch(raw_value: float) -> str:
    try:
        return datetime.fromtimestamp(raw_value, tz=timezone.utc).isoformat()
    except Exception:
        return datetime.now(timezone.utc).isoformat()


def _file_stat_iso(path: str) -> Optional[str]:
    try:
        return _iso_from_epoch(os.path.getmtime(path))
    except Exception:
        return None


class LinuxEventLogScraper:
    """Collect Linux logs using journalctl and map into WinSentinel format."""

    SEVERITY_MAP = {
        "0": "Critical",
        "1": "Critical",
        "2": "Critical",
        "3": "Error",
        "4": "Warning",
        "5": "Information",
        "6": "Information",
        "7": "Debug",
    }

    def get_critical_logs(self, hours: int = 24, max_events: int = 2000) -> Dict[str, Any]:
        events: List[Dict[str, Any]] = []
        warnings: List[str] = []

        cmd = ["journalctl", "-o", "json", "-r", "-n", str(max(100, int(max_events or 100)))]
        if hours and int(hours) > 0:
            cmd.extend(["--since", f"-{int(hours)}h"])

        output = _read_command_output(cmd, timeout=45)
        if not output:
            warnings.append("journalctl unavailable or inaccessible; fell back to log files")
            events.extend(self._read_plain_log_files(max_events=max_events))
            return {
                "critical_events": events[:max_events],
                "count": len(events[:max_events]),
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "warnings": warnings,
            }

        for line in output.splitlines():
            if len(events) >= max_events:
                break
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue

            message = str(entry.get("MESSAGE") or "").strip()
            if not message:
                continue

            source = (
                entry.get("SYSLOG_IDENTIFIER")
                or entry.get("_SYSTEMD_UNIT")
                or entry.get("_COMM")
                or "unknown"
            )
            priority = str(entry.get("PRIORITY", "6"))
            source_text = str(source)
            significance = self._assess_significance(message, source_text, priority)
            if not self._is_forensic_relevant(message, source_text, priority, significance):
                continue
            normalized_event_id = self._normalized_event_id(entry, message, source_text, priority, significance)
            events.append({
                "event_id": normalized_event_id,
                "timestamp": _to_iso_from_micros(entry.get("__REALTIME_TIMESTAMP")),
                "source": source_text,
                "computer": str(entry.get("_HOSTNAME") or "localhost"),
                "level": self.SEVERITY_MAP.get(priority, "Information"),
                "message": message[:800],
                "event_type": significance.get("category", "System Event"),
                "user_sid": str(entry.get("_UID") or ""),
                "forensic_significance": significance,
            })

        # Also parse classic auth/syslog files to improve auth coverage when journald visibility is partial.
        # This keeps Linux auth telemetry useful on hosts where journalctl omits older/system entries.
        plain_events = self._read_plain_log_files(max_events=max_events)
        if plain_events:
            seen: Set[str] = set()
            merged: List[Dict[str, Any]] = []
            for evt in [*events, *plain_events]:
                if not isinstance(evt, dict):
                    continue
                dedupe_key = "|".join(
                    [
                        str(evt.get("event_id") or ""),
                        str(evt.get("timestamp") or ""),
                        str(evt.get("source") or ""),
                        str(evt.get("message") or "")[:160],
                    ]
                )
                if dedupe_key in seen:
                    continue
                seen.add(dedupe_key)
                merged.append(evt)
                if len(merged) >= max_events:
                    break
            events = merged

        if not events:
            warnings.append("No journal entries parsed")

        return {
            "critical_events": events,
            "count": len(events),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "warnings": warnings,
        }

    def _read_plain_log_files(self, max_events: int = 5000) -> List[Dict[str, Any]]:
        """Fallback for non-systemd hosts or permission-restricted journals."""
        events: List[Dict[str, Any]] = []
        log_paths = [
            "/var/log/auth.log",
            "/var/log/secure",
            "/var/log/syslog",
            "/var/log/messages",
        ]
        line_re = re.compile(r"^([A-Z][a-z]{2}\s+\d+\s+\d+:\d+:\d+)\s+(\S+)\s+([^:]+):\s*(.*)$")

        for path in log_paths:
            if not os.path.isfile(path):
                continue
            try:
                with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                    lines = fh.readlines()[-max_events:]
            except Exception:
                continue

            for raw_line in reversed(lines):
                if len(events) >= max_events:
                    break
                line = raw_line.strip()
                if not line:
                    continue
                match = line_re.match(line)
                if not match:
                    continue
                ts_part, host, source, message = match.groups()
                ts_iso = self._parse_syslog_timestamp(ts_part)
                significance = self._assess_significance(message, source, "6")
                if not self._is_forensic_relevant(message, source, "6", significance):
                    continue
                events.append({
                    "event_id": self._normalized_event_id({}, message, source, "6", significance),
                    "timestamp": ts_iso,
                    "source": source[:120],
                    "computer": host,
                    "level": "Information",
                    "message": message[:800],
                    "event_type": significance.get("category", "System Event"),
                    "user_sid": "",
                    "forensic_significance": significance,
                })

        return events

    def _parse_syslog_timestamp(self, value: str) -> str:
        now_local = datetime.now().astimezone()
        try:
            dt = datetime.strptime(f"{now_local.year} {value}", "%Y %b %d %H:%M:%S")
            return dt.replace(tzinfo=now_local.tzinfo).isoformat()
        except Exception:
            return datetime.now(timezone.utc).isoformat()

    def _assess_significance(self, message: str, source: str, priority: str) -> Dict[str, str]:
        msg = str(message or "").lower()
        src = str(source or "").lower()
        try:
            prio = int(priority)
        except Exception:
            prio = 6

        if any(k in msg for k in ["failed password", "authentication failure", "invalid user", "login failed"]):
            return {"severity": "critical", "category": "Auth Failure"}
        if any(k in msg for k in ["accepted password", "session opened", "authentication succeeded"]):
            return {"severity": "medium", "category": "Auth Success"}
        if "sudo" in src or "sudo:" in msg or "pam" in src:
            return {"severity": "medium", "category": "Privilege Escalation"}
        if any(k in msg for k in ["segfault", "kernel panic", "oom-killer", "out of memory"]):
            return {"severity": "high", "category": "System Failure"}
        if any(k in src for k in ["apt", "dpkg", "pacman", "dnf", "yum", "rpm"]):
            return {"severity": "low", "category": "Package Change"}
        if prio <= 3:
            return {"severity": "high", "category": "System Error"}
        if prio == 4:
            return {"severity": "medium", "category": "Warning"}
        return {"severity": "low", "category": "Information"}

    def _is_forensic_relevant(
        self,
        message: str,
        source: str,
        priority: str,
        significance: Dict[str, str],
    ) -> bool:
        msg = str(message or "").lower()
        src = str(source or "").lower()
        sev = str((significance or {}).get("severity") or "low").lower()
        category = str((significance or {}).get("category") or "")

        # Keep high-value signals.
        if sev in {"critical", "high"}:
            return True
        if category in {"Auth Failure", "Auth Success", "Privilege Escalation"}:
            return True

        security_tokens = [
            "authentication",
            "failed password",
            "invalid user",
            "login failed",
            "sudo:",
            "session opened",
            "session closed",
            "access denied",
            "permission denied",
            "audit",
            "polkit",
            "apparmor",
            "selinux",
            "fail2ban",
            "segfault",
            "kernel panic",
            "oom-killer",
            "coredump",
            "new service",
            "service installed",
            "crontab",
        ]
        if any(token in msg for token in security_tokens):
            return True
        if any(token in src for token in ["sudo", "ssh", "sshd", "pam", "audit", "polkit", "fail2ban"]):
            return True

        try:
            prio = int(priority)
            if prio <= 2:
                return True
        except Exception:
            pass
        return False

    def _normalized_event_id(
        self,
        entry: Dict[str, Any],
        message: str,
        source: str,
        priority: str,
        significance: Dict[str, str],
    ) -> str:
        raw_message_id = str((entry or {}).get("MESSAGE_ID") or "").strip()
        if raw_message_id.isdigit():
            try:
                message_id = int(raw_message_id)
                if message_id > 0:
                    return str(message_id)
            except Exception:
                pass

        msg = str(message or "").lower()
        src = str(source or "").lower()
        category = str((significance or {}).get("category") or "")

        if category == "Auth Failure" or any(token in msg for token in ["failed password", "invalid user", "login failed"]):
            return "4625"
        if category == "Auth Success" or any(token in msg for token in ["accepted password", "session opened", "authentication succeeded"]):
            return "4624"
        if category == "Privilege Escalation" or "sudo" in src or "sudo:" in msg:
            return "4672"
        if "log cleared" in msg:
            return "1102"
        if "audit policy" in msg:
            return "4719"
        if "service installed" in msg or ("service" in msg and any(token in msg for token in ["started", "enabled", "loaded"])):
            return "7045"
        if "cron" in src or "crontab" in msg:
            return "4698"

        raw_facility = (entry or {}).get("SYSLOG_FACILITY")
        if raw_facility is not None:
            fac = str(raw_facility).strip()
            if fac.isdigit():
                try:
                    fac_val = int(fac)
                    if fac_val > 0:
                        return str(fac_val)
                except Exception:
                    pass

        prio = str(priority or "").strip()
        if prio.isdigit():
            try:
                prio_val = int(prio)
                if prio_val > 0:
                    return str(prio_val)
            except Exception:
                pass
        return "1000"


class LinuxPersistenceScraper:
    """Map Linux persistence mechanisms to the run_keys schema."""

    def get_run_keys(self) -> Dict[str, Dict[str, Any]]:
        entries: Dict[str, Dict[str, Any]] = {}
        entries.update(self._scan_cron())
        entries.update(self._scan_systemd_services())
        entries.update(self._scan_autostart())
        entries.update(self._scan_shell_startup())
        return {"run_keys": entries}

    def get_user_assist_keys(self) -> Dict[str, List[Dict[str, Any]]]:
        # Linux equivalent does not exist; keep schema compatibility.
        return {"user_assist": []}

    def _scan_cron(self) -> Dict[str, Dict[str, Any]]:
        items: Dict[str, Dict[str, Any]] = {}
        patterns = [
            "/etc/crontab",
            "/etc/cron.d/*",
            "/etc/cron.hourly/*",
            "/etc/cron.daily/*",
            "/etc/cron.weekly/*",
            "/etc/cron.monthly/*",
            "/var/spool/cron/*",
            "/var/spool/cron/crontabs/*",
        ]

        for pattern in patterns:
            for path in glob.glob(pattern):
                if not os.path.isfile(path):
                    continue
                try:
                    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                        for line_no, line in enumerate(fh, start=1):
                            text = line.strip()
                            if not text or text.startswith("#"):
                                continue
                            if not self._looks_like_cron_job(text):
                                continue
                            key = f"Cron::{path}:{line_no}"
                            items[key] = {
                                "path": path,
                                "name": f"cron_line_{line_no}",
                                "value": text[:400],
                            }
                except Exception:
                    continue
        return items

    def _scan_systemd_services(self) -> Dict[str, Dict[str, Any]]:
        items: Dict[str, Dict[str, Any]] = {}
        output = _read_command_output(
            ["systemctl", "list-unit-files", "--type=service", "--state=enabled", "--no-pager", "--no-legend"],
            timeout=30,
        )
        if not output:
            return items

        for line in output.splitlines():
            parts = line.split()
            if not parts:
                continue
            unit = parts[0].strip()
            if not unit.endswith(".service"):
                continue
            unit_path = self._find_unit_path(unit)
            exec_start = self._read_exec_start(unit_path) if unit_path else ""
            items[f"Systemd::{unit}"] = {
                "path": unit_path or unit,
                "name": unit,
                "value": exec_start or "enabled service",
            }
        return items

    def _scan_autostart(self) -> Dict[str, Dict[str, Any]]:
        items: Dict[str, Dict[str, Any]] = {}
        patterns = [
            "/etc/xdg/autostart/*.desktop",
            os.path.expanduser("~/.config/autostart/*.desktop"),
        ]
        for pattern in patterns:
            for path in glob.glob(pattern):
                if not os.path.isfile(path):
                    continue
                name = os.path.basename(path)
                exec_cmd = ""
                try:
                    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                        for line in fh:
                            raw = line.strip()
                            if raw.startswith("Name="):
                                name = raw.split("=", 1)[1].strip() or name
                            elif raw.startswith("Exec="):
                                exec_cmd = raw.split("=", 1)[1].strip()
                except Exception:
                    continue
                items[f"Autostart::{path}"] = {
                    "path": path,
                    "name": name,
                    "value": exec_cmd[:400] if exec_cmd else "desktop autostart entry",
                }
        return items

    def _scan_shell_startup(self) -> Dict[str, Dict[str, Any]]:
        items: Dict[str, Dict[str, Any]] = {}
        startup_files = [
            os.path.expanduser("~/.profile"),
            os.path.expanduser("~/.bash_profile"),
            os.path.expanduser("~/.bashrc"),
            os.path.expanduser("~/.zshrc"),
            "/etc/profile",
            "/etc/bash.bashrc",
            "/etc/zsh/zshrc",
            "/etc/rc.local",
        ]
        for path in startup_files:
            if not os.path.isfile(path):
                continue
            commands: List[str] = []
            try:
                with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                    for line in fh:
                        text = line.strip()
                        if not text or text.startswith("#"):
                            continue
                        if re.match(r"^(export|alias|set|umask|PS1=)", text):
                            continue
                        commands.append(text[:200])
                        if len(commands) >= 3:
                            break
            except Exception:
                continue

            value = " | ".join(commands) if commands else "startup file present"
            items[f"Startup::{path}"] = {
                "path": path,
                "name": os.path.basename(path) or path,
                "value": value,
            }
        return items

    @staticmethod
    def _looks_like_cron_job(line: str) -> bool:
        if line.startswith("@"):
            return True
        fields = line.split()
        return len(fields) >= 6

    @staticmethod
    def _find_unit_path(unit: str) -> Optional[str]:
        search_paths = [
            "/etc/systemd/system",
            "/usr/lib/systemd/system",
            "/lib/systemd/system",
            os.path.expanduser("~/.config/systemd/user"),
        ]
        for base in search_paths:
            candidate = os.path.join(base, unit)
            if os.path.isfile(candidate):
                return candidate
        return None

    @staticmethod
    def _read_exec_start(path: Optional[str]) -> str:
        if not path or not os.path.isfile(path):
            return ""
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                for line in fh:
                    text = line.strip()
                    if text.startswith("ExecStart="):
                        return text.split("=", 1)[1].strip()
        except Exception:
            return ""
        return ""


class LinuxHistoryScraper:
    """Collect Linux historical artifacts using host-native sources."""

    def collect_all(self, max_entries: int = 3000) -> Dict[str, Any]:
        budget = max(100, min(10000, int(max_entries or 3000)))
        per_source = max(50, budget // 5)
        file_budget = max(500, min(20000, budget))

        return {
            "user_assist": [],
            "prefetch": [],
            "task_scheduler": self._collect_task_scheduler(max_entries=per_source),
            "file_history": self._collect_file_history(max_entries=file_budget),
            "timeline": self._collect_timeline(max_entries=per_source),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

    def _collect_task_scheduler(self, max_entries: int = 600) -> List[Dict[str, Any]]:
        rows: List[Dict[str, Any]] = []
        seen: Set[str] = set()

        cron_patterns = [
            "/etc/crontab",
            "/etc/cron.d/*",
            "/etc/cron.hourly/*",
            "/etc/cron.daily/*",
            "/etc/cron.weekly/*",
            "/etc/cron.monthly/*",
            "/var/spool/cron/*",
            "/var/spool/cron/crontabs/*",
        ]
        for pattern in cron_patterns:
            for path in glob.glob(pattern):
                if len(rows) >= max_entries:
                    break
                if not os.path.isfile(path):
                    continue
                ts = _file_stat_iso(path) or datetime.now(timezone.utc).isoformat()
                try:
                    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                        for line_no, line in enumerate(fh, start=1):
                            if len(rows) >= max_entries:
                                break
                            text = line.strip()
                            if not text or text.startswith("#"):
                                continue
                            if not LinuxPersistenceScraper._looks_like_cron_job(text):
                                continue
                            task_name = f"{path}:{line_no}"
                            if task_name in seen:
                                continue
                            seen.add(task_name)
                            rows.append({
                                "task_name": task_name,
                                "status": "Configured",
                                "last_run_time": "N/A",
                                "next_run_time": "N/A",
                                "run_as_user": self._infer_task_user(path),
                                "author": "cron",
                                "timestamp": ts,
                            })
                except Exception:
                    continue

        timer_output = _read_command_output(
            ["systemctl", "list-unit-files", "--type=timer", "--state=enabled", "--no-pager", "--no-legend"],
            timeout=25,
        )
        for line in timer_output.splitlines():
            if len(rows) >= max_entries:
                break
            parts = line.split()
            if not parts:
                continue
            timer_name = parts[0].strip()
            if not timer_name.endswith(".timer"):
                continue
            if timer_name in seen:
                continue
            seen.add(timer_name)
            timer_path = LinuxPersistenceScraper._find_unit_path(timer_name)
            rows.append({
                "task_name": timer_name,
                "status": "Enabled",
                "last_run_time": "N/A",
                "next_run_time": "N/A",
                "run_as_user": "system",
                "author": "systemd",
                "timestamp": _file_stat_iso(timer_path) or datetime.now(timezone.utc).isoformat(),
            })

        rows.sort(key=lambda r: r.get("timestamp") or "", reverse=True)
        return rows[:max_entries]

    def _collect_file_history(self, max_entries: int = 1200) -> List[Dict[str, Any]]:
        """
        Collect real file metadata from the entire Linux host.
        Scans `/` recursively and keeps the most recently modified files.
        """
        max_entries = max(100, int(max_entries or 1200))
        # Safe defaults for host-wide scans; env vars can override/disable by setting 0.
        max_scan_seconds = int(os.getenv("WINSENTINEL_LINUX_FILE_SCAN_TIMEOUT_SEC", "25") or "25")
        max_scanned_files = int(os.getenv("WINSENTINEL_LINUX_FILE_SCAN_MAX_FILES", "20000") or "20000")

        start = time.time()
        scanned_files = 0
        root_path = "/"
        heap: List[tuple[float, str, Dict[str, Any]]] = []
        seen: Set[str] = set()

        skip_prefixes = (
            "/proc",
            "/sys",
            "/dev",
            "/run",
        )

        for current_root, dirs, files in os.walk(root_path, topdown=True, followlinks=False):
            now = time.time()
            if (max_scan_seconds > 0 and (now - start) >= max_scan_seconds) or (max_scanned_files > 0 and scanned_files >= max_scanned_files):
                break

            if current_root.startswith(skip_prefixes):
                dirs[:] = []
                continue

            pruned_dirs: List[str] = []
            for d in dirs:
                full_dir = os.path.join(current_root, d)
                if full_dir.startswith(skip_prefixes):
                    continue
                pruned_dirs.append(d)
            dirs[:] = pruned_dirs

            for file_name in files:
                now = time.time()
                if (max_scan_seconds > 0 and (now - start) >= max_scan_seconds) or (max_scanned_files > 0 and scanned_files >= max_scanned_files):
                    break

                file_path = os.path.join(current_root, file_name)
                if file_path in seen:
                    continue
                seen.add(file_path)
                scanned_files += 1

                try:
                    st = os.stat(file_path, follow_symlinks=False)
                except Exception:
                    continue

                if not stat.S_ISREG(st.st_mode):
                    continue

                row = {
                    "path": file_path,
                    "name": file_name,
                    "extension": os.path.splitext(file_name)[1].lower(),
                    "size_bytes": st.st_size,
                    "created": _iso_from_epoch(st.st_ctime),
                    "modified": _iso_from_epoch(st.st_mtime),
                    "accessed": _iso_from_epoch(st.st_atime),
                    "timestamp": _iso_from_epoch(st.st_mtime),
                }
                item = (float(st.st_mtime), file_path, row)
                if len(heap) < max_entries:
                    heapq.heappush(heap, item)
                elif item[0] > heap[0][0]:
                    heapq.heapreplace(heap, item)

        rows = [item[2] for item in sorted(heap, key=lambda x: x[0], reverse=True)]
        return rows[:max_entries]

    def _collect_timeline(self, max_entries: int = 800) -> List[Dict[str, Any]]:
        rows: List[Dict[str, Any]] = []
        seen: Set[str] = set()
        keywords = [
            "sudo",
            "sshd",
            "authentication",
            "failed password",
            "accepted password",
            "session opened",
            "session closed",
            "systemd",
            "started",
            "stopped",
            "failed",
            "kernel",
            "firewall",
            "nft",
            "iptables",
            "ufw",
            "pacman",
            "apt",
            "dpkg",
            "dnf",
            "yum",
            "rpm",
            "audit",
        ]
        output = _read_command_output(
            ["journalctl", "-o", "json", "-r", "-n", str(max(200, max_entries * 2)), "--since", "-168h"],
            timeout=45,
        )
        if not output:
            return rows

        for line in output.splitlines():
            if len(rows) >= max_entries:
                break
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
            except Exception:
                continue
            message = str(entry.get("MESSAGE") or "").strip()
            source = str(
                entry.get("SYSLOG_IDENTIFIER")
                or entry.get("_SYSTEMD_UNIT")
                or entry.get("_COMM")
                or "journalctl"
            )
            combined = f"{source} {message}".lower()
            if not any(k in combined for k in keywords):
                continue
            ts = _to_iso_from_micros(entry.get("__REALTIME_TIMESTAMP"))
            detail = message[:200]
            dedup = f"{ts}|{source}|{detail}"
            if dedup in seen:
                continue
            seen.add(dedup)
            rows.append({
                "timestamp": ts,
                "event_type": self._classify_timeline_event(combined),
                "source": source,
                "app_id": source,
                "detail": detail,
            })

        rows.sort(key=lambda r: r.get("timestamp") or "", reverse=True)
        return rows[:max_entries]

    @staticmethod
    def _infer_task_user(path: str) -> str:
        base = os.path.basename(path)
        if "/crontabs/" in path or "/var/spool/cron/" in path:
            return base or "unknown"
        return "root"

    @staticmethod
    def _classify_timeline_event(text: str) -> str:
        if "failed password" in text or "authentication failure" in text:
            return "Auth Failure"
        if "accepted password" in text or "session opened" in text:
            return "Auth Success"
        if "sudo" in text:
            return "Privilege Use"
        if " started " in text or "starting " in text:
            return "Service Start"
        if " stopped " in text or "stopping " in text:
            return "Service Stop"
        if any(x in text for x in ["apt", "dpkg", "pacman", "dnf", "yum", "rpm"]):
            return "Package Change"
        if "firewall" in text or "iptables" in text or "nft" in text or "ufw" in text:
            return "Policy Change"
        return "System Event"
