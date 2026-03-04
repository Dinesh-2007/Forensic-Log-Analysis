"""
Advanced History Scraper (Option 2)
Collects historical execution and timeline artifacts:
- Registry UserAssist
- Prefetch metadata
- Task Scheduler history
- File-system timestamp history (MFT-like metadata view)
- Windows Timeline (ActivitiesCache.db)
"""

from __future__ import annotations

import codecs
import csv
import glob
import os
import re
import sqlite3
import subprocess
from datetime import datetime, timedelta
from io import StringIO
from typing import Any, Dict, List, Optional

try:
    import winreg
except Exception:  # pragma: no cover - non-Windows fallback
    winreg = None


class AdvancedHistoryScraper:
    """Collect Option 2 historical forensic artifacts from the live host."""

    USERASSIST_PATH = r"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist"

    @staticmethod
    def _is_safe_sql_identifier(value: str) -> bool:
        return bool(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", str(value or "")))

    def collect_all(self, max_entries: int = 3000) -> Dict[str, Any]:
        """Collect all historical sources with conservative limits."""
        budget = max(100, min(10000, int(max_entries)))
        per_source = max(50, budget // 5)

        user_assist = self.get_user_assist_history(max_entries=per_source)
        prefetch = self.get_prefetch_history(max_entries=per_source)
        task_scheduler = self.get_task_scheduler_history(max_entries=per_source)
        file_history = self.get_file_system_history(max_entries=per_source)
        timeline = self.get_windows_timeline_history(max_entries=per_source)

        return {
            "user_assist": user_assist,
            "prefetch": prefetch,
            "task_scheduler": task_scheduler,
            "file_history": file_history,
            "timeline": timeline,
            "timestamp": datetime.utcnow().isoformat(),
        }

    def get_user_assist_history(self, max_entries: int = 600) -> List[Dict[str, Any]]:
        """Parse UserAssist execution history across HKCU/HKU SIDs."""
        if winreg is None:
            return []

        entries: List[Dict[str, Any]] = []
        seen = set()
        for hive_name, root, prefix in self._iter_userassist_roots():
            try:
                key = winreg.OpenKey(root, prefix)
            except Exception:
                continue

            try:
                index = 0
                while len(entries) < max_entries:
                    try:
                        guid = winreg.EnumKey(key, index)
                    except OSError:
                        break
                    index += 1

                    count_path = f"{prefix}\\{guid}\\Count"
                    try:
                        count_key = winreg.OpenKey(root, f"{prefix}\\{guid}\\Count")
                    except Exception:
                        continue

                    try:
                        value_idx = 0
                        while len(entries) < max_entries:
                            try:
                                raw_name, raw_data, _ = winreg.EnumValue(count_key, value_idx)
                            except OSError:
                                break
                            value_idx += 1

                            if raw_name.lower() == "version":
                                continue
                            decoded_name = self._rot13(raw_name)
                            parsed = self._parse_userassist_blob(raw_data)
                            run_count = parsed.get("execution_count", 0)
                            ts = parsed.get("last_execution")
                            if run_count <= 0 and not ts:
                                continue

                            dedup_key = f"{hive_name}|{decoded_name}|{ts}|{run_count}"
                            if dedup_key in seen:
                                continue
                            seen.add(dedup_key)

                            entries.append({
                                "program": decoded_name,
                                "execution_count": run_count,
                                "last_execution": ts,
                                "registry_path": count_path,
                                "user_hive": hive_name,
                            })
                    finally:
                        try:
                            winreg.CloseKey(count_key)
                        except Exception:
                            pass
            finally:
                try:
                    winreg.CloseKey(key)
                except Exception:
                    pass

        entries.sort(key=lambda x: x.get("last_execution") or "", reverse=True)
        return entries[:max_entries]

    def get_prefetch_history(self, max_entries: int = 800) -> List[Dict[str, Any]]:
        """Collect Prefetch metadata and best-effort run counters."""
        prefetch_dir = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Prefetch")
        if not os.path.isdir(prefetch_dir):
            return []

        rows: List[Dict[str, Any]] = []
        for pf_path in glob.glob(os.path.join(prefetch_dir, "*.pf")):
            try:
                st = os.stat(pf_path)
                parsed = self._parse_prefetch_header(pf_path)
                ts = parsed.get("last_execution") or datetime.fromtimestamp(st.st_mtime).isoformat()
                rows.append({
                    "path": pf_path,
                    "executable": parsed.get("executable") or self._prefetch_name_to_exe(pf_path),
                    "run_count": parsed.get("run_count", 0),
                    "last_execution": ts,
                    "created": datetime.fromtimestamp(st.st_ctime).isoformat(),
                    "modified": datetime.fromtimestamp(st.st_mtime).isoformat(),
                    "accessed": datetime.fromtimestamp(st.st_atime).isoformat(),
                    "size_bytes": st.st_size,
                    "version": parsed.get("version"),
                })
            except Exception:
                continue

        rows.sort(key=lambda r: r.get("last_execution") or "", reverse=True)
        return rows[:max_entries]

    def get_task_scheduler_history(self, max_entries: int = 600) -> List[Dict[str, Any]]:
        """Capture task scheduler history from `schtasks /query /v`."""
        rows: List[Dict[str, Any]] = []
        try:
            output = subprocess.check_output(
                ["schtasks", "/query", "/fo", "csv", "/v"],
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="ignore",
                timeout=30,
            )
        except Exception:
            return rows

        try:
            reader = csv.DictReader(StringIO(output))
            for row in reader:
                if len(rows) >= max_entries:
                    break
                task_name = row.get("TaskName") or row.get("Task Name")
                if not task_name:
                    continue
                last_run_raw = row.get("Last Run Time") or row.get("Last Run")
                next_run_raw = row.get("Next Run Time") or row.get("Next Run")
                timestamp = self._parse_datetime_flexible(last_run_raw) or self._parse_datetime_flexible(next_run_raw)
                rows.append({
                    "task_name": task_name,
                    "status": row.get("Status") or "Unknown",
                    "last_run_time": last_run_raw or "N/A",
                    "next_run_time": next_run_raw or "N/A",
                    "run_as_user": row.get("Run As User") or row.get("Run As User Name") or "Unknown",
                    "author": row.get("Author") or "Unknown",
                    "timestamp": timestamp or datetime.utcnow().isoformat(),
                })
        except Exception:
            return []

        rows.sort(key=lambda r: r.get("timestamp") or "", reverse=True)
        return rows[:max_entries]

    def get_file_system_history(self, max_entries: int = 1200, max_depth: int = 4) -> List[Dict[str, Any]]:
        """Build MFT-like historical metadata view from high-value directories."""
        candidates = self._history_directories()
        rows: List[Dict[str, Any]] = []
        seen = set()

        for base_path in candidates:
            if not os.path.isdir(base_path):
                continue
            stack: List[tuple[str, int]] = [(base_path, 0)]
            while stack and len(rows) < max_entries:
                current_path, depth = stack.pop()
                if depth > max_depth:
                    continue
                try:
                    with os.scandir(current_path) as it:
                        for entry in it:
                            if len(rows) >= max_entries:
                                break
                            try:
                                stat = entry.stat(follow_symlinks=False)
                            except Exception:
                                continue
                            if entry.is_dir(follow_symlinks=False):
                                stack.append((entry.path, depth + 1))
                                continue
                            file_path = entry.path
                            dedup_key = f"{file_path}|{stat.st_mtime}|{stat.st_size}"
                            if dedup_key in seen:
                                continue
                            seen.add(dedup_key)
                            rows.append({
                                "path": file_path,
                                "name": entry.name,
                                "extension": os.path.splitext(entry.name)[1].lower(),
                                "size_bytes": stat.st_size,
                                "created": datetime.fromtimestamp(stat.st_ctime).isoformat(),
                                "modified": datetime.fromtimestamp(stat.st_mtime).isoformat(),
                                "accessed": datetime.fromtimestamp(stat.st_atime).isoformat(),
                                "timestamp": datetime.fromtimestamp(stat.st_mtime).isoformat(),
                            })
                except Exception:
                    continue

        rows.sort(key=lambda r: r.get("modified") or "", reverse=True)
        return rows[:max_entries]

    def get_windows_timeline_history(self, max_entries: int = 800) -> List[Dict[str, Any]]:
        """Parse ActivitiesCache.db from Windows Timeline."""
        rows: List[Dict[str, Any]] = []
        db_paths = glob.glob(r"C:\Users\*\AppData\Local\ConnectedDevicesPlatform\*\ActivitiesCache.db")
        for db_path in db_paths:
            if len(rows) >= max_entries:
                break
            try:
                con = sqlite3.connect(db_path)
                con.row_factory = sqlite3.Row
            except Exception:
                continue

            try:
                tables = self._list_tables(con)
                target = "Activity" if "Activity" in tables else ("ActivityOperation" if "ActivityOperation" in tables else None)
                if not target or not self._is_safe_sql_identifier(target):
                    continue

                selected = self._available_columns(con, target, [
                    "StartTime",
                    "EndTime",
                    "LastModifiedTime",
                    "CreatedInCloud",
                    "ExpirationTime",
                    "AppId",
                    "AppActivityId",
                    "ActivityType",
                    "Payload",
                    "Id",
                ])
                if not selected:
                    continue
                safe_selected = [col for col in selected if self._is_safe_sql_identifier(col)]
                if not safe_selected:
                    continue
                quoted_columns = ", ".join(f'"{col}"' for col in safe_selected)
                sql = f'SELECT {quoted_columns} FROM "{target}" LIMIT ?'
                cur = con.execute(sql, (max(50, max_entries // 2),))
                for row in cur.fetchall():
                    if len(rows) >= max_entries:
                        break
                    rd = dict(row)
                    timestamp = (
                        self._normalize_db_time(rd.get("LastModifiedTime"))
                        or self._normalize_db_time(rd.get("StartTime"))
                        or self._normalize_db_time(rd.get("EndTime"))
                    )
                    app_id = self._stringify(rd.get("AppId")) or self._stringify(rd.get("AppActivityId")) or "Unknown"
                    detail = self._stringify(rd.get("Payload"))
                    if len(detail) > 200:
                        detail = detail[:200]
                    rows.append({
                        "timestamp": timestamp or datetime.utcnow().isoformat(),
                        "event_type": "Timeline Activity",
                        "source": "WindowsTimeline",
                        "app_id": app_id,
                        "activity_type": self._stringify(rd.get("ActivityType")) or "Unknown",
                        "detail": detail,
                        "db_path": db_path,
                    })
            except Exception:
                pass
            finally:
                try:
                    con.close()
                except Exception:
                    pass

        rows.sort(key=lambda r: r.get("timestamp") or "", reverse=True)
        return rows[:max_entries]

    def _iter_userassist_roots(self):
        roots = [("HKCU", winreg.HKEY_CURRENT_USER, self.USERASSIST_PATH)]
        try:
            users_key = winreg.OpenKey(winreg.HKEY_USERS, "")
            i = 0
            while True:
                try:
                    sid = winreg.EnumKey(users_key, i)
                except OSError:
                    break
                i += 1
                if sid.endswith("_Classes"):
                    continue
                if not sid.startswith("S-1-5-"):
                    continue
                roots.append((f"HKU\\{sid}", winreg.HKEY_USERS, f"{sid}\\{self.USERASSIST_PATH}"))
        except Exception:
            pass
        return roots

    @staticmethod
    def _rot13(name: str) -> str:
        try:
            return codecs.decode(name, "rot_13")
        except Exception:
            return name

    def _parse_userassist_blob(self, data: Any) -> Dict[str, Any]:
        result = {"execution_count": 0, "last_execution": None}
        if not isinstance(data, (bytes, bytearray)):
            return result
        try:
            if len(data) >= 8:
                result["execution_count"] = int.from_bytes(data[4:8], "little", signed=False)
            if len(data) >= 68:
                ft = int.from_bytes(data[60:68], "little", signed=False)
                result["last_execution"] = self._filetime_to_iso(ft)
        except Exception:
            return result
        return result

    def _parse_prefetch_header(self, pf_path: str) -> Dict[str, Any]:
        result: Dict[str, Any] = {
            "version": None,
            "run_count": 0,
            "last_execution": None,
            "executable": self._prefetch_name_to_exe(pf_path),
        }
        try:
            with open(pf_path, "rb") as fh:
                raw = fh.read(0x140)
            if len(raw) < 8:
                return result
            version = int.from_bytes(raw[0:4], "little", signed=False)
            signature = raw[4:8]
            result["version"] = version
            if signature != b"SCCA":
                return result

            run_count_offsets = {17: 0x90, 23: 0x98, 26: 0x98, 30: 0xD0}
            rc_off = run_count_offsets.get(version)
            if rc_off is not None and len(raw) >= rc_off + 4:
                result["run_count"] = int.from_bytes(raw[rc_off:rc_off + 4], "little", signed=False)

            ts_off = 0x80
            if len(raw) >= ts_off + 8:
                ft = int.from_bytes(raw[ts_off:ts_off + 8], "little", signed=False)
                ts = self._filetime_to_iso(ft)
                if ts:
                    result["last_execution"] = ts
        except Exception:
            return result
        return result

    @staticmethod
    def _prefetch_name_to_exe(path: str) -> str:
        base = os.path.basename(path)
        if "-" in base:
            return base.split("-")[0]
        return os.path.splitext(base)[0]

    def _history_directories(self) -> List[str]:
        user_profile = os.environ.get("USERPROFILE", "")
        windir = os.environ.get("WINDIR", r"C:\Windows")
        paths = [
            os.path.join(user_profile, "Downloads"),
            os.path.join(user_profile, "Desktop"),
            os.path.join(user_profile, "AppData", "Local", "Temp"),
            os.path.join(user_profile, "AppData", "Roaming"),
            os.path.join(windir, "Temp"),
            r"C:\ProgramData",
        ]
        unique = []
        for p in paths:
            if p and p not in unique:
                unique.append(p)
        return unique

    @staticmethod
    def _filetime_to_iso(filetime_value: int) -> Optional[str]:
        if not filetime_value:
            return None
        try:
            epoch = datetime(1601, 1, 1)
            dt = epoch + timedelta(microseconds=filetime_value / 10)
            return dt.isoformat()
        except Exception:
            return None

    def _parse_datetime_flexible(self, raw: Any) -> Optional[str]:
        if raw is None:
            return None
        text = str(raw).strip()
        if not text or text.lower() in {"n/a", "never"}:
            return None

        try:
            return datetime.fromisoformat(text.replace("Z", "+00:00")).isoformat()
        except Exception:
            pass

        patterns = [
            "%m/%d/%Y %I:%M:%S %p",
            "%m/%d/%Y %H:%M:%S",
            "%d/%m/%Y %H:%M:%S",
            "%Y-%m-%d %H:%M:%S",
        ]
        for fmt in patterns:
            try:
                return datetime.strptime(text, fmt).isoformat()
            except Exception:
                continue
        return None

    @staticmethod
    def _list_tables(con: sqlite3.Connection) -> List[str]:
        try:
            cur = con.execute("SELECT name FROM sqlite_master WHERE type='table'")
            return [r[0] for r in cur.fetchall()]
        except Exception:
            return []

    @staticmethod
    def _available_columns(con: sqlite3.Connection, table: str, columns: List[str]) -> List[str]:
        if not AdvancedHistoryScraper._is_safe_sql_identifier(table):
            return []
        try:
            pragma = con.execute(f"PRAGMA table_info({table})").fetchall()
            present = {r[1] for r in pragma}
            return [c for c in columns if c in present and AdvancedHistoryScraper._is_safe_sql_identifier(c)]
        except Exception:
            return []

    def _normalize_db_time(self, raw: Any) -> Optional[str]:
        if raw is None:
            return None
        if isinstance(raw, (int, float)):
            value = float(raw)
            # FileTime-ish values
            if value > 116444736000000000:
                return self._filetime_to_iso(int(value))
            # Unix epoch ms
            if value > 1000000000000:
                return datetime.utcfromtimestamp(value / 1000.0).isoformat()
            # Unix epoch s
            if value > 1000000000:
                return datetime.utcfromtimestamp(value).isoformat()
        return self._parse_datetime_flexible(raw)

    @staticmethod
    def _stringify(value: Any) -> str:
        if value is None:
            return ""
        if isinstance(value, bytes):
            try:
                return value.decode("utf-8", errors="ignore")
            except Exception:
                return repr(value)
        return str(value)
