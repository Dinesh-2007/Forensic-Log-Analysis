"""
Event Log Scraper: Extract critical Windows Security Event Logs
Focuses on Event IDs: 4688 (Process), 4624/4625 (Logons), 4104 (PowerShell), 1102 (Log Clear)
"""

import win32evtlog
import win32con
import win32security
from typing import Dict, List
from datetime import datetime
import subprocess
import xml.etree.ElementTree as ET

class EventLogScraper:
    """Collects Windows Event Logs with forensic significance filtering"""
    
    # Critical Event IDs
    CRITICAL_EVENTS = {
        4688: "Process Creation",
        4624: "Successful Logon",
        4625: "Failed Logon (Brute Force Indicator)",
        4104: "PowerShell Script Block (Fileless Malware)",
        1102: "Audit Log Cleared (Cover Tracks)",
        4720: "User Account Created",
        4722: "User Account Enabled",
        4728: "Member Added to Global Group",
        4731: "Local Group Created"
    }
    
    def __init__(self):
        self.logs = []
    
    def get_critical_logs(self, hours: int = 720, max_events: int = 2000) -> Dict:
        """Extract Windows Event Logs from Application, System, and Security.
        Tries Application/System first (often work without admin), then Security (needs admin).
        Set hours <= 0 to disable the time cutoff and read historical logs up to max_events."""
        events_out = []
        warnings = []
        cutoff = None if hours is None or hours <= 0 else datetime.utcnow().timestamp() - (hours * 3600)
        # Application and System usually work without admin; Security needs admin
        log_names = ["Application", "System", "Security"]

        def map_level(event_type: int) -> str:
            if event_type == win32con.EVENTLOG_ERROR_TYPE:
                return "Error"
            if event_type == win32con.EVENTLOG_WARNING_TYPE:
                return "Warning"
            if event_type == win32con.EVENTLOG_INFORMATION_TYPE:
                return "Information"
            if event_type == win32con.EVENTLOG_AUDIT_SUCCESS:
                return "Information"
            if event_type == win32con.EVENTLOG_AUDIT_FAILURE:
                return "Error"
            return "Information"

        try:
            for log_name in log_names:
                try:
                    handle = win32evtlog.OpenEventLog(None, log_name)
                except Exception as e:
                    warnings.append(f"{log_name}: {str(e)}")
                    continue

                flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
                events = win32evtlog.ReadEventLog(handle, flags, 0)

                while events:
                    for event in events:
                        try:
                            event_time = getattr(event, 'TimeGenerated', None)
                            if not event_time:
                                continue
                            event_time = event_time.timestamp()
                            if cutoff is not None and event_time < cutoff:
                                events = None
                                break

                            raw_event_id = event.GetEventID() if hasattr(event, 'GetEventID') else getattr(event, 'EventID', 0)
                            # Windows event APIs can include qualifier bits in the high word.
                            # Keep only the low 16 bits so IDs match canonical values like 4688/4624.
                            event_id = int(raw_event_id) & 0xFFFF
                            msg = 'N/A'
                            if hasattr(event, 'GetEventMessage'):
                                try:
                                    msg = event.GetEventMessage() or 'N/A'
                                except Exception:
                                    msg = 'N/A'

                            ts_obj = getattr(event, 'TimeGenerated', None)
                            ts_str = ts_obj.isoformat() if ts_obj else datetime.utcnow().isoformat()
                            event_data = {
                                'event_id': event_id,
                                'event_type': self.CRITICAL_EVENTS.get(event_id, 'Other'),
                                'timestamp': ts_str,
                                'source': event.GetSourceName() if hasattr(event, 'GetSourceName') else log_name,
                                'computer': event.GetComputerName() if hasattr(event, 'GetComputerName') else 'LOCAL',
                                'level': map_level(getattr(event, 'EventType', 4)),
                                'message': msg[:500] if isinstance(msg, str) else 'N/A',
                                'user_sid': self._extract_user_sid(event),
                                'forensic_significance': self._assess_event_significance(event_id)
                            }
                            events_out.append(event_data)

                            if len(events_out) >= max_events:
                                events = None
                                break
                        except Exception as ev_err:
                            continue

                    if events is None or len(events_out) >= max_events:
                        break
                    events = win32evtlog.ReadEventLog(handle, flags, 0)

                win32evtlog.CloseEventLog(handle)

                if len(events_out) >= max_events:
                    break
        except Exception as e:
            return {"error": f"Failed to read event logs: {str(e)}", "warnings": warnings, "critical_events": events_out}

        # Fallback: if no events with time filter, try last 24h only (in case of timezone/cutoff issues)
        if len(events_out) == 0 and hours and hours > 24:
            return self.get_critical_logs(hours=24, max_events=max_events)

        # Secondary fallback: if we didn't see any Windows logon events,
        # query Security log directly with wevtutil (requires admin).
        try:
            has_auth = any(e.get("event_id") in (4624, 4625, 4672) for e in events_out)
            if not has_auth:
                wevtutil_limit = max(1, min(int(max_events or 2000), 500))
                query = "*[System[(EventID=4624 or EventID=4625 or EventID=4672)]]"
                cmd = ["wevtutil", "qe", "Security", "/f:xml", f"/q:{query}", f"/c:{wevtutil_limit}"]
                proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
                if proc.returncode == 0 and proc.stdout:
                    xml_text = proc.stdout.strip()
                    # wevtutil may output multiple <Event> blocks without a root.
                    if not xml_text.startswith("<Events"):
                        xml_text = "<Events>" + xml_text + "</Events>"
                    root = ET.fromstring(xml_text)
                    for evt in root.findall(".//Event"):
                        system = evt.find("System")
                        if system is None:
                            continue
                        event_id_txt = system.findtext("EventID") or "0"
                        try:
                            event_id = int(str(event_id_txt).strip())
                        except Exception:
                            event_id = 0
                        if event_id not in (4624, 4625, 4672):
                            continue
                        provider = system.find("Provider")
                        source = provider.attrib.get("Name") if provider is not None else "Security"
                        computer = system.findtext("Computer") or "LOCAL"
                        time_created = system.find("TimeCreated")
                        ts_str = time_created.attrib.get("SystemTime") if time_created is not None else datetime.utcnow().isoformat()
                        # Extract user SID if available
                        user_sid = "Unknown"
                        for data in evt.findall(".//EventData/Data"):
                            name = data.attrib.get("Name", "")
                            if name in ("TargetUserSid", "SubjectUserSid"):
                                user_sid = (data.text or "").strip() or user_sid
                                break
                        events_out.append({
                            'event_id': event_id,
                            'event_type': self.CRITICAL_EVENTS.get(event_id, 'Other'),
                            'timestamp': ts_str,
                            'source': source,
                            'computer': computer,
                            'level': "Information" if event_id in (4624, 4672) else "Error",
                            'message': 'N/A',
                            'user_sid': user_sid,
                            'forensic_significance': self._assess_event_significance(event_id)
                        })
                elif proc.stderr:
                    warnings.append(f"Security (wevtutil): {proc.stderr.strip()[:200]}")
        except Exception as e:
            warnings.append(f"Security (wevtutil): {str(e)}")

        return {
            "critical_events": events_out,
            "count": len(events_out),
            "timestamp": datetime.utcnow().isoformat(),
            "warnings": warnings
        }
    
    def _assess_event_significance(self, event_id: int) -> Dict:
        """Assess forensic significance of event"""
        significance_levels = {
            4688: {"severity": "high", "category": "Process Execution"},
            4625: {"severity": "critical", "category": "Brute Force Attack"},
            4104: {"severity": "critical", "category": "Fileless Malware"},
            1102: {"severity": "critical", "category": "Evidence Tampering"},
            4624: {"severity": "medium", "category": "Logon Activity"},
            4720: {"severity": "high", "category": "Account Creation"},
            4722: {"severity": "medium", "category": "Account Modification"},
        }
        return significance_levels.get(event_id, {"severity": "low", "category": "Other"})

    def _extract_user_sid(self, event) -> str:
        """Best-effort extraction of user SID"""
        try:
            if event.Sid is not None:
                return win32security.ConvertSidToStringSid(event.Sid)
        except Exception:
            pass
        return "Unknown"
