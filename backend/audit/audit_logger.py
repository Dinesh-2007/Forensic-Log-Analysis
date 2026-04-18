"""
Audit Logger for TraceMatrix
Creates immutable audit trail for all system actions
Ensures forensic soundness and legal admissibility
"""

import os
import sqlite3
import json
import hashlib
import re
from datetime import datetime
from typing import Dict, List, Optional, Any

class AuditLogger:
    """Immutable audit trail for all forensic actions"""
    
    # Define auditable actions
    ACTIONS = {
        # Authentication
        "LOGIN": "User login",
        "LOGOUT": "User logout",
        "LOGIN_FAILED": "Failed login attempt",
        
        # Data Collection
        "START_SCRAPE": "Started system scraping",
        "COMPLETE_SCRAPE": "Completed system scraping",
        "COLLECT_MEMORY": "Collected memory dump",
        "COLLECT_ARTIFACT": "Collected forensic artifact",
        
        # Analysis
        "RUN_ANALYSIS": "Ran AI analysis",
        "VIEW_ANALYSIS": "Viewed analysis results",
        "EXPORT_TIMELINE": "Exported timeline",
        
        # Evidence Management
        "CREATE_CASE": "Created new case",
        "ADD_EVIDENCE": "Added evidence to case",
        "VIEW_EVIDENCE": "Viewed evidence",
        "MODIFY_EVIDENCE": "Modified evidence metadata",
        "DELETE_EVIDENCE": "Deleted evidence",
        
        # Export
        "EXPORT_REPORT": "Exported forensic report",
        "DOWNLOAD_EVIDENCE": "Downloaded evidence file",
        
        # User Management
        "CREATE_USER": "Created new user",
        "MODIFY_USER": "Modified user account",
        "DELETE_USER": "Deleted user account",
        "RESET_PASSWORD": "Reset user password",
        
        # System
        "SYSTEM_START": "System started",
        "SYSTEM_SHUTDOWN": "System shutdown",
        "CONFIG_CHANGE": "Configuration changed",
        "API_REQUEST": "API request lifecycle event",
        "SCRAPE_FAILED": "Live scrape failed",
    }
    
    def __init__(self, db_path: Optional[str] = None):
        default_db = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "audit_trail.db")
        self.db_path = db_path or os.getenv("WINSENTINEL_AUDIT_DB_PATH", default_db)
        self._init_db()
    
    def _init_db(self):
        """Initialize audit trail database"""
        conn = sqlite3.connect(self.db_path)
        c = conn.cursor()
        
        # Audit entries table
        c.execute('''CREATE TABLE IF NOT EXISTS audit_trail (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            user_id INTEGER,
            username TEXT NOT NULL,
            action TEXT NOT NULL,
            action_description TEXT,
            resource TEXT NOT NULL,
            resource_id TEXT,
            ip_address TEXT,
            user_agent TEXT,
            request_method TEXT,
            request_path TEXT,
            request_data TEXT,
            response_status INTEGER,
            response_time_ms INTEGER,
            data_hash TEXT NOT NULL,
            parent_action_id INTEGER,
            session_id TEXT,
            case_id TEXT,
            evidence_id TEXT,
            severity TEXT DEFAULT 'INFO',
            tags TEXT,
            FOREIGN KEY (parent_action_id) REFERENCES audit_trail(id)
        )''')

        # Schema hardening: add tamper-evident hash chain columns for existing DBs.
        self._ensure_column(c, "audit_trail", "prev_entry_hash", "TEXT")
        self._ensure_column(c, "audit_trail", "entry_hash", "TEXT")
        
        # Create indexes for fast queries
        c.execute('''CREATE INDEX IF NOT EXISTS idx_timestamp 
                     ON audit_trail(timestamp DESC)''')
        c.execute('''CREATE INDEX IF NOT EXISTS idx_user 
                     ON audit_trail(user_id, timestamp DESC)''')
        c.execute('''CREATE INDEX IF NOT EXISTS idx_action 
                     ON audit_trail(action, timestamp DESC)''')
        c.execute('''CREATE INDEX IF NOT EXISTS idx_case 
                     ON audit_trail(case_id, timestamp DESC)''')
        c.execute('''CREATE INDEX IF NOT EXISTS idx_resource 
                     ON audit_trail(resource, resource_id, timestamp DESC)''')
        
        # Chain of custody verification table
        c.execute('''CREATE TABLE IF NOT EXISTS custody_chain (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            evidence_id TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            action TEXT NOT NULL,
            user_id INTEGER NOT NULL,
            username TEXT NOT NULL,
            from_hash TEXT,
            to_hash TEXT,
            location TEXT,
            notes TEXT,
            signature TEXT
        )''')
        
        conn.commit()
        conn.close()

    @staticmethod
    def _is_safe_identifier(value: str) -> bool:
        return bool(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", str(value or "")))

    def _ensure_column(self, cursor: sqlite3.Cursor, table: str, column: str, column_type: str) -> None:
        if not self._is_safe_identifier(table) or not self._is_safe_identifier(column):
            raise ValueError("Unsafe schema identifier")
        cursor.execute(f"PRAGMA table_info({table})")
        cols = [str(row[1]) for row in cursor.fetchall()]
        if column not in cols:
            cursor.execute(f"ALTER TABLE {table} ADD COLUMN {column} {column_type}")
    
    def log_action(self, 
                   user_id: Optional[int],
                   username: str,
                   action: str,
                   resource: str,
                   **kwargs) -> int:
        """
        Log an auditable action
        
        Args:
            user_id: User ID (None for system actions)
            username: Username or 'SYSTEM'
            action: Action type (see ACTIONS dict)
            resource: Resource being acted upon
            **kwargs: Additional context (ip_address, request_data, case_id, etc.)
        
        Returns:
            Audit entry ID
        """
        conn = sqlite3.connect(self.db_path)
        c = conn.cursor()
        
        timestamp = datetime.utcnow().isoformat()
        safe_request_data = self._safe_json(kwargs.get("request_data", {}))
        data_hash = self._calculate_hash(safe_request_data)

        # Get previous entry hash to build tamper-evident chain.
        c.execute("SELECT entry_hash FROM audit_trail ORDER BY id DESC LIMIT 1")
        row = c.fetchone()
        prev_entry_hash = str(row[0] or "") if row else ""
        entry_hash = self._calculate_entry_hash(
            prev_entry_hash=prev_entry_hash,
            timestamp=timestamp,
            action=action,
            resource=resource,
            data_hash=data_hash,
        )
        
        # Prepare entry
        entry = {
            "timestamp": timestamp,
            "user_id": user_id,
            "username": username,
            "action": action,
            "action_description": self.ACTIONS.get(action, "Unknown action"),
            "resource": resource,
            "resource_id": kwargs.get("resource_id"),
            "ip_address": kwargs.get("ip_address"),
            "user_agent": kwargs.get("user_agent"),
            "request_method": kwargs.get("request_method"),
            "request_path": kwargs.get("request_path"),
            "request_data": json.dumps(safe_request_data, ensure_ascii=False),
            "response_status": kwargs.get("response_status", 200),
            "response_time_ms": kwargs.get("response_time_ms"),
            "data_hash": data_hash,
            "parent_action_id": kwargs.get("parent_action_id"),
            "session_id": kwargs.get("session_id"),
            "case_id": kwargs.get("case_id"),
            "evidence_id": kwargs.get("evidence_id"),
            "severity": kwargs.get("severity", "INFO"),
            "tags": json.dumps(self._safe_json(kwargs.get("tags", [])), ensure_ascii=False),
            "prev_entry_hash": prev_entry_hash,
            "entry_hash": entry_hash,
        }
        
        # Insert entry
        c.execute('''INSERT INTO audit_trail 
                     (timestamp, user_id, username, action, action_description,
                      resource, resource_id, ip_address, user_agent, 
                      request_method, request_path, request_data, response_status,
                      response_time_ms, data_hash, parent_action_id, session_id,
                      case_id, evidence_id, severity, tags, prev_entry_hash, entry_hash)
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                  tuple(entry.values()))
        
        entry_id = c.lastrowid
        conn.commit()
        conn.close()
        
        # Also log to file for redundancy
        self._log_to_file(entry)
        
        return entry_id
    
    def log_custody_transfer(self,
                            evidence_id: str,
                            user_id: int,
                            username: str,
                            action: str,
                            **kwargs):
        """Log evidence custody transfer (special audit for chain of custody)"""
        conn = sqlite3.connect(self.db_path)
        c = conn.cursor()
        
        c.execute('''INSERT INTO custody_chain 
                     (evidence_id, timestamp, action, user_id, username,
                      from_hash, to_hash, location, notes, signature)
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                  (evidence_id,
                   datetime.utcnow().isoformat(),
                   action,
                   user_id,
                   username,
                   kwargs.get("from_hash"),
                   kwargs.get("to_hash"),
                   kwargs.get("location"),
                   kwargs.get("notes"),
                   kwargs.get("signature")))
        
        conn.commit()
        conn.close()
    
    def get_audit_trail(self, 
                       filters: Optional[Dict] = None,
                       limit: int = 1000) -> List[Dict]:
        """Retrieve audit trail with optional filters"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        
        query = "SELECT * FROM audit_trail"
        params = []
        
        if filters:
            conditions = []
            if 'user_id' in filters:
                conditions.append("user_id = ?")
                params.append(filters['user_id'])
            if 'action' in filters:
                conditions.append("action = ?")
                params.append(filters['action'])
            if 'case_id' in filters:
                conditions.append("case_id = ?")
                params.append(filters['case_id'])
            if 'start_date' in filters:
                conditions.append("timestamp >= ?")
                params.append(filters['start_date'])
            if 'end_date' in filters:
                conditions.append("timestamp <= ?")
                params.append(filters['end_date'])
            
            if conditions:
                query += " WHERE " + " AND ".join(conditions)
        
        capped_limit = max(1, min(50000, int(limit or 1000)))
        query += " ORDER BY timestamp DESC LIMIT ?"
        params.append(capped_limit)
        
        c.execute(query, tuple(params))
        rows = c.fetchall()
        conn.close()
        
        return [dict(row) for row in rows]
    
    def get_custody_chain(self, evidence_id: str) -> List[Dict]:
        """Get complete chain of custody for evidence"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        
        c.execute('''SELECT * FROM custody_chain 
                     WHERE evidence_id = ? 
                     ORDER BY timestamp ASC''', (evidence_id,))
        
        rows = c.fetchall()
        conn.close()
        
        return [dict(row) for row in rows]
    
    def verify_integrity(self, entry_id: int) -> bool:
        """Verify audit entry hasn't been tampered with"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        
        c.execute("SELECT * FROM audit_trail WHERE id = ?", (entry_id,))
        entry = c.fetchone()
        conn.close()
        
        if not entry:
            return False
        
        # Recalculate payload hash
        try:
            request_data = json.loads(entry['request_data'])
            calculated_hash = self._calculate_hash(request_data)
            if calculated_hash != entry['data_hash']:
                return False
            # Recalculate chain hash (if present)
            prev_entry_hash = str(entry['prev_entry_hash'] or "")
            expected_entry_hash = self._calculate_entry_hash(
                prev_entry_hash=prev_entry_hash,
                timestamp=str(entry['timestamp'] or ""),
                action=str(entry['action'] or ""),
                resource=str(entry['resource'] or ""),
                data_hash=str(entry['data_hash'] or ""),
            )
            stored_entry_hash = str(entry['entry_hash'] or "")
            if stored_entry_hash and stored_entry_hash != expected_entry_hash:
                return False
            return True
        except:
            return False

    def verify_chain(self, limit: int = 5000) -> Dict[str, Any]:
        """Verify hash-chain continuity across audit entries."""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        c.execute(
            "SELECT id, timestamp, action, resource, data_hash, prev_entry_hash, entry_hash "
            "FROM audit_trail ORDER BY id ASC LIMIT ?",
            (max(1, min(100000, int(limit or 5000))),),
        )
        rows = c.fetchall()
        conn.close()

        checked = 0
        broken = 0
        previous_hash = ""
        broken_ids: List[int] = []
        for row in rows:
            checked += 1
            prev_hash = str(row["prev_entry_hash"] or "")
            stored_hash = str(row["entry_hash"] or "")
            expected_hash = self._calculate_entry_hash(
                prev_entry_hash=prev_hash,
                timestamp=str(row["timestamp"] or ""),
                action=str(row["action"] or ""),
                resource=str(row["resource"] or ""),
                data_hash=str(row["data_hash"] or ""),
            )

            expected_prev = previous_hash if checked > 1 else ""
            if prev_hash != expected_prev:
                broken += 1
                broken_ids.append(int(row["id"]))
            elif stored_hash and stored_hash != expected_hash:
                broken += 1
                broken_ids.append(int(row["id"]))
            previous_hash = stored_hash or expected_hash

        return {
            "checked": checked,
            "broken": broken,
            "valid": broken == 0,
            "broken_ids": broken_ids[:50],
        }

    def get_stats(self) -> Dict[str, Any]:
        """Quick audit statistics for dashboards."""
        conn = sqlite3.connect(self.db_path)
        c = conn.cursor()
        c.execute("SELECT COUNT(*), MAX(timestamp) FROM audit_trail")
        row = c.fetchone()
        c.execute(
            "SELECT COUNT(*) FROM audit_trail "
            "WHERE timestamp >= datetime('now', '-1 day')"
        )
        row_24h = c.fetchone()
        conn.close()
        return {
            "total_entries": int((row or [0])[0] or 0),
            "latest_timestamp": (row or [None, None])[1],
            "entries_last_24h": int((row_24h or [0])[0] or 0),
        }
    
    def export_audit_trail(self, 
                          start_date: str,
                          end_date: str,
                          output_path: str) -> str:
        """Export audit trail to CSV for court presentation"""
        import csv
        
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        
        c.execute('''SELECT * FROM audit_trail 
                     WHERE timestamp BETWEEN ? AND ?
                     ORDER BY timestamp ASC''', (start_date, end_date))
        
        rows = c.fetchall()
        
        with open(output_path, 'w', newline='') as f:
            if rows:
                writer = csv.DictWriter(f, fieldnames=rows[0].keys())
                writer.writeheader()
                writer.writerows([dict(row) for row in rows])
        
        conn.close()
        
        # Calculate file hash for integrity
        file_hash = self._hash_file(output_path)
        
        return file_hash
    
    def _calculate_hash(self, data: dict) -> str:
        """Calculate SHA-256 hash of data"""
        serialized = json.dumps(data, sort_keys=True)
        return hashlib.sha256(serialized.encode()).hexdigest()

    def _calculate_entry_hash(
        self,
        prev_entry_hash: str,
        timestamp: str,
        action: str,
        resource: str,
        data_hash: str,
    ) -> str:
        payload = f"{prev_entry_hash}|{timestamp}|{action}|{resource}|{data_hash}"
        return hashlib.sha256(payload.encode()).hexdigest()

    def _safe_json(self, value: Any) -> Any:
        """Ensure value is JSON-serializable for stable hashing/logging."""
        try:
            json.dumps(value)
            return value
        except Exception:
            return str(value)
    
    def _hash_file(self, file_path: str) -> str:
        """Calculate SHA-256 hash of file"""
        sha256 = hashlib.sha256()
        with open(file_path, 'rb') as f:
            for chunk in iter(lambda: f.read(4096), b''):
                sha256.update(chunk)
        return sha256.hexdigest()
    
    def _log_to_file(self, entry: dict):
        """Write audit entry to append-only log file (redundancy)"""
        import os
        os.makedirs("./audit_logs", exist_ok=True)
        
        log_file = f"./audit_logs/audit_{datetime.utcnow().strftime('%Y%m%d')}.log"
        
        with open(log_file, 'a') as f:
            f.write(json.dumps(entry) + "\n")


# Global instance
audit_logger = AuditLogger()


# FastAPI Middleware for automatic audit logging
"""
Add to main.py:

from audit.audit_logger import audit_logger
from starlette.middleware.base import BaseHTTPMiddleware
import time

class AuditMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        start_time = time.time()
        
        # Get user from token (if authenticated)
        user = None
        auth_header = request.headers.get("Authorization")
        if auth_header and auth_header.startswith("Bearer "):
            token = auth_header.split(" ")[1]
            user = auth_manager.verify_token(token)
        
        # Process request
        response = await call_next(request)
        
        # Calculate response time
        response_time = int((time.time() - start_time) * 1000)  # ms
        
        # Log action (except health checks)
        if request.url.path != "/health":
            audit_logger.log_action(
                user_id=user.get('user_id') if user else None,
                username=user.get('username') if user else 'ANONYMOUS',
                action=f"{request.method}_{request.url.path.replace('/', '_').upper()}",
                resource=request.url.path,
                ip_address=request.client.host,
                user_agent=request.headers.get("user-agent"),
                request_method=request.method,
                request_path=str(request.url.path),
                response_status=response.status_code,
                response_time_ms=response_time
            )
        
        return response

# Add middleware to app
app.add_middleware(AuditMiddleware)
"""
