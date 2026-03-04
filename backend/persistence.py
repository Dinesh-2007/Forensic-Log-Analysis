import sqlite3
import json
import os
import shutil
from datetime import datetime
from typing import Dict, Any, List, Optional, Set, Tuple

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.getenv("WINSENTINEL_DB_PATH", os.path.join(BASE_DIR, "forensic_data.db"))
LEGACY_DB_PATH = os.path.join(os.path.dirname(BASE_DIR), "forensic_data.db")
DB_SCHEMA_VERSION = 2


def _env_float(name: str, default: float) -> float:
    raw = os.getenv(name, str(default))
    try:
        return float(raw)
    except Exception:
        return float(default)


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name, str(default))
    try:
        return int(raw)
    except Exception:
        return int(default)


SQLITE_TIMEOUT_SECONDS = max(1.0, _env_float("WINSENTINEL_DB_TIMEOUT_SECONDS", 30.0))
SQLITE_BUSY_TIMEOUT_MS = max(1000, _env_int("WINSENTINEL_DB_BUSY_TIMEOUT_MS", 15000))


def _maybe_migrate_legacy_db() -> None:
    """Copy legacy root-level DB to the new backend-local path once."""
    if os.path.abspath(DB_PATH) == os.path.abspath(LEGACY_DB_PATH):
        return
    if os.path.exists(DB_PATH):
        return
    if os.path.exists(LEGACY_DB_PATH):
        db_dir = os.path.dirname(DB_PATH)
        if db_dir:
            os.makedirs(db_dir, exist_ok=True)
        shutil.copy2(LEGACY_DB_PATH, DB_PATH)


def _connect() -> sqlite3.Connection:
    """Open SQLite connection using a stable absolute database path."""
    db_dir = os.path.dirname(DB_PATH)
    if db_dir:
        os.makedirs(db_dir, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=SQLITE_TIMEOUT_SECONDS)
    conn.execute(f"PRAGMA busy_timeout = {SQLITE_BUSY_TIMEOUT_MS}")
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA synchronous = NORMAL")
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def _table_columns(cursor: sqlite3.Cursor, table_name: str) -> Set[str]:
    cursor.execute(f"PRAGMA table_info({table_name})")
    rows = cursor.fetchall()
    return {str(row[1]) for row in rows}


def _add_column_if_missing(cursor: sqlite3.Cursor, table_name: str, column_name: str, definition: str) -> None:
    columns = _table_columns(cursor, table_name)
    if column_name in columns:
        return
    cursor.execute(f"ALTER TABLE {table_name} ADD COLUMN {column_name} {definition}")


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except Exception:
        return default


def _derive_scrape_index_fields(result: Dict[str, Any]) -> Tuple[str, str, str, int, str, int]:
    payload = result if isinstance(result, dict) else {}
    analysis = payload.get("analysis") if isinstance(payload.get("analysis"), dict) else {}

    case_id = str(payload.get("case_id") or "").strip()
    host_key_candidates = [
        payload.get("host_key"),
        payload.get("computer"),
        payload.get("hostname"),
        payload.get("node"),
    ]
    host_key = ""
    for candidate in host_key_candidates:
        text = str(candidate or "").strip()
        if text:
            host_key = text
            break
    scrape_timestamp = str(payload.get("timestamp") or payload.get("scrape_timestamp") or "").strip()

    risk_score = _safe_int(analysis.get("score") if analysis.get("score") is not None else analysis.get("risk_score"), 0)
    raw_level = analysis.get("level") if analysis.get("level") is not None else analysis.get("risk_level")
    risk_level = str(raw_level or "low").strip().lower() or "low"

    findings = analysis.get("findings") if isinstance(analysis.get("findings"), list) else []
    findings_count = _safe_int(analysis.get("findings_count"), len(findings))

    return case_id, host_key, scrape_timestamp, risk_score, risk_level, max(0, findings_count)


def _backfill_scrape_results_metadata(cursor: sqlite3.Cursor) -> None:
    cursor.execute(
        """SELECT id, result, created_at FROM scrape_results
           WHERE case_id IS NULL OR case_id = ''
              OR host_key IS NULL OR host_key = ''
              OR scrape_timestamp IS NULL OR scrape_timestamp = ''
              OR risk_level IS NULL OR risk_level = ''
              OR findings_count IS NULL"""
    )
    rows = cursor.fetchall()
    if not rows:
        return

    updates: List[Tuple[str, str, str, int, str, int, int]] = []
    for row_id, raw_result, created_at in rows:
        try:
            payload = json.loads(raw_result) if raw_result else {}
        except Exception:
            payload = {}
        if not isinstance(payload, dict):
            payload = {}
        case_id, host_key, scrape_timestamp, risk_score, risk_level, findings_count = _derive_scrape_index_fields(payload)
        if not case_id:
            case_id = f"legacy_{int(row_id)}"
        if not host_key:
            host_key = "unknown_host"
        if not scrape_timestamp:
            scrape_timestamp = str(created_at or "")
        updates.append((case_id, host_key, scrape_timestamp, risk_score, risk_level, findings_count, int(row_id)))

    if not updates:
        return

    cursor.executemany(
        """UPDATE scrape_results
           SET case_id = ?,
               host_key = ?,
               scrape_timestamp = ?,
               risk_score = ?,
               risk_level = ?,
               findings_count = ?
           WHERE id = ?""",
        updates,
    )


def _normalize_embedding(raw_embedding: Any) -> Tuple[List[float], int, float]:
    if not isinstance(raw_embedding, list) or not raw_embedding:
        return [], 0, 0.0
    values: List[float] = []
    for value in raw_embedding:
        try:
            values.append(float(value))
        except Exception:
            values.append(0.0)
    norm = sum(v * v for v in values) ** 0.5
    if norm > 0.0:
        values = [float(v / norm) for v in values]
    return values, len(values), float(norm)


def _backfill_signature_vector_metadata(cursor: sqlite3.Cursor) -> None:
    cursor.execute(
        """SELECT id, embedding, embedding_dim, embedding_norm
           FROM signature_vectors
           WHERE embedding_dim IS NULL OR embedding_dim = 0
              OR embedding_norm IS NULL OR embedding_norm = 0"""
    )
    rows = cursor.fetchall()
    if not rows:
        return

    updates: List[Tuple[str, int, float, int]] = []
    for row_id, raw_embedding, _old_dim, _old_norm in rows:
        try:
            parsed = json.loads(raw_embedding) if raw_embedding else []
        except Exception:
            parsed = []
        values, dim, norm = _normalize_embedding(parsed)
        updates.append((json.dumps(values), dim, norm, int(row_id)))

    if not updates:
        return

    cursor.executemany(
        """UPDATE signature_vectors
           SET embedding = ?, embedding_dim = ?, embedding_norm = ?
           WHERE id = ?""",
        updates,
    )


def _run_migrations(cursor: sqlite3.Cursor) -> None:
    # Scrape table extensions for indexed queries and faster history retrieval.
    _add_column_if_missing(cursor, "scrape_results", "case_id", "TEXT")
    _add_column_if_missing(cursor, "scrape_results", "host_key", "TEXT")
    _add_column_if_missing(cursor, "scrape_results", "scrape_timestamp", "TEXT")
    _add_column_if_missing(cursor, "scrape_results", "risk_score", "INTEGER DEFAULT 0")
    _add_column_if_missing(cursor, "scrape_results", "risk_level", "TEXT DEFAULT 'low'")
    _add_column_if_missing(cursor, "scrape_results", "findings_count", "INTEGER DEFAULT 0")

    cursor.execute("CREATE INDEX IF NOT EXISTS idx_scrape_results_created_at ON scrape_results(created_at DESC)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_scrape_results_scrape_ts ON scrape_results(scrape_timestamp DESC)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_scrape_results_case ON scrape_results(case_id)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_scrape_results_case_created ON scrape_results(case_id, created_at DESC)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_scrape_results_host_created ON scrape_results(host_key, created_at DESC)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_scrape_results_risk ON scrape_results(risk_score DESC, findings_count DESC)")

    # Signature vector metadata for cache keys and validation.
    _add_column_if_missing(cursor, "signature_vectors", "embedding_dim", "INTEGER DEFAULT 0")
    _add_column_if_missing(cursor, "signature_vectors", "embedding_norm", "REAL DEFAULT 0")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_signature_vectors_type_updated ON signature_vectors(signature_type, updated_at DESC)")

    _backfill_scrape_results_metadata(cursor)
    _backfill_signature_vector_metadata(cursor)

    cursor.execute(
        """INSERT INTO schema_meta (key, value, updated_at)
           VALUES ('schema_version', ?, CURRENT_TIMESTAMP)
           ON CONFLICT(key) DO UPDATE SET
             value=excluded.value,
             updated_at=CURRENT_TIMESTAMP""",
        (str(DB_SCHEMA_VERSION),),
    )

def init_db():
    """Initialize the database tables."""
    _maybe_migrate_legacy_db()
    conn = _connect()
    c = conn.cursor()
    
    # K-V store for singletons (dashboard stats, etc.)
    c.execute('''CREATE TABLE IF NOT EXISTS kv_store
                 (key TEXT PRIMARY KEY, value TEXT)''')

    # Schema metadata and migration tracking.
    c.execute('''CREATE TABLE IF NOT EXISTS schema_meta
                 (key TEXT PRIMARY KEY,
                  value TEXT NOT NULL,
                  updated_at DATETIME DEFAULT CURRENT_TIMESTAMP)''')
                 
    # Analysis Results (keyed by dataset name usually, or just a log)
    c.execute('''CREATE TABLE IF NOT EXISTS analysis_results
                 (id INTEGER PRIMARY KEY AUTOINCREMENT, 
                  dataset_name TEXT, 
                  result TEXT, 
                  created_at DATETIME DEFAULT CURRENT_TIMESTAMP)''')

    # Scrape Results
    c.execute('''CREATE TABLE IF NOT EXISTS scrape_results
                 (id INTEGER PRIMARY KEY AUTOINCREMENT, 
                  case_id TEXT,
                  host_key TEXT,
                  scrape_timestamp TEXT,
                  risk_score INTEGER DEFAULT 0,
                  risk_level TEXT DEFAULT 'low',
                  findings_count INTEGER DEFAULT 0,
                  result TEXT, 
                  created_at DATETIME DEFAULT CURRENT_TIMESTAMP)''')
                  
    # Chain of Custody
    c.execute('''CREATE TABLE IF NOT EXISTS chain_of_custody
                 (id INTEGER PRIMARY KEY AUTOINCREMENT, 
                  timestamp TEXT, 
                  description TEXT, 
                  user TEXT, 
                  hash TEXT,
                  metadata TEXT)''')

    # Optional real-time event stream (Vector.dev -> backend ingest)
    c.execute('''CREATE TABLE IF NOT EXISTS vector_events
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  event TEXT NOT NULL,
                  event_timestamp TEXT,
                  source TEXT,
                  level TEXT,
                  computer TEXT,
                  created_at DATETIME DEFAULT CURRENT_TIMESTAMP)''')
    c.execute("CREATE INDEX IF NOT EXISTS idx_vector_events_created_at ON vector_events(created_at DESC)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_vector_events_timestamp ON vector_events(event_timestamp DESC)")

    # Per-host baseline profile for suppressing noisy alerts and detecting anomalies.
    c.execute('''CREATE TABLE IF NOT EXISTS host_baselines
                 (host_key TEXT PRIMARY KEY,
                  baseline TEXT NOT NULL,
                  updated_at DATETIME DEFAULT CURRENT_TIMESTAMP)''')

    # Scraper operational logs for user/audit/AI reference.
    c.execute('''CREATE TABLE IF NOT EXISTS scraper_logs
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  scrape_case_id TEXT,
                  host_key TEXT,
                  ts TEXT,
                  module TEXT,
                  level TEXT,
                  message TEXT,
                  evidence_ref TEXT,
                  metadata TEXT,
                  created_at DATETIME DEFAULT CURRENT_TIMESTAMP)''')
    c.execute("CREATE INDEX IF NOT EXISTS idx_scraper_logs_case ON scraper_logs(scrape_case_id)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_scraper_logs_host ON scraper_logs(host_key)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_scraper_logs_created_at ON scraper_logs(created_at DESC)")

    # Aggregated feature snapshots from each scrape for future model tuning/analysis.
    c.execute('''CREATE TABLE IF NOT EXISTS scrape_feature_snapshots
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  scrape_case_id TEXT,
                  host_key TEXT,
                  feature_vector TEXT,
                  created_at DATETIME DEFAULT CURRENT_TIMESTAMP)''')
    c.execute("CREATE INDEX IF NOT EXISTS idx_scrape_feature_host ON scrape_feature_snapshots(host_key)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_scrape_feature_created_at ON scrape_feature_snapshots(created_at DESC)")

    # Signature vector store: dense embeddings + metadata for similarity search.
    c.execute('''CREATE TABLE IF NOT EXISTS signature_vectors
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  signature_id TEXT UNIQUE,
                  signature_type TEXT,
                  title TEXT,
                  description TEXT,
                  severity TEXT,
                  tags TEXT,
                  source TEXT,
                  payload TEXT,
                  embedding TEXT,
                  embedding_dim INTEGER DEFAULT 0,
                  embedding_norm REAL DEFAULT 0,
                  updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                  created_at DATETIME DEFAULT CURRENT_TIMESTAMP)''')
    c.execute("CREATE INDEX IF NOT EXISTS idx_signature_vectors_type ON signature_vectors(signature_type)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_signature_vectors_updated ON signature_vectors(updated_at DESC)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_signature_vectors_type_updated ON signature_vectors(signature_type, updated_at DESC)")

    # Historical signature matches from scrapes for audit and AI reference.
    c.execute('''CREATE TABLE IF NOT EXISTS signature_matches
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  scrape_case_id TEXT,
                  host_key TEXT,
                  signature_id TEXT,
                  signature_title TEXT,
                  score REAL,
                  severity TEXT,
                  artifact_type TEXT,
                  evidence_ref TEXT,
                  evidence TEXT,
                  metadata TEXT,
                  created_at DATETIME DEFAULT CURRENT_TIMESTAMP)''')
    c.execute("CREATE INDEX IF NOT EXISTS idx_signature_matches_case ON signature_matches(scrape_case_id)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_signature_matches_host ON signature_matches(host_key)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_signature_matches_created ON signature_matches(created_at DESC)")

    # VirusTotal IOC cache for rate-limited enrichment.
    c.execute('''CREATE TABLE IF NOT EXISTS virustotal_cache
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  ioc_type TEXT NOT NULL,
                  ioc_value TEXT NOT NULL,
                  summary TEXT,
                  result TEXT,
                  malicious_count INTEGER DEFAULT 0,
                  suspicious_count INTEGER DEFAULT 0,
                  harmless_count INTEGER DEFAULT 0,
                  undetected_count INTEGER DEFAULT 0,
                  severity TEXT,
                  source TEXT DEFAULT 'virustotal',
                  looked_up_at TEXT,
                  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                  updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                  UNIQUE(ioc_type, ioc_value))''')
    c.execute("CREATE INDEX IF NOT EXISTS idx_vt_cache_type_value ON virustotal_cache(ioc_type, ioc_value)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_vt_cache_updated_at ON virustotal_cache(updated_at DESC)")

    _run_migrations(c)

    conn.commit()
    conn.close()

def save_state_key(key: str, value: Any):
    """Save a JSON-serializable object to the KV store."""
    conn = _connect()
    c = conn.cursor()
    c.execute("INSERT OR REPLACE INTO kv_store (key, value) VALUES (?, ?)", 
              (key, json.dumps(value)))
    conn.commit()
    conn.close()

def load_state_key(key: str, default: Any = None):
    """Load a JSON-serializable object from the KV store."""
    conn = _connect()
    c = conn.cursor()
    c.execute("SELECT value FROM kv_store WHERE key=?", (key,))
    row = c.fetchone()
    conn.close()
    if row:
        try:
            return json.loads(row[0])
        except:
            return default
    return default

def add_chain_of_custody_entry(entry: Dict):
    """Add an entry to the chain of custody log."""
    conn = _connect()
    c = conn.cursor()
    c.execute('''INSERT INTO chain_of_custody 
                 (timestamp, description, user, hash, metadata) 
                 VALUES (?, ?, ?, ?, ?)''',
              (entry.get('timestamp', datetime.now().isoformat()),
               entry.get('description', ''),
               entry.get('user', 'System'),
               entry.get('hash', ''),
               json.dumps(entry.get('metadata', {}))))
    conn.commit()
    conn.close()

def get_chain_of_custody() -> List[Dict]:
    """Retrieve full chain of custody log."""
    conn = _connect()
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    c.execute("SELECT * FROM chain_of_custody ORDER BY id DESC")
    rows = c.fetchall()
    conn.close()
    
    result = []
    for row in rows:
        item = dict(row)
        if item['metadata']:
            try:
                item['metadata'] = json.loads(item['metadata'])
            except:
                item['metadata'] = {}
        result.append(item)
    return result

def save_analysis(dataset_name: str, result: Dict):
    """Save analysis result."""
    conn = _connect()
    c = conn.cursor()
    # We might want to upsert or just append history. 
    # For now, let's keep a history but also allow easy retrieval of latest by name.
    c.execute("INSERT INTO analysis_results (dataset_name, result) VALUES (?, ?)",
              (dataset_name, json.dumps(result)))
    conn.commit()
    conn.close()
    
    # Also update 'latest_analysis' in KV for quick access
    save_state_key("latest_analysis", result)

def get_latest_analysis(dataset_name: Optional[str] = None):
    """Get latest analysis, optionally filtering by dataset name."""
    conn = _connect()
    c = conn.cursor()
    if dataset_name:
        c.execute("SELECT result FROM analysis_results WHERE dataset_name = ? ORDER BY id DESC LIMIT 1", (dataset_name,))
    else:
        c.execute("SELECT result FROM analysis_results ORDER BY id DESC LIMIT 1")
    row = c.fetchone()
    conn.close()
    if row:
        return json.loads(row[0])
    return None

def _parse_scrape_row(row: sqlite3.Row) -> Dict[str, Any]:
    raw = row["result"]
    try:
        parsed = json.loads(raw) if raw else {}
    except Exception:
        parsed = {}
    if not isinstance(parsed, dict):
        parsed = {}

    parsed_case_id = str(parsed.get("case_id") or "").strip()
    parsed_host_key = str(parsed.get("host_key") or "").strip()
    parsed_ts = str(parsed.get("timestamp") or "").strip()
    analysis = parsed.get("analysis") if isinstance(parsed.get("analysis"), dict) else {}

    if not parsed_case_id and row["case_id"]:
        parsed["case_id"] = str(row["case_id"])
    if not parsed_host_key and row["host_key"]:
        parsed["host_key"] = str(row["host_key"])
    if not parsed_ts:
        parsed["timestamp"] = str(row["scrape_timestamp"] or row["created_at"])

    if isinstance(analysis, dict):
        if analysis.get("score") is None and analysis.get("risk_score") is None and row["risk_score"] is not None:
            analysis["risk_score"] = int(row["risk_score"] or 0)
        if not analysis.get("level") and not analysis.get("risk_level") and row["risk_level"]:
            analysis["risk_level"] = str(row["risk_level"])
        if analysis.get("findings_count") is None and row["findings_count"] is not None:
            analysis["findings_count"] = int(row["findings_count"] or 0)
        parsed["analysis"] = analysis

    parsed["_scrape_id"] = row["id"]
    parsed["_created_at"] = row["created_at"]
    return parsed


def save_scrape(result: Dict):
    """Save scrape result."""
    payload = result if isinstance(result, dict) else {}
    case_id, host_key, scrape_timestamp, risk_score, risk_level, findings_count = _derive_scrape_index_fields(payload)
    conn = _connect()
    c = conn.cursor()
    c.execute(
        """INSERT INTO scrape_results
           (case_id, host_key, scrape_timestamp, risk_score, risk_level, findings_count, result)
           VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (
            case_id,
            host_key,
            scrape_timestamp,
            int(risk_score),
            risk_level,
            int(findings_count),
            json.dumps(payload),
        ),
    )
    conn.commit()
    conn.close()
    save_state_key("last_scrape_results", payload)


def get_scrape_history(limit: int = 200, days: Optional[int] = None) -> List[Dict]:
    """Return historical scrape results from newest to oldest."""
    conn = _connect()
    conn.row_factory = sqlite3.Row
    c = conn.cursor()

    query = (
        "SELECT id, case_id, host_key, scrape_timestamp, risk_score, risk_level, findings_count, "
        "result, created_at FROM scrape_results"
    )
    params: List[Any] = []

    if days is not None and int(days) > 0:
        query += " WHERE created_at >= datetime('now', ?)"
        params.append(f"-{int(days)} days")

    query += " ORDER BY id DESC"

    if limit is not None and int(limit) > 0:
        query += " LIMIT ?"
        params.append(int(limit))

    c.execute(query, params)
    rows = c.fetchall()
    conn.close()

    return [_parse_scrape_row(row) for row in rows]


def get_latest_scrape(case_id: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Return latest stored scrape, optionally filtered by case_id."""
    wanted_case = str(case_id or "").strip()
    conn = _connect()
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    params: List[Any] = []
    query = (
        "SELECT id, case_id, host_key, scrape_timestamp, risk_score, risk_level, findings_count, "
        "result, created_at FROM scrape_results"
    )
    if wanted_case:
        query += " WHERE case_id = ?"
        params.append(wanted_case)
    query += " ORDER BY id DESC LIMIT 1"
    c.execute(query, params)
    row = c.fetchone()
    conn.close()
    if not row:
        return None
    return _parse_scrape_row(row)


def save_vector_events(events: List[Dict[str, Any]]) -> int:
    """Persist normalized Vector-ingested events."""
    payload_rows: List[Any] = []
    for evt in events or []:
        if not isinstance(evt, dict):
            continue
        payload_rows.append((
            json.dumps(evt),
            str(evt.get("timestamp") or ""),
            str(evt.get("source") or ""),
            str(evt.get("level") or ""),
            str(evt.get("computer") or ""),
        ))

    if not payload_rows:
        return 0

    conn = _connect()
    c = conn.cursor()
    c.executemany(
        """INSERT INTO vector_events (event, event_timestamp, source, level, computer)
           VALUES (?, ?, ?, ?, ?)""",
        payload_rows,
    )
    conn.commit()
    inserted = c.rowcount if c.rowcount is not None else len(payload_rows)
    conn.close()
    return max(0, inserted)


def get_vector_events(limit: int = 5000, days: Optional[int] = None) -> List[Dict[str, Any]]:
    """Return normalized Vector events from newest to oldest."""
    capped_limit = max(1, min(20000, int(limit or 5000)))
    conn = _connect()
    conn.row_factory = sqlite3.Row
    c = conn.cursor()

    query = "SELECT id, event, event_timestamp, source, level, computer, created_at FROM vector_events"
    params: List[Any] = []
    if days is not None and int(days) > 0:
        query += " WHERE created_at >= datetime('now', ?)"
        params.append(f"-{int(days)} days")
    query += " ORDER BY id DESC LIMIT ?"
    params.append(capped_limit)

    c.execute(query, params)
    rows = c.fetchall()
    conn.close()

    events: List[Dict[str, Any]] = []
    for row in rows:
        raw = row["event"]
        try:
            evt = json.loads(raw) if raw else {}
        except Exception:
            evt = {}
        if not isinstance(evt, dict):
            evt = {}
        if not evt.get("timestamp"):
            evt["timestamp"] = row["event_timestamp"] or row["created_at"]
        if not evt.get("source"):
            evt["source"] = row["source"] or ""
        if not evt.get("level"):
            evt["level"] = row["level"] or "Information"
        if not evt.get("computer"):
            evt["computer"] = row["computer"] or ""
        evt["_vector_event_id"] = row["id"]
        evt["_ingested_at"] = row["created_at"]
        events.append(evt)

    return events


def get_vector_event_stats() -> Dict[str, Any]:
    """Quick stats for Vector ingest status endpoint."""
    conn = _connect()
    c = conn.cursor()
    c.execute(
        """SELECT COUNT(*), MAX(created_at), MAX(event_timestamp)
           FROM vector_events"""
    )
    row = c.fetchone()
    conn.close()
    total = int(row[0] or 0) if row else 0
    latest_ingested_at = row[1] if row else None
    latest_event_ts = row[2] if row else None
    return {
        "total_events": total,
        "latest_ingested_at": latest_ingested_at,
        "latest_event_timestamp": latest_event_ts,
    }


def load_host_baseline(host_key: str) -> Dict[str, Any]:
    """Load per-host baseline profile."""
    key = str(host_key or "").strip()
    if not key:
        return {}
    conn = _connect()
    c = conn.cursor()
    c.execute("SELECT baseline FROM host_baselines WHERE host_key = ?", (key,))
    row = c.fetchone()
    conn.close()
    if not row:
        return {}
    try:
        baseline = json.loads(row[0]) if row[0] else {}
    except Exception:
        baseline = {}
    return baseline if isinstance(baseline, dict) else {}


def save_host_baseline(host_key: str, baseline: Dict[str, Any]) -> None:
    """Persist per-host baseline profile."""
    key = str(host_key or "").strip()
    if not key:
        return
    payload = baseline if isinstance(baseline, dict) else {}
    conn = _connect()
    c = conn.cursor()
    c.execute(
        """INSERT OR REPLACE INTO host_baselines (host_key, baseline, updated_at)
           VALUES (?, ?, CURRENT_TIMESTAMP)""",
        (key, json.dumps(payload)),
    )
    conn.commit()
    conn.close()


def add_scraper_logs(scrape_case_id: str, host_key: str, logs: List[Dict[str, Any]]) -> int:
    """Persist structured scraper logs."""
    if not isinstance(logs, list) or not logs:
        return 0
    case_id = str(scrape_case_id or "")
    host = str(host_key or "")
    rows: List[Any] = []
    for item in logs:
        if not isinstance(item, dict):
            continue
        rows.append(
            (
                case_id,
                host,
                str(item.get("timestamp") or datetime.utcnow().isoformat()),
                str(item.get("module") or "scraper"),
                str(item.get("level") or "info").lower(),
                str(item.get("message") or ""),
                str(item.get("evidence_ref") or ""),
                json.dumps(item.get("metadata") or {}),
            )
        )
    if not rows:
        return 0
    conn = _connect()
    c = conn.cursor()
    c.executemany(
        """INSERT INTO scraper_logs
           (scrape_case_id, host_key, ts, module, level, message, evidence_ref, metadata)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        rows,
    )
    conn.commit()
    inserted = c.rowcount if c.rowcount is not None else len(rows)
    conn.close()
    return max(0, inserted)


def get_scraper_logs(limit: int = 500, case_id: Optional[str] = None, host_key: Optional[str] = None) -> List[Dict[str, Any]]:
    """Query structured scraper logs."""
    capped_limit = max(1, min(5000, int(limit or 500)))
    conn = _connect()
    conn.row_factory = sqlite3.Row
    c = conn.cursor()

    clauses: List[str] = []
    params: List[Any] = []
    if case_id:
        clauses.append("scrape_case_id = ?")
        params.append(str(case_id))
    if host_key:
        clauses.append("host_key = ?")
        params.append(str(host_key))

    query = "SELECT * FROM scraper_logs"
    if clauses:
        query += " WHERE " + " AND ".join(clauses)
    query += " ORDER BY id DESC LIMIT ?"
    params.append(capped_limit)

    c.execute(query, params)
    rows = c.fetchall()
    conn.close()

    logs: List[Dict[str, Any]] = []
    for row in rows:
        item = dict(row)
        try:
            item["metadata"] = json.loads(item.get("metadata") or "{}")
        except Exception:
            item["metadata"] = {}
        logs.append(item)
    return logs


def save_scrape_feature_snapshot(scrape_case_id: str, host_key: str, feature_vector: Dict[str, Any]) -> None:
    """Persist aggregated scrape feature vector."""
    if not isinstance(feature_vector, dict):
        return
    conn = _connect()
    c = conn.cursor()
    c.execute(
        """INSERT INTO scrape_feature_snapshots (scrape_case_id, host_key, feature_vector)
           VALUES (?, ?, ?)""",
        (str(scrape_case_id or ""), str(host_key or ""), json.dumps(feature_vector)),
    )
    conn.commit()
    conn.close()


def get_recent_feature_snapshots(limit: int = 200, host_key: Optional[str] = None) -> List[Dict[str, Any]]:
    """Return recent scrape feature snapshots."""
    capped_limit = max(1, min(5000, int(limit or 200)))
    conn = _connect()
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    params: List[Any] = []
    query = "SELECT * FROM scrape_feature_snapshots"
    if host_key:
        query += " WHERE host_key = ?"
        params.append(str(host_key))
    query += " ORDER BY id DESC LIMIT ?"
    params.append(capped_limit)
    c.execute(query, params)
    rows = c.fetchall()
    conn.close()

    snapshots: List[Dict[str, Any]] = []
    for row in rows:
        item = dict(row)
        try:
            item["feature_vector"] = json.loads(item.get("feature_vector") or "{}")
        except Exception:
            item["feature_vector"] = {}
        snapshots.append(item)
    return snapshots


def upsert_signature_vectors(rows: List[Dict[str, Any]]) -> int:
    """Insert or update signature vectors."""
    if not isinstance(rows, list) or not rows:
        return 0

    payload_rows: List[Any] = []
    for item in rows:
        if not isinstance(item, dict):
            continue
        signature_id = str(item.get("signature_id") or "").strip()
        if not signature_id:
            continue
        embedding, embedding_dim, embedding_norm = _normalize_embedding(item.get("embedding") or [])
        payload_rows.append(
            (
                signature_id,
                str(item.get("signature_type") or ""),
                str(item.get("title") or ""),
                str(item.get("description") or ""),
                str(item.get("severity") or "medium").lower(),
                json.dumps(item.get("tags") or []),
                str(item.get("source") or "default"),
                json.dumps(item.get("payload") or {}),
                json.dumps(embedding),
                int(embedding_dim),
                float(embedding_norm),
            )
        )

    if not payload_rows:
        return 0

    conn = _connect()
    c = conn.cursor()
    c.executemany(
        """INSERT INTO signature_vectors
           (signature_id, signature_type, title, description, severity, tags, source, payload, embedding, embedding_dim, embedding_norm, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
           ON CONFLICT(signature_id) DO UPDATE SET
             signature_type=excluded.signature_type,
             title=excluded.title,
             description=excluded.description,
             severity=excluded.severity,
             tags=excluded.tags,
             source=excluded.source,
             payload=excluded.payload,
             embedding=excluded.embedding,
             embedding_dim=excluded.embedding_dim,
             embedding_norm=excluded.embedding_norm,
             updated_at=CURRENT_TIMESTAMP""",
        payload_rows,
    )
    conn.commit()
    changed = c.rowcount if c.rowcount is not None else len(payload_rows)
    conn.close()
    return max(0, changed)


def get_signature_vector_collection_stats(
    signature_type: Optional[str] = None,
    include_global: bool = True,
) -> Dict[str, Any]:
    """Get count + latest update metadata to drive vector-search cache keys."""
    required_type = str(signature_type or "").strip().lower()
    include_global_rows = bool(include_global)

    conn = _connect()
    c = conn.cursor()
    params: List[Any] = []
    clauses: List[str] = []

    if required_type:
        if include_global_rows:
            clauses.append("(signature_type = ? OR signature_type = 'global')")
            params.append(required_type)
        else:
            clauses.append("signature_type = ?")
            params.append(required_type)
    elif not include_global_rows:
        clauses.append("signature_type != 'global'")

    query = "SELECT COUNT(*), MAX(updated_at) FROM signature_vectors"
    if clauses:
        query += " WHERE " + " AND ".join(clauses)

    c.execute(query, params)
    row = c.fetchone()
    conn.close()
    count = int(row[0] or 0) if row else 0
    updated_at = str(row[1] or "") if row else ""
    return {
        "count": count,
        "updated_at": updated_at,
        "cache_key": f"{required_type}|{1 if include_global_rows else 0}|{count}|{updated_at}",
    }


def get_signature_vectors_for_search(
    limit: int = 20000,
    signature_type: Optional[str] = None,
    include_global: bool = True,
) -> List[Dict[str, Any]]:
    """Fetch signature vectors optimized for runtime search."""
    capped_limit = max(1, min(20000, int(limit or 20000)))
    required_type = str(signature_type or "").strip().lower()
    include_global_rows = bool(include_global)

    conn = _connect()
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    params: List[Any] = []
    clauses: List[str] = []

    if required_type:
        if include_global_rows:
            clauses.append("(signature_type = ? OR signature_type = 'global')")
            params.append(required_type)
        else:
            clauses.append("signature_type = ?")
            params.append(required_type)
    elif not include_global_rows:
        clauses.append("signature_type != 'global'")

    query = (
        "SELECT signature_id, signature_type, title, description, severity, tags, source, "
        "payload, embedding, embedding_dim, embedding_norm, updated_at FROM signature_vectors"
    )
    if clauses:
        query += " WHERE " + " AND ".join(clauses)
    query += " ORDER BY updated_at DESC LIMIT ?"
    params.append(capped_limit)

    c.execute(query, params)
    rows = c.fetchall()
    conn.close()

    out: List[Dict[str, Any]] = []
    for row in rows:
        item = dict(row)
        try:
            item["tags"] = json.loads(item.get("tags") or "[]")
        except Exception:
            item["tags"] = []
        try:
            item["payload"] = json.loads(item.get("payload") or "{}")
        except Exception:
            item["payload"] = {}
        try:
            item["embedding"] = json.loads(item.get("embedding") or "[]")
        except Exception:
            item["embedding"] = []
        item["embedding_dim"] = _safe_int(item.get("embedding_dim"), len(item.get("embedding") or []))
        try:
            item["embedding_norm"] = float(item.get("embedding_norm") or 0.0)
        except Exception:
            item["embedding_norm"] = 0.0
        out.append(item)
    return out


def get_signature_vectors(limit: int = 5000, signature_type: Optional[str] = None) -> List[Dict[str, Any]]:
    """Fetch signature vectors with metadata."""
    return get_signature_vectors_for_search(
        limit=max(1, min(20000, int(limit or 5000))),
        signature_type=signature_type,
        include_global=False if signature_type else True,
    )


def save_signature_matches(scrape_case_id: str, host_key: str, matches: List[Dict[str, Any]]) -> int:
    """Persist signature matches detected during scrape."""
    if not isinstance(matches, list) or not matches:
        return 0
    rows: List[Any] = []
    for item in matches:
        if not isinstance(item, dict):
            continue
        rows.append(
            (
                str(scrape_case_id or ""),
                str(host_key or ""),
                str(item.get("signature_id") or ""),
                str(item.get("signature_title") or item.get("title") or ""),
                float(item.get("score") or 0.0),
                str(item.get("severity") or "medium").lower(),
                str(item.get("artifact_type") or ""),
                str(item.get("evidence_ref") or ""),
                json.dumps(item.get("evidence") or {}),
                json.dumps(item.get("metadata") or {}),
            )
        )
    if not rows:
        return 0

    conn = _connect()
    c = conn.cursor()
    c.executemany(
        """INSERT INTO signature_matches
           (scrape_case_id, host_key, signature_id, signature_title, score, severity, artifact_type, evidence_ref, evidence, metadata)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        rows,
    )
    conn.commit()
    inserted = c.rowcount if c.rowcount is not None else len(rows)
    conn.close()
    return max(0, inserted)


def get_signature_matches(
    limit: int = 500,
    case_id: Optional[str] = None,
    host_key: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Retrieve historical signature matches."""
    capped_limit = max(1, min(5000, int(limit or 500)))
    conn = _connect()
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    params: List[Any] = []
    clauses: List[str] = []
    if case_id:
        clauses.append("scrape_case_id = ?")
        params.append(str(case_id))
    if host_key:
        clauses.append("host_key = ?")
        params.append(str(host_key))
    query = "SELECT * FROM signature_matches"
    if clauses:
        query += " WHERE " + " AND ".join(clauses)
    query += " ORDER BY id DESC LIMIT ?"
    params.append(capped_limit)
    c.execute(query, params)
    rows = c.fetchall()
    conn.close()

    out: List[Dict[str, Any]] = []
    for row in rows:
        item = dict(row)
        try:
            item["evidence"] = json.loads(item.get("evidence") or "{}")
        except Exception:
            item["evidence"] = {}
        try:
            item["metadata"] = json.loads(item.get("metadata") or "{}")
        except Exception:
            item["metadata"] = {}
        out.append(item)
    return out


def get_virustotal_cache(ioc_type: str, ioc_value: str, max_age_hours: int = 24) -> Optional[Dict[str, Any]]:
    """Fetch cached VirusTotal lookup result if still fresh."""
    ioc_t = str(ioc_type or "").strip().lower()
    ioc_v = str(ioc_value or "").strip()
    if not ioc_t or not ioc_v:
        return None
    age = max(1, min(720, int(max_age_hours or 24)))

    conn = _connect()
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    c.execute(
        """SELECT * FROM virustotal_cache
           WHERE ioc_type = ? AND ioc_value = ?
             AND updated_at >= datetime('now', ?)
           ORDER BY id DESC LIMIT 1""",
        (ioc_t, ioc_v, f"-{age} hours"),
    )
    row = c.fetchone()
    conn.close()
    if not row:
        return None

    item = dict(row)
    try:
        item["result"] = json.loads(item.get("result") or "{}")
    except Exception:
        item["result"] = {}
    return item


def upsert_virustotal_cache(entry: Dict[str, Any]) -> None:
    """Insert/update VirusTotal cache entry."""
    if not isinstance(entry, dict):
        return
    ioc_t = str(entry.get("ioc_type") or "").strip().lower()
    ioc_v = str(entry.get("ioc_value") or "").strip()
    if not ioc_t or not ioc_v:
        return

    conn = _connect()
    c = conn.cursor()
    c.execute(
        """INSERT INTO virustotal_cache
           (ioc_type, ioc_value, summary, result, malicious_count, suspicious_count, harmless_count, undetected_count, severity, source, looked_up_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
           ON CONFLICT(ioc_type, ioc_value) DO UPDATE SET
             summary=excluded.summary,
             result=excluded.result,
             malicious_count=excluded.malicious_count,
             suspicious_count=excluded.suspicious_count,
             harmless_count=excluded.harmless_count,
             undetected_count=excluded.undetected_count,
             severity=excluded.severity,
             source=excluded.source,
             looked_up_at=excluded.looked_up_at,
             updated_at=CURRENT_TIMESTAMP""",
        (
            ioc_t,
            ioc_v,
            str(entry.get("summary") or ""),
            json.dumps(entry.get("result") or {}),
            int(entry.get("malicious_count") or 0),
            int(entry.get("suspicious_count") or 0),
            int(entry.get("harmless_count") or 0),
            int(entry.get("undetected_count") or 0),
            str(entry.get("severity") or "low"),
            str(entry.get("source") or "virustotal"),
            str(entry.get("looked_up_at") or datetime.utcnow().isoformat()),
        ),
    )
    conn.commit()
    conn.close()


def get_virustotal_cache_stats() -> Dict[str, Any]:
    """Quick statistics for VT cache and enrichment health."""
    conn = _connect()
    c = conn.cursor()
    c.execute(
        """SELECT COUNT(*),
                  SUM(CASE WHEN malicious_count > 0 OR suspicious_count > 0 THEN 1 ELSE 0 END),
                  MAX(updated_at)
           FROM virustotal_cache"""
    )
    row = c.fetchone()
    conn.close()
    if not row:
        return {"total": 0, "flagged": 0, "latest_updated_at": None}
    return {
        "total": int(row[0] or 0),
        "flagged": int(row[1] or 0),
        "latest_updated_at": row[2],
    }
