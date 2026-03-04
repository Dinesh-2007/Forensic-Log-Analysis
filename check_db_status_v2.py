import json
import os
import sqlite3
import sys

ROOT_DIR = os.path.dirname(os.path.abspath(__file__))
BACKEND_DIR = os.path.join(ROOT_DIR, "backend")
sys.path.insert(0, BACKEND_DIR)

from persistence import DB_PATH  # noqa: E402


def _count_table(cursor: sqlite3.Cursor, table_name: str) -> int:
    cursor.execute(f"SELECT COUNT(*) FROM {table_name}")
    return int(cursor.fetchone()[0])


def check_db() -> None:
    if not os.path.exists(DB_PATH):
        print(f"DB not found: {DB_PATH}")
        return

    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    try:
        print(f"Database: {DB_PATH}")
        for table in ["scrape_results", "analysis_results", "chain_of_custody", "kv_store"]:
            try:
                print(f"{table}: {_count_table(cursor, table)} rows")
            except sqlite3.OperationalError as exc:
                print(f"{table}: unavailable ({exc})")

        cursor.execute("SELECT id, created_at, result FROM scrape_results ORDER BY id DESC LIMIT 1")
        row = cursor.fetchone()
        if not row:
            print("No scrape rows found.")
            return

        payload = json.loads(row[2] or "{}")
        artifacts = payload.get("artifacts", {})
        analysis = payload.get("analysis", {})

        print(f"Latest scrape id: {row[0]}")
        print(f"Latest scrape created_at: {row[1]}")
        print(f"Risk score: {analysis.get('score', 0)} ({analysis.get('level', 'unknown')})")
        print(f"Findings: {len(analysis.get('findings') or [])}")
        print(f"Process roots: {len((artifacts.get('processes') or {}).get('root_processes') or [])}")
        print(f"Network connections: {len((artifacts.get('network') or {}).get('connections') or [])}")
        print(f"Event rows: {len((artifacts.get('event_logs') or {}).get('critical_events') or [])}")
        print(f"Historical artifacts: {len((artifacts.get('historical_artifacts') or {}).keys())}")
    except Exception as exc:
        print(f"Error querying DB: {exc}")
    finally:
        conn.close()


if __name__ == "__main__":
    check_db()
