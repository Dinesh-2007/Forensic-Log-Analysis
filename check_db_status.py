import json
import os
import sqlite3
import sys

ROOT_DIR = os.path.dirname(os.path.abspath(__file__))
BACKEND_DIR = os.path.join(ROOT_DIR, "backend")
sys.path.insert(0, BACKEND_DIR)

from persistence import DB_PATH  # noqa: E402


def check_db() -> None:
    if not os.path.exists(DB_PATH):
        print(f"DB not found: {DB_PATH}")
        return

    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    try:
        cursor.execute("SELECT COUNT(*) FROM scrape_results")
        scrape_count = cursor.fetchone()[0]
        print(f"Database: {DB_PATH}")
        print(f"Total Scrapes: {scrape_count}")

        if scrape_count > 0:
            cursor.execute("SELECT id, created_at, result FROM scrape_results ORDER BY id DESC LIMIT 1")
            row = cursor.fetchone()
            print(f"Latest Scrape ID: {row[0]}")
            print(f"Created At: {row[1]}")
            payload = json.loads(row[2] or "{}")
            artifacts = payload.get("artifacts", {})
            print(f"Artifact Groups: {sorted(artifacts.keys())}")
            print(f"Processes(root): {len((artifacts.get('processes') or {}).get('root_processes') or [])}")
            print(f"Network(connections): {len((artifacts.get('network') or {}).get('connections') or [])}")
            print(f"Events(critical): {len((artifacts.get('event_logs') or {}).get('critical_events') or [])}")
    except Exception as exc:
        print(f"Error querying DB: {exc}")
    finally:
        conn.close()


if __name__ == "__main__":
    check_db()
