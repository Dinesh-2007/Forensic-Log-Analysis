import os
import sqlite3
import sys

ROOT_DIR = os.path.dirname(os.path.abspath(__file__))
BACKEND_DIR = os.path.join(ROOT_DIR, "backend")
sys.path.insert(0, BACKEND_DIR)

from persistence import DB_PATH  # noqa: E402


def clear_db() -> None:
    if not os.path.exists(DB_PATH):
        print(f"Database not found at {DB_PATH}")
        return

    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    tables = ["scrape_results", "analysis_results", "chain_of_custody", "kv_store"]
    for table in tables:
        try:
            cursor.execute(f"DELETE FROM {table}")
            print(f"Cleared table: {table}")
        except sqlite3.OperationalError as exc:
            print(f"Skipped {table}: {exc}")

    conn.commit()
    conn.close()
    print(f"Database cleared successfully: {DB_PATH}")


if __name__ == "__main__":
    clear_db()
