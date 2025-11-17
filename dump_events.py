# dump_events.py
"""
Simple helper script to dump all audit events from the SQLite database.

Useful for manual inspection or quick forensics.
"""

import sqlite3
from pprint import pprint

from db_audit_logger import DB_PATH  # reuse canonical path


def main() -> None:
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute(
        """
        SELECT id, timestamp, actor, action, resource, category, prev_hash, hash
        FROM events
        ORDER BY id ASC;
        """
    )
    rows = cur.fetchall()
    conn.close()

    for row in rows:
        pprint(row)


if __name__ == "__main__":
    main()
