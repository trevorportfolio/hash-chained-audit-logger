import argparse
import hashlib
import sqlite3
from datetime import datetime
from pathlib import Path

# SQLite file next to this script
DB_PATH = Path(__file__).with_name("audit.db")


# ---------- Core DB / hash functions ----------

def init_db():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            actor TEXT NOT NULL,
            action TEXT NOT NULL,
            resource TEXT NOT NULL,
            category TEXT NOT NULL,
            prev_hash TEXT,
            hash TEXT NOT NULL
        );
        """
    )
    conn.commit()
    conn.close()


def compute_hash(prev_hash, timestamp, actor, action, resource, category):
    data = f"{prev_hash}|{timestamp}|{actor}|{action}|{resource}|{category}"
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def get_last_hash(conn):
    cur = conn.cursor()
    cur.execute("SELECT hash FROM events ORDER BY id DESC LIMIT 1;")
    row = cur.fetchone()
    if row:
        return row[0]
    return "GENESIS"


# ---------- Business logic used by CLI + API ----------

def log_event(actor: str, action: str, resource: str, category: str) -> dict:
    """
    Append a new event to the audit log and return the stored entry.
    """
    init_db()
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    prev_hash = get_last_hash(conn)
    timestamp = datetime.utcnow().isoformat() + "Z"
    h = compute_hash(prev_hash, timestamp, actor, action, resource, category)

    cur.execute(
        """
        INSERT INTO events
            (timestamp, actor, action, resource, category, prev_hash, hash)
        VALUES (?, ?, ?, ?, ?, ?, ?);
        """,
        (timestamp, actor, action, resource, category, prev_hash, h),
    )
    conn.commit()
    conn.close()

    return {
        "timestamp": timestamp,
        "actor": actor,
        "action": action,
        "resource": resource,
        "category": category,
        "prev_hash": prev_hash,
        "hash": h,
    }


def verify_chain() -> dict:
    """
    Walk the chain and verify integrity.

    Returns a dict:
      { "ok": True, "message": "..." }
    or
      {
        "ok": False,
        "broken_at": id,
        "stored_prev_hash": ...,
        "expected_prev_hash": ...,
        "stored_hash": ...,
        "expected_hash": ...
      }
    """
    init_db()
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

    if not rows:
        return {"ok": True, "message": "No events logged yet."}

    prev_hash = "GENESIS"

    for row in rows:
        (
            event_id,
            ts,
            actor,
            action,
            resource,
            category,
            stored_prev_hash,
            stored_hash,
        ) = row

        # 1) pointer must match previous block’s hash
        if stored_prev_hash != prev_hash:
            return {
                "ok": False,
                "broken_at": event_id,
                "stored_prev_hash": stored_prev_hash,
                "expected_prev_hash": prev_hash,
                "stored_hash": stored_hash,
                "expected_hash": None,
            }

        # 2) recompute hash using the real previous hash
        expected_hash = compute_hash(
            prev_hash, ts, actor, action, resource, category
        )

        if stored_hash != expected_hash:
            return {
                "ok": False,
                "broken_at": event_id,
                "stored_prev_hash": stored_prev_hash,
                "expected_prev_hash": prev_hash,
                "stored_hash": stored_hash,
                "expected_hash": expected_hash,
            }

        # move forward in the chain
        prev_hash = stored_hash

    return {"ok": True, "message": "Chain verified: all entries intact."}



# ---------- CLI wrappers (still work the same) ----------

def cmd_log(args):
    entry = log_event(args.actor, args.action, args.resource, args.category)
    print("Logged entry:")
    print(entry)


def cmd_verify(args):
    result = verify_chain()
    if result["ok"]:
        print("[OK]", result["message"])
    else:
        print(f"[FAIL] Chain broken at id {result['broken_at']}")
        print(f" stored_prev_hash={result['stored_prev_hash']}")
        print(f" expected_prev_hash={result['expected_prev_hash']}")
        print(f" stored_hash={result['stored_hash']}")
        print(f" expected_hash={result['expected_hash']}")


def main():
    parser = argparse.ArgumentParser(
        description="Hash-Chained Audit Logger (SQLite-backed)"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    log_p = subparsers.add_parser("log", help="Append a new audit event")
    log_p.add_argument("--actor", required=True, help="Who performed the action")
    log_p.add_argument("--action", required=True, help="What happened")
    log_p.add_argument("--resource", required=True, help="What was touched")
    log_p.add_argument("--category", required=True, help="Category (IAM, AI, etc.)")
    log_p.set_defaults(func=cmd_log)

    verify_p = subparsers.add_parser("verify", help="Verify hash chain integrity")
    verify_p.set_defaults(func=cmd_verify)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
