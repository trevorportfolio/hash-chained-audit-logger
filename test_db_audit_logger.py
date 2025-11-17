# test_db_audit_logger.py
import sqlite3

from db_audit_logger import init_db, log_event, verify_chain, DB_PATH


def setup_function(_):
    # fresh DB for each test
    if DB_PATH.exists():
        DB_PATH.unlink()
    init_db()


def test_chain_ok_after_two_events():
    log_event("user:trevor", "LOGIN_SUCCESS", "console", "IAM")
    log_event("user:trevor", "ROLE_ASSIGNED", "aws-iam", "IAM")

    result = verify_chain()
    assert result["ok"] is True


def test_chain_detects_tampering():
    log_event("user:trevor", "LOGIN_SUCCESS", "console", "IAM")
    log_event("user:trevor", "ROLE_ASSIGNED", "aws-iam", "IAM")

    # Tamper with the second row
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("UPDATE events SET actor = 'evil:attacker' WHERE id = 2;")
    conn.commit()
    conn.close()

    result = verify_chain()
    assert result["ok"] is False
    assert result["broken_at"] == 2
