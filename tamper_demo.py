import sqlite3
from db_audit_logger import DB_PATH, log_event, verify_chain

def print_header(title: str):
    print("=" * 80)
    print(title)
    print("=" * 80)

def main():
    # 1) Start clean
    if DB_PATH.exists():
        DB_PATH.unlink()

    print_header("1. Logging two normal events")
    e1 = log_event("user:trevor", "LOGIN_SUCCESS", "web-console", "AUTH")
    e2 = log_event("user:trevor", "ROLE_ASSIGNED", "aws-iam", "IAM")
    print("Event 1:", e1)
    print("Event 2:", e2)

    print_header("2. Verifying intact chain")
    ok_result = verify_chain()
    print(ok_result)

    print_header("3. Tampering with the second row in SQLite")
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    # Change the action field for the second event to simulate an attacker edit
    cur.execute(
        "UPDATE events SET action = ? WHERE id = ?",
        ("ESCALATE_PRIVILEGES", 2),
    )
    conn.commit()
    conn.close()
    print("Tampered event id 2 -> action='ESCALATE_PRIVILEGES'")

    print_header("4. Verifying after tampering")
    bad_result = verify_chain()
    print(bad_result)

if __name__ == "__main__":
    main()
