# test_audit_logger.py
from db_audit_logger import compute_hash

def test_hash_is_deterministic():
    """Same inputs produce same hash."""
    h1 = compute_hash("GENESIS", "t1", "actor", "ACT", "res", "IAM")
    h2 = compute_hash("GENESIS", "t1", "actor", "ACT", "res", "IAM")
    assert h1 == h2

def test_hash_changes_when_input_changes():
    """Changing any field should change the hash."""
    base = compute_hash("GENESIS", "t1", "actor", "ACT", "res", "IAM")
    changed = compute_hash("GENESIS", "t2", "actor", "ACT", "res", "IAM")
    assert base != changed
