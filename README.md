# Hash-Chained Audit Logger  
### Tamper-Evident Logging for IAM & AI-Integrated Systems  
**Python · FastAPI · SQLite · SHA-256**

---

## Overview

This project implements a cryptographically chained audit log, similar to the mechanisms used in cloud IAM platforms and AI-integrated security systems.

Each audit event is stored with:

- a timestamp  
- normalized event fields  
- a SHA-256 hash  
- a `prev_hash` pointer to the previous event  

If any entry is modified, removed, or reordered, the chain breaks and the verifier flags the tampering.

---

## Core Features

**Hash-Chained Audit Trail**
```
SHA256(prev_hash | timestamp | actor | action | resource | category)
```
Ensures tamper-evidence across the entire log.

**SQLite-Backed Storage**
- Portable, lightweight database (`audit.db`)
- Shared between CLI, API, and tests

**FastAPI Service**
- `POST /log` — append an event  
- `GET /verify` — validate chain integrity  
- Swagger UI available at `/docs`

**Command-Line Tools**
```bash
python db_audit_logger.py log --actor ... --action ... --resource ... --category ...
python db_audit_logger.py verify
```

**Tests**

Covers:
- deterministic hashing  
- sensitivity to changed fields  
- chain verification  
- detection of DB-level tampering

**Tamper Demo**

`tamper_demo.py` demonstrates:
- valid event logging  
- intact chain  
- attacker modification  
- failed verification with index of broken row  

---

## Why This Matters

Audit logs provide the ground truth for:

- privilege changes  
- access decisions  
- model/dataset usage  
- IAM role actions  

If attackers can alter these logs, incident response becomes blind.

Hash-chaining ensures that **any modification to history is immediately detectable**.

---

## Architecture
```
hash-chained-audit-logger/
├── db_audit_logger.py        # Core hashing + chain verification + SQLite logic
├── api_server.py             # FastAPI layer providing /log and /verify
├── tamper_demo.py            # Demonstrates real tampering detection
├── dump_events.py            # Utility to inspect database rows
├── test_audit_logger.py      # Hash-based unit tests
├── test_db_audit_logger.py   # Integration tests for the chain
├── requirements.txt
└── README.md
```

---

## Quick Start

### Installation
```bash
git clone https://github.com/trevorportfolio/hash-chained-audit-logger.git
cd hash-chained-audit-logger
pip install -r requirements.txt
```

### CLI Usage

**Log an Event**
```bash
python db_audit_logger.py log \
  --actor user:john \
  --action LOGIN_SUCCESS \
  --resource console \
  --category AUTH
```

**Verify Integrity**
```bash
python db_audit_logger.py verify
```

### Running the API
```bash
uvicorn api_server:app --reload
```

Open Swagger UI: **http://127.0.0.1:8000/docs**

### Tamper Demonstration
```bash
python tamper_demo.py
```

Shows:
- chain intact
- database row manually altered
- chain verification failing with detailed mismatch info

---

## Threat Model

**What This Defends Against:**
- Post-facto log editing by users without database access
- Silent field modifications in audit records (actor, action, resource changes)
- Log reordering or insertion of forged events
- Covering tracks after privilege escalation

**What This Does NOT Defend Against:**
- Database administrator with full access rewriting entire history and recomputing all hashes
- Deletion of tail events without external checkpointing or anchoring
- Attacks on the logging infrastructure itself (e.g., preventing logs from being written)
- Replay attacks using valid but old authentication tokens

**Assumptions:**
- Attacker cannot modify the hash computation code itself
- Attacker does not have the private key (future HMAC implementation)
- External monitoring can detect if the verification service stops running

---

## Tech Stack

- Python 3.x
- FastAPI
- SQLite
- Pytest
- Uvicorn
- SHA-256 hashing

---

## Future Improvements

- HMAC-based hashing with key management (KMS integration)
- External hash checkpointing to write-once storage (S3, blockchain anchoring)
- API authentication (JWT or API keys)
- Merkle tree snapshots for efficient verification
- JSONL export with signature verification
- Dashboard view for event history and forensic analysis
- Integration with cloud logging pipelines (CloudTrail, Stackdriver)

---

## Use Cases

This project demonstrates:
- Secure-by-design logging architecture
- Cryptographic integrity controls for audit trails
- Backend/API engineering for security systems
- Defensive security thinking and threat modeling

Suitable for roles in:
- IAM Engineering
- Cloud Security
- AI Security & Governance
- Security Operations & Incident Response

---

## License

MIT License - See LICENSE file for details