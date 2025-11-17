from typing import Optional

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from db_audit_logger import init_db, log_event, verify_chain


app = FastAPI(
    title="Hash-Chained Audit Logger API",
    description="Tiny IAM-style audit logger with hash chaining and SQLite backend.",
)


# --------- Request / response models ---------


class LogEvent(BaseModel):
    actor: str
    action: str
    resource: str
    category: str


class LoggedEntry(BaseModel):
    timestamp: str
    actor: str
    action: str
    resource: str
    category: str
    prev_hash: str
    hash: str


class LogResponse(BaseModel):
    status: str
    entry: LoggedEntry


class VerifyResult(BaseModel):
    ok: bool
    message: str
    broken_at: Optional[int] = None
    stored_prev_hash: Optional[str] = None
    expected_prev_hash: Optional[str] = None
    stored_hash: Optional[str] = None
    expected_hash: Optional[str] = None


# --------- Lifecycle ---------


@app.on_event("startup")
def startup() -> None:
    """
    Ensure the SQLite database and events table exist
    before handling any requests.
    """
    init_db()


# --------- Routes ---------


@app.post("/log", response_model=LogResponse, tags=["audit"])
def log(event: LogEvent) -> LogResponse:
    """
    Append a new audit event to the hash-chained log.

    Returns the stored entry, including the computed hash and prev_hash.
    """
    entry_dict = log_event(
        actor=event.actor,
        action=event.action,
        resource=event.resource,
        category=event.category,
    )

    # FastAPI will coerce this dict into the LogResponse / LoggedEntry models
    return LogResponse(status="ok", entry=LoggedEntry(**entry_dict))


@app.get("/verify", response_model=VerifyResult, tags=["audit"])
def verify() -> VerifyResult:
    """
    Verify the hash chain integrity.

    Returns an object describing whether the chain is intact.
    If tampering is detected, responds with HTTP 409.
    """
    result = verify_chain()

    if not result["ok"]:
        # 409 Conflict is appropriate for integrity violations
        raise HTTPException(status_code=409, detail=result)

    # When ok=True, we still normalize into the VerifyResult schema
    return VerifyResult(**result)



# Swagger UI available at: http://127.0.0.1:8000/docs
