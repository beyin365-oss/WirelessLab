import json
from pathlib import Path
import uuid
from datetime import datetime, timezone


def create_audit_session(target, scope, authorization_confirmed):
    if not isinstance(target, str) or not target.strip():
        return {"status": "INVALID_TARGET"}

    if not isinstance(scope, str) or not scope.strip():
        return {"status": "INVALID_SCOPE"}

    if authorization_confirmed is not True:
        return {"status": "AUTHORIZATION_REQUIRED"}

    return {
        "session_id": str(uuid.uuid4()),
        "target": target.strip(),
        "scope": scope.strip(),
        "authorization_confirmed": True,
        "status": "PLANNED",
        "created_at": datetime.now(timezone.utc).isoformat()
    }


def save_audit_session(session):
    if not isinstance(session, dict):
        return {"status": "INVALID_SESSION"}

    required_fields = (
        "session_id",
        "target",
        "scope",
        "authorization_confirmed",
        "status",
        "created_at"
    )

    if not all(field in session for field in required_fields):
        return {"status": "INCOMPLETE_SESSION"}

    if session["authorization_confirmed"] is not True:
        return {"status": "AUTHORIZATION_REQUIRED"}

    session_id = session["session_id"]

    if not isinstance(session_id, str) or not session_id.strip():
        return {"status": "INVALID_SESSION_ID"}

    project_directory = Path(__file__).resolve().parent.parent
    sessions_directory = project_directory / "auditing" / "sessions"
    sessions_directory.mkdir(parents=True, exist_ok=True)

    session_path = sessions_directory / f"{session_id}.json"

    if session_path.exists():
        return {"status": "SESSION_ALREADY_EXISTS"}

    with session_path.open("x", encoding="utf-8") as file:
        json.dump(session, file, indent=4, ensure_ascii=False)

    return {
        "status": "SAVED",
        "path": str(session_path)
    }


def load_audit_session(session_id):
    if not isinstance(session_id, str) or not session_id.strip():
        return {"status": "INVALID_SESSION_ID"}

    try:
        session_id = str(uuid.UUID(session_id))
    except ValueError:
        return {"status": "INVALID_SESSION_ID"}

    project_directory = Path(__file__).resolve().parent.parent
    sessions_directory = project_directory / "auditing" / "sessions"
    session_path = sessions_directory / f"{session_id}.json"

    if not session_path.is_file():
        return {"status": "SESSION_NOT_FOUND"}

    try:
        with session_path.open("r", encoding="utf-8") as file:
            session = json.load(file)
    except (OSError, json.JSONDecodeError):
        return {"status": "SESSION_READ_ERROR"}

    if not isinstance(session, dict):
        return {"status": "INVALID_SESSION_DATA"}

    if session.get("session_id") != session_id:
        return {"status": "INVALID_SESSION_DATA"}

    return {
        "status": "LOADED",
        "session": session
    }


def list_audit_sessions():
    project_directory = Path(__file__).resolve().parent.parent
    sessions_directory = project_directory / "auditing" / "sessions"

    if not sessions_directory.exists():
        return {
            "status": "AVAILABLE",
            "count": 0,
            "sessions": []
        }

    sessions = []

    for session_file in sorted(sessions_directory.glob("*.json")):
        result = load_audit_session(session_file.stem)

        if result["status"] == "LOADED":
            sessions.append(result["session"])

    return {
        "status": "AVAILABLE",
        "count": len(sessions),
        "sessions": sessions
    }
