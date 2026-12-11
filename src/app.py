"""
High School Management System API

A super simple FastAPI application that allows students to view and sign up
for extracurricular activities at Mergington High School.
"""

import hashlib
import hmac
import json
import os
import secrets
import time
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

app = FastAPI(title="Mergington High School API",
              description="API for viewing and signing up for extracurricular activities")

# Mount the static files directory
current_dir = Path(__file__).parent
app.mount("/static", StaticFiles(directory=os.path.join(Path(__file__).parent,
          "static")), name="static")

TEACHER_CREDENTIALS_FILE = Path(__file__).with_name("teachers.json")
PASSWORD_HASH_ITERATIONS = 310_000
SESSION_DURATION_SECONDS = 8 * 60 * 60
teacher_sessions: dict[str, tuple[str, float]] = {}


class LoginRequest(BaseModel):
    username: str
    password: str


def _load_teacher_credentials() -> dict:
    try:
        credentials = json.loads(
            TEACHER_CREDENTIALS_FILE.read_text(encoding="utf-8")
        )
    except FileNotFoundError as exc:
        raise HTTPException(
            status_code=500,
            detail="Teacher credentials are not configured",
        ) from exc
    except json.JSONDecodeError as exc:
        raise HTTPException(
            status_code=500,
            detail="Teacher credentials file is invalid",
        ) from exc

    if not isinstance(credentials, dict):
        raise HTTPException(
            status_code=500,
            detail="Teacher credentials file is invalid",
        )
    return credentials


def _is_valid_teacher(username: str, password: str) -> bool:
    teacher = _load_teacher_credentials().get(username)
    if not isinstance(teacher, dict):
        return False

    salt_value = teacher.get("salt")
    password_hash_value = teacher.get("password_hash")
    if not isinstance(salt_value, str) or not isinstance(password_hash_value, str):
        raise HTTPException(
            status_code=500,
            detail="Teacher credentials file is invalid",
        )

    try:
        salt = bytes.fromhex(salt_value)
        expected_hash = bytes.fromhex(password_hash_value)
    except ValueError as exc:
        raise HTTPException(
            status_code=500,
            detail="Teacher credentials file is invalid",
        ) from exc

    if len(salt) < 16 or len(expected_hash) != 32:
        raise HTTPException(
            status_code=500,
            detail="Teacher credentials file is invalid",
        )

    actual_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        PASSWORD_HASH_ITERATIONS,
    )
    return hmac.compare_digest(actual_hash, expected_hash)


def _get_authenticated_session(
    authorization: str | None = Header(default=None),
) -> tuple[str, str]:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=401,
            detail="Teacher sign-in required",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token = authorization.removeprefix("Bearer ").strip()
    session = teacher_sessions.get(token)
    if session is None:
        raise HTTPException(
            status_code=401,
            detail="Teacher session is invalid or expired",
            headers={"WWW-Authenticate": "Bearer"},
        )

    username, expires_at = session
    if expires_at <= time.monotonic():
        teacher_sessions.pop(token, None)
        raise HTTPException(
            status_code=401,
            detail="Teacher session is invalid or expired",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return token, username


def _require_teacher(
    session: tuple[str, str] = Depends(_get_authenticated_session),
) -> str:
    return session[1]


# In-memory activity database
activities = {
    "Chess Club": {
        "description": "Learn strategies and compete in chess tournaments",
        "schedule": "Fridays, 3:30 PM - 5:00 PM",
        "max_participants": 12,
        "participants": ["michael@mergington.edu", "daniel@mergington.edu"]
    },
    "Programming Class": {
        "description": "Learn programming fundamentals and build software projects",
        "schedule": "Tuesdays and Thursdays, 3:30 PM - 4:30 PM",
        "max_participants": 20,
        "participants": ["emma@mergington.edu", "sophia@mergington.edu"]
    },
    "Gym Class": {
        "description": "Physical education and sports activities",
        "schedule": "Mondays, Wednesdays, Fridays, 2:00 PM - 3:00 PM",
        "max_participants": 30,
        "participants": ["john@mergington.edu", "olivia@mergington.edu"]
    },
    "Soccer Team": {
        "description": "Join the school soccer team and compete in matches",
        "schedule": "Tuesdays and Thursdays, 4:00 PM - 5:30 PM",
        "max_participants": 22,
        "participants": ["liam@mergington.edu", "noah@mergington.edu"]
    },
    "Basketball Team": {
        "description": "Practice and play basketball with the school team",
        "schedule": "Wednesdays and Fridays, 3:30 PM - 5:00 PM",
        "max_participants": 15,
        "participants": ["ava@mergington.edu", "mia@mergington.edu"]
    },
    "Art Club": {
        "description": "Explore your creativity through painting and drawing",
        "schedule": "Thursdays, 3:30 PM - 5:00 PM",
        "max_participants": 15,
        "participants": ["amelia@mergington.edu", "harper@mergington.edu"]
    },
    "Drama Club": {
        "description": "Act, direct, and produce plays and performances",
        "schedule": "Mondays and Wednesdays, 4:00 PM - 5:30 PM",
        "max_participants": 20,
        "participants": ["ella@mergington.edu", "scarlett@mergington.edu"]
    },
    "Math Club": {
        "description": "Solve challenging problems and participate in math competitions",
        "schedule": "Tuesdays, 3:30 PM - 4:30 PM",
        "max_participants": 10,
        "participants": ["james@mergington.edu", "benjamin@mergington.edu"]
    },
    "Debate Team": {
        "description": "Develop public speaking and argumentation skills",
        "schedule": "Fridays, 4:00 PM - 5:30 PM",
        "max_participants": 12,
        "participants": ["charlotte@mergington.edu", "henry@mergington.edu"]
    }
}


@app.get("/")
def root():
    return RedirectResponse(url="/static/index.html")


@app.get("/activities")
def get_activities():
    return activities


@app.post("/auth/login")
def login(credentials: LoginRequest):
    if not _is_valid_teacher(credentials.username, credentials.password):
        raise HTTPException(
            status_code=401,
            detail="Invalid username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token = secrets.token_urlsafe(32)
    teacher_sessions[token] = (
        credentials.username,
        time.monotonic() + SESSION_DURATION_SECONDS,
    )
    return {"token": token, "username": credentials.username}


@app.get("/auth/session")
def get_session(username: str = Depends(_require_teacher)):
    return {"username": username}


@app.post("/auth/logout")
def logout(session: tuple[str, str] = Depends(_get_authenticated_session)):
    teacher_sessions.pop(session[0], None)
    return {"message": "Logged out"}


@app.post("/activities/{activity_name}/signup")
def signup_for_activity(
    activity_name: str,
    email: str,
    _teacher: str = Depends(_require_teacher),
):
    """Sign up a student for an activity"""
    # Validate activity exists
    if activity_name not in activities:
        raise HTTPException(status_code=404, detail="Activity not found")

    # Get the specific activity
    activity = activities[activity_name]

    # Validate student is not already signed up
    if email in activity["participants"]:
        raise HTTPException(
            status_code=400,
            detail="Student is already signed up"
        )

    # Add student
    activity["participants"].append(email)
    return {"message": f"Signed up {email} for {activity_name}"}


@app.delete("/activities/{activity_name}/unregister")
def unregister_from_activity(
    activity_name: str,
    email: str,
    _teacher: str = Depends(_require_teacher),
):
    """Unregister a student from an activity"""
    # Validate activity exists
    if activity_name not in activities:
        raise HTTPException(status_code=404, detail="Activity not found")

    # Get the specific activity
    activity = activities[activity_name]

    # Validate student is signed up
    if email not in activity["participants"]:
        raise HTTPException(
            status_code=400,
            detail="Student is not signed up for this activity"
        )

    # Remove student
    activity["participants"].remove(email)
    return {"message": f"Unregistered {email} from {activity_name}"}
