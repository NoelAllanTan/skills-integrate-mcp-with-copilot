# Mergington High School Activities API

A super simple FastAPI application that allows students to view and sign up for extracurricular activities.

## Features

- View all available extracurricular activities
- Sign up for activities

## Getting Started

1. Install the dependencies:

   ```
   pip install fastapi uvicorn
   ```

2. Run the application:

   ```
   python app.py
   ```

3. Open your browser and go to:
   - API documentation: http://localhost:8000/docs
   - Alternative documentation: http://localhost:8000/redoc

## API Endpoints

| Method | Endpoint                                                          | Description                                                         |
| ------ | ----------------------------------------------------------------- | ------------------------------------------------------------------- |
| GET    | `/activities`                                                     | Get all activities with their details and current participant count |
| POST   | `/activities/{activity_name}/signup?email=student@mergington.edu` | Register a student (teacher session required)                       |
| DELETE | `/activities/{activity_name}/unregister?email=student@mergington.edu` | Unregister a student (teacher session required)                     |
| POST   | `/auth/login`                                                     | Sign in as a teacher and receive a session token                     |
| GET    | `/auth/session`                                                   | Check the current teacher session                                    |
| POST   | `/auth/logout`                                                    | Revoke the current teacher session                                   |

## Data Model

The application uses a simple data model with meaningful identifiers:

1. **Activities** - Uses activity name as identifier:

   - Description
   - Schedule
   - Maximum number of participants allowed
   - List of student emails who are signed up

2. **Students** - Uses email as identifier:
   - Name
   - Grade level

Activity and registration data is stored in memory and resets when the server restarts.

## Teacher access

Activity and participant listings are public. Teachers must sign in before registering or unregistering students. Create `src/teachers.json` with one entry per teacher; this local credentials file is ignored by Git:

```json
{
  "teacher-username": {
    "salt": "a-32-character-or-longer-hexadecimal-salt",
    "password_hash": "64-character-hexadecimal-pbkdf2-sha256-hash"
  }
}
```

Generate a salted password hash and write it into that file with this command from the repository root:

```sh
python - <<'PY'
import getpass
import hashlib
import json
import secrets
from pathlib import Path

path = Path("src/teachers.json")
credentials = json.loads(path.read_text()) if path.exists() else {}
username = input("Teacher username: ")
password = getpass.getpass("Teacher password: ")
salt = secrets.token_bytes(16)
credentials[username] = {
    "salt": salt.hex(),
    "password_hash": hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, 310_000
    ).hex(),
}
path.write_text(json.dumps(credentials, indent=2) + "\n")
PY
```

Do not store plaintext passwords or commit `teachers.json`. Teacher sessions expire after eight hours and are cleared when the server restarts.
