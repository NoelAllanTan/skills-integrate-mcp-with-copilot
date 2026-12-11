import asyncio
import hashlib
import json
import secrets
import tempfile
import unittest
from pathlib import Path
from urllib.parse import unquote, urlsplit
from unittest.mock import patch

from src import app as app_module


class ASGITestClient:
    def request(self, method, target, body=None, headers=None):
        return asyncio.run(self._request(method, target, body, headers or {}))

    async def _request(self, method, target, body, headers):
        parsed_target = urlsplit(target)
        raw_body = json.dumps(body).encode("utf-8") if body is not None else b""
        request_headers = [
            (key.lower().encode("latin-1"), value.encode("latin-1"))
            for key, value in headers.items()
        ]
        if body is not None:
            request_headers.append((b"content-type", b"application/json"))

        scope = {
            "type": "http",
            "asgi": {"version": "3.0", "spec_version": "2.3"},
            "http_version": "1.1",
            "method": method,
            "scheme": "http",
            "path": unquote(parsed_target.path),
            "raw_path": parsed_target.path.encode("ascii"),
            "query_string": parsed_target.query.encode("ascii"),
            "root_path": "",
            "headers": request_headers,
            "client": ("testclient", 12345),
            "server": ("testserver", 80),
        }
        messages = []
        request_sent = False

        async def receive():
            nonlocal request_sent
            if request_sent:
                return {"type": "http.disconnect"}
            request_sent = True
            return {
                "type": "http.request",
                "body": raw_body,
                "more_body": False,
            }

        async def send(message):
            messages.append(message)

        await app_module.app(scope, receive, send)
        response_body = b"".join(
            message.get("body", b"")
            for message in messages
            if message["type"] == "http.response.body"
        )
        response_start = next(
            message
            for message in messages
            if message["type"] == "http.response.start"
        )
        return response_start["status"], response_body


class AdminModeTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.credentials_path = Path(self.temp_dir.name) / "teachers.json"
        salt = secrets.token_bytes(16)
        password_hash = hashlib.pbkdf2_hmac(
            "sha256",
            b"correct-password",
            salt,
            app_module.PASSWORD_HASH_ITERATIONS,
        )
        self.credentials_path.write_text(
            json.dumps(
                {
                    "teacher": {
                        "salt": salt.hex(),
                        "password_hash": password_hash.hex(),
                    }
                }
            ),
            encoding="utf-8",
        )
        self.credentials_patch = patch.object(
            app_module, "TEACHER_CREDENTIALS_FILE", self.credentials_path
        )
        self.credentials_patch.start()
        self.original_participants = {
            name: details["participants"].copy()
            for name, details in app_module.activities.items()
        }
        app_module.teacher_sessions.clear()
        self.client = ASGITestClient()

    def tearDown(self):
        for name, participants in self.original_participants.items():
            app_module.activities[name]["participants"] = participants
        app_module.teacher_sessions.clear()
        self.credentials_patch.stop()
        self.temp_dir.cleanup()

    def test_students_can_view_activities_but_cannot_change_registrations(self):
        status, response_body = self.client.request("GET", "/activities")
        self.assertEqual(status, 200)
        self.assertIn(b"Chess Club", response_body)
        self.assertIn(b"michael@mergington.edu", response_body)

        status, _ = self.client.request(
            "POST",
            "/activities/Chess%20Club/signup?email=new%40mergington.edu",
        )
        self.assertEqual(status, 401)

        status, _ = self.client.request(
            "DELETE",
            "/activities/Chess%20Club/unregister?email=michael%40mergington.edu",
        )
        self.assertEqual(status, 401)
        self.assertNotIn(
            "new@mergington.edu",
            app_module.activities["Chess Club"]["participants"],
        )
        self.assertIn(
            "michael@mergington.edu",
            app_module.activities["Chess Club"]["participants"],
        )

    def test_teacher_can_sign_in_register_unregister_and_sign_out(self):
        status, response_body = self.client.request(
            "POST",
            "/auth/login",
            {"username": "teacher", "password": "correct-password"},
        )
        self.assertEqual(status, 200)
        token = json.loads(response_body)["token"]
        authorization = {"Authorization": f"Bearer {token}"}

        status, _ = self.client.request(
            "POST",
            "/activities/Chess%20Club/signup?email=new%40mergington.edu",
            headers=authorization,
        )
        self.assertEqual(status, 200)
        self.assertIn(
            "new@mergington.edu",
            app_module.activities["Chess Club"]["participants"],
        )

        status, _ = self.client.request(
            "DELETE",
            "/activities/Chess%20Club/unregister?email=michael%40mergington.edu",
            headers=authorization,
        )
        self.assertEqual(status, 200)
        self.assertNotIn(
            "michael@mergington.edu",
            app_module.activities["Chess Club"]["participants"],
        )

        status, _ = self.client.request(
            "POST", "/auth/logout", headers=authorization
        )
        self.assertEqual(status, 200)
        status, _ = self.client.request(
            "GET", "/auth/session", headers=authorization
        )
        self.assertEqual(status, 401)

    def test_invalid_teacher_password_is_rejected(self):
        status, response_body = self.client.request(
            "POST",
            "/auth/login",
            {"username": "teacher", "password": "wrong-password"},
        )
        self.assertEqual(status, 401)
        self.assertIn(b"Invalid username or password", response_body)


if __name__ == "__main__":
    unittest.main()
