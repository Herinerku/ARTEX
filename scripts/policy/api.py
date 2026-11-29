#!/usr/bin/env python3
"""Minimal ARTEX REST client for the policy orchestration layer.

Stdlib only (urllib), modelled on ``scripts/benchmark/run_bench.py`` so there is
one way to talk to the server. Always authenticates with a Bearer token, which
bypasses the same-origin/CSRF check that cookie auth applies to state-changing
requests (see server/auth.go).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import pathlib
import time
import urllib.error
import urllib.request

# Lifecycle statuses that mean the task will not progress further
# (db.IsTerminal is done|failed|timeout; the others are defensive).
TERMINAL_STATUSES = {"done", "failed", "timeout", "stopped", "archived", "canceled"}

DEFAULT_BASE = os.environ.get("ARTEX_BASE", "http://localhost:8787")


class ApiError(RuntimeError):
    pass


class ArtexApi:
    """Thin Bearer-authenticated JSON client."""

    def __init__(self, base: str, token: str, timeout: int = 60):
        self.base = base.rstrip("/")
        self.token = token
        self.timeout = timeout

    def req(self, method: str, path: str, body: dict | None = None):
        data = json.dumps(body).encode() if body is not None else None
        r = urllib.request.Request(self.base + path, data=data, method=method)
        r.add_header("Authorization", "Bearer " + self.token)
        if data:
            r.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(r, timeout=self.timeout) as resp:
                raw = resp.read().decode() or ""
                ctype = resp.headers.get("Content-Type", "")
                if "application/json" in ctype or raw.startswith(("{", "[")):
                    return json.loads(raw or "null")
                return raw  # e.g. text/markdown from /api/report
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode(errors="replace")[:300]
            raise ApiError(f"{method} {path}: HTTP {exc.code}: {detail}") from exc
        except urllib.error.URLError as exc:
            raise ApiError(f"{method} {path}: cannot reach {self.base} ({exc.reason})") from exc

    def get(self, path: str):
        return self.req("GET", path)

    def post(self, path: str, body: dict):
        return self.req("POST", path, body)

    def delete(self, path: str):
        return self.req("DELETE", path)

    # -- task helpers ----------------------------------------------------

    def create_task(self, body: dict) -> int:
        """Create (and auto-start) a task; returns its id."""
        res = self.post("/api/tasks", body)
        tid = res.get("id") if isinstance(res, dict) else None
        if not tid:
            raise ApiError(f"task create returned no id: {json.dumps(res)[:200]}")
        return int(tid)

    def add_constraint(self, tid: int, text: str, kind: str = "deny") -> None:
        self.post(f"/api/tasks/{tid}/constraints", {"text": text, "kind": kind})

    def task_status(self, tid: int) -> str:
        t = self.get(f"/api/tasks/{tid}")
        return str((t or {}).get("status", "")).lower()

    def wait_terminal(self, tid: int, budget_s: int, poll_s: int = 20, on_status=None) -> str:
        deadline = time.time() + budget_s
        last = ""
        while time.time() < deadline:
            status = self.task_status(tid)
            if status != last:
                if on_status:
                    on_status(status)
                last = status
            if status in TERMINAL_STATUSES:
                return status
            time.sleep(poll_s)
        raise ApiError(f"task {tid} did not reach a terminal state within {budget_s}s")

    def findings(self, tid: int) -> list[dict]:
        res = self.get(f"/api/exploration/findings?task={tid}")
        items = res.get("findings") if isinstance(res, dict) else res
        if items is None:
            items = []
        if not isinstance(items, list):
            raise ApiError(f"unexpected findings payload: {json.dumps(res)[:200]}")
        return items

    def report_markdown(self, tid: int) -> str:
        res = self.get(f"/api/report?task={tid}")
        return res if isinstance(res, str) else json.dumps(res)

    def get_task(self, tid: int) -> dict:
        t = self.get(f"/api/tasks/{tid}")
        if not isinstance(t, dict):
            raise ApiError(f"unexpected task payload: {json.dumps(t)[:200]}")
        return t

    def get_bytes(self, path: str) -> bytes:
        """Raw GET for binary downloads (e.g. the md-zip evidence export)."""
        r = urllib.request.Request(self.base + path, method="GET")
        r.add_header("Authorization", "Bearer " + self.token)
        timeout = max(self.timeout, 300)  # exports can be large
        try:
            with urllib.request.urlopen(r, timeout=timeout) as resp:
                return resp.read()
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode(errors="replace")[:300]
            raise ApiError(f"GET {path}: HTTP {exc.code}: {detail}") from exc
        except urllib.error.URLError as exc:
            raise ApiError(f"GET {path}: cannot reach {self.base} ({exc.reason})") from exc

    def findings_evidence_zip(self, tid: int) -> bytes:
        """The per-finding markdown + recorded request/response traffic, zipped.

        GET /api/exploration/findings/export?scope=filtered&task_id=<id>&format=md-zip.
        """
        return self.get_bytes(
            f"/api/exploration/findings/export?scope=filtered&task_id={tid}&format=md-zip"
        )

    def upload_file(self, scope: str, ident: str, filename: str, data: bytes) -> dict:
        """Upload one file via POST /api/chat/upload (multipart field "file").

        scope="staging" lands it at <workDir>/drafts/<ident>/uploads/<name>
        (pre-task: no task id needed); scope="task" at
        <workDir>/tasks/<ident>/main/uploads/<name>. Files are saved 0644 under
        0755 dirs, so the unprivileged executor can read them by absolute path.
        Returns the attachment the server recorded (Name/Path/Size).
        """
        boundary = "----artexpolicy" + base64.urlsafe_b64encode(os.urandom(12)).decode().rstrip("=")
        name = pathlib.PurePosixPath(filename).name  # the server strips path components too
        head = (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="file"; filename="{name}"\r\n'
            "Content-Type: application/octet-stream\r\n\r\n"
        ).encode()
        tail = f"\r\n--{boundary}--\r\n".encode()
        payload = head + data + tail
        r = urllib.request.Request(
            self.base + f"/api/chat/upload?scope={scope}&id={ident}",
            data=payload, method="POST",
        )
        r.add_header("Authorization", "Bearer " + self.token)
        r.add_header("Content-Type", f"multipart/form-data; boundary={boundary}")
        # Uploads can be large/slow; give them more room than a JSON call.
        upload_timeout = max(self.timeout, 300)
        try:
            with urllib.request.urlopen(r, timeout=upload_timeout) as resp:
                res = json.loads(resp.read().decode() or "null")
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode(errors="replace")[:300]
            raise ApiError(f"POST /api/chat/upload: HTTP {exc.code}: {detail}") from exc
        except urllib.error.URLError as exc:
            raise ApiError(f"POST /api/chat/upload: cannot reach {self.base} ({exc.reason})") from exc
        atts = (res or {}).get("attachments") if isinstance(res, dict) else None
        if not atts:
            raise ApiError(f"upload returned no attachment: {json.dumps(res)[:200]}")
        return atts[0]

    def pause(self, tid: int) -> None:
        self.post(f"/api/tasks/{tid}/control", {"action": "pause"})


# ------------------------------------------------------------------ auth

def mint_jwt(key_path: str) -> str:
    """Mint a 7-day HS256 token from the server's jwt.key (sub=ARTEX)."""
    key = pathlib.Path(key_path).read_bytes().strip()

    def b64(b: bytes) -> str:
        return base64.urlsafe_b64encode(b).decode().rstrip("=")

    header = b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    now = int(time.time())
    payload = b64(json.dumps({"sub": "ARTEX", "iat": now, "exp": now + 7 * 86400}).encode())
    sig = b64(hmac.new(key, f"{header}.{payload}".encode(), hashlib.sha256).digest())
    return f"{header}.{payload}.{sig}"


def resolve_token(base: str = DEFAULT_BASE) -> str:
    """Obtain a Bearer token without prompting for secrets in argv.

    Order: ARTEX_TOKEN (pre-minted) -> ARTEX_JWT_KEY (path to jwt.key) ->
    ARTEX_JWT_KEY_DIR/jwt.key -> login with ARTEX_PASSWORD.
    """
    tok = os.environ.get("ARTEX_TOKEN")
    if tok:
        return tok
    key_path = os.environ.get("ARTEX_JWT_KEY")
    if not key_path:
        key_dir = os.environ.get("ARTEX_JWT_KEY_DIR")
        if key_dir and os.path.exists(os.path.join(key_dir, "jwt.key")):
            key_path = os.path.join(key_dir, "jwt.key")
    if key_path and os.path.exists(key_path):
        return mint_jwt(key_path)
    pw = os.environ.get("ARTEX_PASSWORD")
    if pw:
        # login route is exempt from requireAuth
        tmp = ArtexApi(base, token="")
        res = tmp.post("/api/auth/login", {"username": "ARTEX", "password": pw})
        token = (res or {}).get("token")
        if token:
            return token
        raise ApiError("login returned no token")
    raise ApiError(
        "no credentials: set ARTEX_TOKEN, or ARTEX_JWT_KEY (path to jwt.key), "
        "or ARTEX_JWT_KEY_DIR, or ARTEX_PASSWORD"
    )
