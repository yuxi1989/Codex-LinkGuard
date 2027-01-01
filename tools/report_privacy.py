"""Shared protections for local-only diagnostic reports (standard library)."""
from __future__ import annotations

import os
import re
import stat
import tempfile
from pathlib import Path
from typing import Any

TEMPLATE_PATH = Path(__file__).resolve().parents[1] / "reports" / "latest.md"


def protect_template(path: Path) -> None:
    if Path(path).resolve() == TEMPLATE_PATH:
        raise ValueError("reports/latest.md is a tracked template; use reports/generated/latest.md")


# Protect old reports too: remove URL userinfo without changing useful scheme,
# hostname or port. Never print a rejected raw URL or credential field.
_URL_USERINFO = re.compile(r"(?i)([a-z][a-z0-9+.-]*://)[^\s/<>\"']+@")
_NAMED_SECRET = re.compile(r"(?i)\b(?:authorization|proxy-authorization|cookie|set-cookie)\s*[:=]\s*[^\r\n]+")
_TEXT_SECRET = re.compile(r"(?i)\b((?:access[_-]?token|refresh[_-]?token|api[_-]?key|password|client[_-]?secret)\s*[:=]\s*)(?:\"[^\"]*\"|'[^']*'|[^\s,;]+)")
_QUERY_SECRET = re.compile(r"(?i)([?&](?:token|access_token|refresh_token|api_key|password|secret)=)[^&\s\"']+")
_SECRET_KEYS = {
    "token", "access_token", "refresh_token", "cookie", "authorization",
    "proxy_authorization", "api_key", "password", "proxy_password",
    "secret", "client_secret", "set_cookie", "proxy_auth", "accesskey", "session_token",
}


def redact_text(value: str) -> str:
    value = _URL_USERINFO.sub(r"\1[redacted]@", value)
    value = _NAMED_SECRET.sub("[redacted credential]", value)
    value = _TEXT_SECRET.sub(r"\1[redacted]", value)
    return _QUERY_SECRET.sub(r"\1[redacted]", value)


def sanitize_report(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            redact_text(str(k)): (
                "[redacted]" if str(k).lower().replace("-", "_") in _SECRET_KEYS
                else sanitize_report(v)
            )
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [sanitize_report(item) for item in value]
    if isinstance(value, str):
        return redact_text(value)
    return value


def write_private_text(path: Path, text: str) -> None:
    """Atomic output with private POSIX permissions; does not follow output symlinks."""
    path = Path(path)
    protect_template(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".linkguard-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(text)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def ensure_private_state(path: Path) -> None:
    """Create/secure SQLite data before sqlite opens it; refuse symlink targets."""
    path = Path(path)
    protect_template(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.is_symlink():
        raise ValueError("state path must not be a symlink")
    fd = os.open(path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("state path is not a regular file")
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
    finally:
        os.close(fd)
