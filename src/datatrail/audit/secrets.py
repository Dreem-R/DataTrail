"""Find keys that open the whole database, or cost money, in code a visitor can download.

Never returns the key itself: only what it is, where it is, and a masked preview.
Public-by-design keys (Supabase anon and publishable keys, Firebase web API keys) are
recognised and left alone.
"""

from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass
from pathlib import Path

from datatrail.audit.jsflow import is_server
from datatrail.scanner.code.parser import SKIP_DIRS

TEXT = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".html", ".json", ".vue", ".svelte", ".toml"}
MAX_BYTES = 1_000_000


@dataclass(frozen=True)
class Secret:
    kind: str  # "service_role", "api_key", "env"
    name: str
    file: str
    line: int
    preview: str
    in_browser: bool
    full_access: bool  # opens every table, ignoring the database's own rules


_JWT = re.compile(r"\beyJ[\w-]{8,}\.(eyJ[\w-]{8,})\.[\w-]{8,}")
_KEYS: list[tuple[str, re.Pattern, bool]] = [
    ("Supabase secret key", re.compile(r"\bsb_secret_[\w-]{10,}"), True),
    ("Google service account key", re.compile(r"-----BEGIN (?:RSA )?PRIVATE KEY-----"), True),
    ("OpenAI key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}"), False),
    ("Anthropic key", re.compile(r"\bsk-ant-[\w-]{24,}"), False),
    ("Razorpay live key", re.compile(r"\brzp_live_\w{10,}"), False),
    ("Stripe live secret key", re.compile(r"\bsk_live_\w{16,}"), False),
    ("Resend key", re.compile(r"\bre_[A-Za-z0-9]{8,}_[A-Za-z0-9]{12,}"), False),
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), False),
]
# Variables with these prefixes are copied into the JavaScript every visitor downloads.
_PUBLIC_ENV = re.compile(
    r"\b((?:VITE|NEXT_PUBLIC|REACT_APP|EXPO_PUBLIC|PUBLIC)_\w*"
    r"(?:SERVICE_ROLE|SERVICE_KEY|SECRET|OPENAI|ANTHROPIC|GEMINI|GROQ|TWILIO|RESEND|SENDGRID)\w*)"
)


def mask(key: str) -> str:
    return f"{key[:6]}…({len(key)} characters)"


def jwt_role(payload: str) -> str | None:
    try:
        data = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except ValueError:
        return None
    return data.get("role") if isinstance(data, dict) else None


def _files(root: Path):
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root)
        if any(p in SKIP_DIRS for p in rel.parts[:-1]) or not path.is_file():
            continue
        env = path.name.startswith(".env")
        if (path.suffix in TEXT or env) and path.name != "package-lock.json":
            yield path, rel.as_posix(), env


def find_secrets(root: str | Path) -> list[Secret]:
    out: dict[tuple, Secret] = {}

    def add(kind, name, file, line, preview, browser, full):
        out.setdefault((name, file), Secret(kind, name, file, line, preview, browser, full))

    for path, rel, env in _files(Path(root)):
        try:
            if path.stat().st_size > MAX_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        example = env and re.search(r"example|sample|template", path.name)
        settings = path.suffix in (".json", ".toml") or ".config." in path.name
        browser = not (env or settings or is_server(rel, text[:4000].encode()))
        for n, line in enumerate(text.splitlines(), 1):
            if len(line) > 5000 or (env and line.lstrip().startswith("#")):
                continue
            public_var = env and re.match(r"\s*(VITE|NEXT_PUBLIC|REACT_APP|EXPO_PUBLIC)_", line)
            for m in _JWT.finditer(line):
                if jwt_role(m[1]) == "service_role":
                    add("service_role", "Supabase service_role key", rel, n, mask(m[0]),
                        bool(browser or public_var), True)  # fmt: skip
            for name, pattern, full in [] if example else _KEYS:  # examples hold placeholders
                m = pattern.search(line)
                if m:
                    add("api_key", name, rel, n, mask(m[0]), bool(browser or public_var), full)
            if browser or env:
                for m in _PUBLIC_ENV.finditer(line):
                    full = bool(re.search(r"SERVICE_ROLE|SERVICE_KEY", m[1]))
                    if not any(k[0] == m[1] for k in out):
                        add("env", m[1], rel, n, m[1], True, full)
    return list(out.values())
