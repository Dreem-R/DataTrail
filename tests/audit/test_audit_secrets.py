"""Find real master keys, say where they are honestly, and never repeat them."""

import base64
import json

import pytest

pytest.importorskip("tree_sitter", reason="needs the code extra")

from datatrail.audit.secrets import find_secrets  # noqa: E402


def jwt(role: str) -> str:
    body = base64.urlsafe_b64encode(json.dumps({"role": role}).encode()).decode().rstrip("=")
    return f"eyJhbGciOiJIUzI1NiJ9.{body}.FAKE-SIGNATURE"


def found(tmp_path, name: str, text: str) -> list[tuple[bool, bool]]:
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    out = find_secrets(tmp_path)
    assert "FAKE-SIGNATURE" not in repr(out)
    return [(s.in_browser, s.full_access) for s in out]


def test_master_key_in_page_code(tmp_path):
    assert found(tmp_path, "src/a.ts", f'const k = "{jwt("service_role")}";') == [(True, True)]


def test_key_in_a_settings_file_is_saved_but_not_called_downloadable(tmp_path):
    assert found(tmp_path, "app.config.ts", f'k: "{jwt("service_role")}"') == [(False, True)]
    key = '{"private_key": "-----BEGIN PRIVATE KEY-----"}'
    assert (False, True) in found(tmp_path, "admin.json", key)


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("src/a.ts", f'const k = "{jwt("anon")}";'),
        (".env.example", "SUPABASE_KEY=sb_secret_put_your_key_here"),
        (".env.example", "# VITE_SUPABASE_SERVICE_ROLE_KEY was removed"),
    ],
)
def test_public_keys_placeholders_and_comments_are_quiet(tmp_path, name, text):
    assert found(tmp_path, name, text) == []
