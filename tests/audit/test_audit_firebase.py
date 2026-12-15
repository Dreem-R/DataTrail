"""Who Firebase rules let in, checked against hand-worked answers."""

import pytest

from datatrail.audit.firebase import (
    UNKNOWN,
    fix_rules,
    parse_rules,
    realtime_access,
    simulate,
)

TEMPLATE = """
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    function signedIn() { return request.auth != null; }
    function owns(data) { let me = request.auth.uid; return signedIn() && data.userId == me; }
    function isAdmin() {
      return get(/databases/$(database)/documents/users/$(request.auth.uid)).data.role == 'admin';
    }
    %s
  }
}
"""
FIELDS = {"userId": 1, "phone": 1}


def access(body: str, name="things", fields=FIELDS):
    rules = parse_rules(TEMPLATE % body, "firestore.rules")
    out = simulate(rules, name, fields)
    assert rules.errors == []
    return out.stranger["get"], out.member["get"], out.owner["get"]


@pytest.mark.parametrize(
    ("condition", "expected"),
    [
        ("true", (True, True, True)),
        ("false", (False, False, False)),
        ("request.auth != null", (False, True, True)),
        ("signedIn()", (False, True, True)),
        ("request.auth.uid != null", (False, True, True)),  # null.uid is an error: refused
        ("request.auth.uid == resource.data.userId", (False, False, True)),
        ("owns(resource.data)", (False, False, True)),
        ("request.time < timestamp.date(2099, 1, 1)", (True, True, True)),
        ("request.time < timestamp.date(2020, 1, 1)", (False, False, False)),
        ("request.auth.token.email == 'boss@corp.com'", (False, False, False)),
        ("request.auth.token.admin == true", (False, False, False)),
        ("signedIn() || true", (True, True, True)),
        ("request.auth.uid == 'x' || true", (True, True, True)),  # error || true is true
        ("!(request.auth == null)", (False, True, True)),
        ("signedIn() && isAdmin()", (False, UNKNOWN, UNKNOWN)),
        ("signedIn() ? true : false", (False, True, True)),
    ],
)
def test_conditions(condition, expected):
    body = f"match /things/{{id}} {{ allow read: if {condition}; }}"
    assert access(body) == expected


def test_nothing_matches_means_refused():
    assert access("match /other/{id} { allow read: if true; }") == (False, False, False)


def test_recursive_wildcard_opens_everything():
    assert access("match /{document=**} { allow read, write: if true; }") == (True, True, True)


def test_any_matching_rule_is_enough():
    body = """
    match /things/{id} { allow read: if false; }
    match /{document=**} { allow read: if request.auth != null; }
    """
    assert access(body) == (False, True, True)


def test_comments_and_missing_condition():
    assert access("match /things/{id} { // allow read: if false;\n allow read; }") == (
        True, True, True,
    )  # fmt: skip


def test_fix_limits_to_owner_and_leaves_other_rules_alone():
    body = """match /things/{id} { allow read, write: if true; }
    match /faq/{id} { allow read: if true; }"""
    rules = parse_rules(TEMPLATE % body, "r")
    fixed = parse_rules(fix_rules(rules, {"things": FIELDS}), "r")
    after = simulate(fixed, "things", FIELDS)
    assert (after.stranger["get"], after.member["get"], after.owner["get"]) == (False, False, True)
    assert after.owner["create"] is True
    assert simulate(fixed, "faq").stranger["get"] is True


def test_realtime_database():
    text = """{"rules": {
      "users": {".read": "auth != null", "$uid": {".write": "auth.uid === $uid"}},
      "public": {".read": true}, "private": {".read": "auth.uid === 'x'"}}}"""
    assert realtime_access(text) == {"/users": "member", "/public": "stranger"}
