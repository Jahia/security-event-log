#!/usr/bin/env python3
"""Checks the security event log that the lab scenario produced.

Usage: verify.py LAB_DIR < security-events.log
LAB_DIR is the .lab folder: the script reads the two secrets of the test user from it.
Exit status 0 when each expected event is present and no line holds a secret, else 1.
"""
import json
import pathlib
import re
import sys

REQUIRED = ("timestamp", "schemaVersion", "eventId", "eventType", "category", "outcome", "node", "source", "context")
# The value that the scenario puts in properties that the module must never write.
CANARY = "must-never-be-logged"
SHA256 = re.compile(r"^[0-9a-f]{64}$")
LAB_PID = "org.jahia.community.securityeventlog.labtest"

# (event type, the fields that one event of that type must have)
EXPECTED = [
    ("USER_CREATED", {"actor": "root", "target": "siemtest", "context": "request"}),
    ("GROUP_CREATED", {"actor": "root", "target": "siemgroup", "detail.jcrSession": "system"}),
    ("GROUP_MEMBER_ADDED", {"actor": "root", "target": "siemgroup", "detail.memberName": "siemtest"}),
    ("ACL_ENTRY_ADDED", {"actor": "root", "target": "siemtest", "site": "systemsite", "detail.roles": "editor"}),
    ("USER_UPDATED", {"actor": "root", "target": "siemtest", "detail.properties": "j:firstName"}),
    ("USER_LOCK_CHANGED", {"target": "siemtest", "detail.locked": "true"}),
    ("USER_LOCK_CHANGED", {"target": "siemtest", "detail.locked": "false"}),
    ("USER_PASSWORD_CHANGED", {"actor": "root", "target": "siemtest"}),
    ("OSGI_CONFIG_UPDATED", {"actor": "root", "target": LAB_PID}),
    ("OSGI_CONFIG_DELETED", {"target": LAB_PID}),
    # The scenario posts a session reference that is not a hash: the module must refuse it.
    ("LAB_EXTERNAL_EVENT", {"source": "eventadmin", "actor": "lab-producer-user", "outcome": "denied",
                            "detail.factor": "totp", "sessionRef": None}),
    ("MODULE_STOPPED", {"actor": "root", "source": "osgi"}),
    ("MODULE_STARTED", {"actor": "root", "source": "osgi"}),
    ("API_TOKEN_CREATED", {"actor": "root", "target": "siemtest"}),
    ("API_TOKEN_DELETED", {"actor": "root", "target": "siemtest"}),
    ("PROVISIONING_API_CALL", {"actor": "root", "outcome": "success"}),
    ("LOGIN_FAILURE", {"target": "siemtest", "reason": "bad_password", "detail.method": "form"}),
    ("LOGIN_FAILURE", {"target": "siem-nobody", "reason": "unknown_user"}),
    ("LOGIN_SUCCESS", {"actor": "siemtest", "source": "core"}),
    ("LOGOUT", {"actor": "siemtest"}),
    ("LOGIN_FAILURE", {"reason": "credentials_rejected", "detail.method": "basic"}),
    ("PROVISIONING_API_CALL", {"actor": "siemtest", "outcome": "denied"}),
    ("GROOVY_CONSOLE_EXECUTION", {"outcome": "denied", "reason": "not_authenticated"}),
    ("GROOVY_CONSOLE_EXECUTION", {"actor": "siemtest", "outcome": "denied", "reason": "not_authorized"}),
    ("GROOVY_CONSOLE_EXECUTION", {"actor": "siemadmin", "outcome": "failure"}),
    ("GROOVY_CONSOLE_EXECUTION", {"actor": "siemadmin", "outcome": "success", "detail.method": "POST"}),
    ("GROOVY_CONSOLE_EXECUTION", {"actor": "siemadmin", "outcome": "success", "detail.method": "GET"}),
    ("ACL_ENTRY_ADDED", {"actor": "root", "target": "siemadmin", "path": "/tools",
                         "detail.roles": "system-administrator"}),
    ("ACL_ENTRY_REMOVED", {"actor": "root", "target": "siemtest", "site": "systemsite"}),
    ("GROUP_MEMBER_REMOVED", {"target": "siemgroup", "detail.memberName": "siemtest"}),
    ("GROUP_DELETED", {"actor": "root", "target": "siemgroup"}),
    ("USER_DELETED", {"actor": "root", "target": "siemtest"}),
]


def field(event, name):
    """The value of a field. A list of the detail with one item gives that item."""
    value = event
    for part in name.split("."):
        value = value.get(part) if isinstance(value, dict) else None
    if isinstance(value, list) and len(value) == 1:
        return value[0]
    return value


def check_line(number, raw, secrets, problems):
    if any(byte < 0x20 or byte > 0x7E for byte in raw):
        problems.append(f"line {number}: a byte that is not printable ASCII")
    line = raw.decode("ascii", "replace")
    if any(secret in line for secret in secrets):
        problems.append(f"line {number}: holds a secret of the scenario")
    try:
        event = json.loads(line)
    except ValueError:
        problems.append(f"line {number}: not JSON")
        return None
    missing = [name for name in REQUIRED if not event.get(name)]
    if missing:
        problems.append(f"line {number}: no {', '.join(missing)}")
    if event.get("context") == "request" and not event.get("sourceIp"):
        problems.append(f"line {number}: a request event with no sourceIp")
    session_ref = event.get("sessionRef")
    if session_ref and not SHA256.match(session_ref):
        problems.append(f"line {number}: sessionRef is not a SHA-256 value")
    return event


def main():
    lab = pathlib.Path(sys.argv[1])
    secrets = [CANARY] + [(lab / name).read_text(encoding="ascii").strip()
                          for name in ("password.txt", "wrong-password.txt")]
    problems, events = [], []
    for number, raw in enumerate(sys.stdin.buffer.read().split(b"\n"), 1):
        if raw:
            event = check_line(number, raw, secrets, problems)
            if event is not None:
                events.append(event)
    for event_type, fields in EXPECTED:
        found = any(e.get("eventType") == event_type and all(field(e, k) == v for k, v in fields.items())
                    for e in events)
        if not found:
            problems.append(f"missing: {event_type} with {fields}")
    for problem in problems:
        print(f"KO  {problem}")
    print(f"{len(events)} events read, {len(EXPECTED)} expected events checked, {len(problems)} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
