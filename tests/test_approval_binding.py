# SPDX-FileCopyrightText: 2026 Stephan Baenisch
# SPDX-License-Identifier: Apache-2.0
"""Issue #65: an approval counts for exactly one change.

The change ID passes through the model and a one-time code says nothing about the
change it was read out for. As long as the code travelled through the chat, a code
for change A also applied change B. These are the cases from the issue, driven like
a model would: over the tool API, with a valid code in the old `approval` argument."""
import os
import sys
import tempfile
import time
from contextlib import contextmanager

import pytest

os.environ["WIREHAND_API_KEY"] = "k"
os.environ["WIREHAND_DATA"] = tempfile.mkdtemp()
_inv = tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False)
_inv.write("""devices:
  r1: {host: 1.1.1.1, device_type: cisco_xr, username: u, password: p, access: rw}
  r2: {host: 1.1.1.2, device_type: cisco_xr, username: u, password: p, access: rw}
""")
_inv.close()
os.environ["WIREHAND_INVENTORY"] = _inv.name
for _m in list(sys.modules):
    if _m.startswith("app"):
        del sys.modules[_m]

from fastapi.testclient import TestClient  # noqa: E402

from app import main, state  # noqa: E402
from app.approval import STEP_SECONDS, Approver, hotp, new_secret, normalize_secret  # noqa: E402
from app.login import LocalLogin, hash_password  # noqa: E402
from fakes import PASSWORD, USER  # noqa: E402

API = {"Authorization": "Bearer k"}
client = TestClient(main.app)
CHANGE_A = {"device": "r1", "config": "interface Gi0/0/0/3\n no shutdown"}
CHANGE_B = {"device": "r2", "config": "router bgp 65000\n shutdown"}


class RecordingPool:
    """Accepts every change and remembers (device, lines) of what was sent."""
    def __init__(self):
        self.sent = []

    @contextmanager
    def hold(self, dev, budget):
        yield

    def snapshot(self, dev, budget=None):
        return "hostname x\n"

    def run(self, dev, cmds, **kw):
        self.sent.append((dev.name, list(cmds)))
        return [(c, "done") for c in cmds]

    def configure(self, dev, lines, commit, **kw):
        self.sent.append((dev.name, list(lines)))
        return "Commit complete"


@pytest.fixture
def secret(tmp_path, monkeypatch):
    """A fresh approver, change store, data directory and device pool per test."""
    secret = new_secret()
    monkeypatch.setattr(state, "DATA_DIR", tmp_path)
    monkeypatch.setattr(state, "SNAP_DIR", tmp_path / "snapshots")
    monkeypatch.setattr(state, "AUDIT_FILE", tmp_path / "audit.jsonl")
    monkeypatch.setattr(main, "changes", state.ChangeStore())
    monkeypatch.setattr(main, "check_devices", lambda devs: {d.name: True for d in devs})
    monkeypatch.setattr(main, "pool", RecordingPool())
    monkeypatch.setattr(main, "approver", Approver(secret=secret, mode="totp", max_age=120))
    monkeypatch.setattr(main, "login", LocalLogin(USER, hash_password(PASSWORD)))
    return secret


def otp(secret, seconds_ago=0):
    """What the authenticator app showed `seconds_ago`."""
    return hotp(normalize_secret(secret), int((time.time() - seconds_ago) // STEP_SECONDS))


def change_id(response):
    assert response.status_code == 200, response.text
    return response.text.split("Change ID: ")[1][:6]


def propose(change):
    return change_id(client.post("/propose_change", json=change, headers=API))


def confirm(code, **params):
    return client.post("/confirm_change", params={"code": code, **params}, headers=API)


def assert_refused(response, code):
    """403, nothing was sent to any device, and the change can still be approved."""
    assert response.status_code == 403, response.text
    assert main.pool.sent == []
    assert code in [c["code"] for c in main.changes.list()]


def test_wrong_code_is_refused(secret):
    a = propose(CHANGE_A)
    assert_refused(confirm(a, approval="000000"), a)


def test_code_read_for_a_does_not_apply_b(secret):
    propose(CHANGE_A)
    code_for_a = otp(secret)
    b = propose(CHANGE_B)
    assert_refused(confirm(b, approval=code_for_a), b)


def test_code_does_not_apply_a_change_staged_after_it_was_read(secret):
    b = propose(CHANGE_B)
    assert_refused(confirm(b, approval=otp(secret, seconds_ago=90)), b)


def test_code_read_for_a_does_not_apply_a_rollback(secret):
    propose(CHANGE_A)
    code_for_a = otp(secret)
    rollback = change_id(client.post("/rollback_change", params={"device": "r2"}, headers=API))
    assert_refused(confirm(rollback, approval=code_for_a), rollback)


def test_a_code_in_the_chat_never_applies_anything(secret):
    """Not even the change it was read out for: whoever relays the code picks the change."""
    a = propose(CHANGE_A)
    code = otp(secret)
    assert_refused(confirm(a, approval=code), a)
    assert_refused(confirm(a, approval=code), a)          # nor the second time


def test_the_tool_schema_has_no_place_for_a_code(secret):
    operation = client.get("/openapi.json").json()["paths"]["/confirm_change"]["post"]
    assert [p["name"] for p in operation["parameters"] if p["in"] == "query"] == ["code"]
