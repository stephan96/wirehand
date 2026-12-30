# SPDX-FileCopyrightText: 2026 Stephan Baenisch
# SPDX-License-Identifier: Apache-2.0
"""The approval page: login, what it shows, and that a code entered there counts
for the one change it was entered for."""
import json
import os
import re
import subprocess
import sys
import tempfile
import time

import pytest

os.environ["WIREHAND_API_KEY"] = "k"
os.environ["WIREHAND_DATA"] = tempfile.mkdtemp()
_inv = tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False)
_inv.write("""devices:
  r1: {host: 1.1.1.1, device_type: cisco_xr, username: u, password: p, access: rw}
  r2: {host: 1.1.1.2, device_type: cisco_xr, username: u, password: p, access: rw}
  lab: {host: 1.1.1.3, device_type: cisco_xr, username: u, password: p, access: rw, confirm: off}
  vrp8: {host: 1.1.1.5, device_type: huawei_vrpv8, username: u, password: p, access: rw}
""")
_inv.close()
os.environ["WIREHAND_INVENTORY"] = _inv.name
for _m in list(sys.modules):
    if _m.startswith("app"):
        del sys.modules[_m]

from fastapi.testclient import TestClient  # noqa: E402

from app import approval_page, login, main, state  # noqa: E402
from app.approval import STEP_SECONDS, Approver, hotp, new_secret, normalize_secret  # noqa: E402
from app.login import LocalLogin, PasswordHash, SessionStore, hash_password  # noqa: E402
from app.transport import DeviceBusy  # noqa: E402
from fakes import PASSWORD, USER, approve, csrf_token, log_in  # noqa: E402

API = {"Authorization": "Bearer k"}
model = TestClient(main.app)            # has the API key, no session
HASH = hash_password(PASSWORD)          # slow on purpose, so only once
CHANGE_A = {"device": "r1", "config": "interface Gi0/0/0/3\n no shutdown", "reason": "bring up the uplink"}
CHANGE_B = {"device": "r2", "config": "router bgp 65000\n shutdown"}


class Pool:
    """Remembers (device, lines) of every change; `busy` refuses like a locked device."""
    def __init__(self):
        self.sent, self.busy = [], False

    def hold(self, dev, budget):
        from contextlib import nullcontext
        if self.busy:
            raise DeviceBusy(f"DEVICE BUSY: {dev.name}. Nothing was sent.")
        return nullcontext()

    def snapshot(self, dev, budget=None):
        return "hostname x\n"

    def run(self, dev, cmds, **kw):
        self.sent.append((dev.name, list(cmds)))
        return [(c, "done") for c in cmds]

    def configure(self, dev, lines, commit, **kw):
        self.sent.append((dev.name, list(lines)))
        return "Commit complete"


@pytest.fixture(autouse=True)
def app_state(tmp_path, monkeypatch):
    monkeypatch.setattr(state, "DATA_DIR", tmp_path)
    monkeypatch.setattr(state, "SNAP_DIR", tmp_path / "snapshots")
    monkeypatch.setattr(state, "AUDIT_FILE", tmp_path / "audit.jsonl")
    monkeypatch.setattr(main, "changes", state.ChangeStore())
    monkeypatch.setattr(main, "check_devices", lambda devs: {d.name: True for d in devs})
    monkeypatch.setattr(main, "pool", Pool())
    monkeypatch.setattr(main, "sessions", SessionStore())
    monkeypatch.setattr(main, "login", LocalLogin(USER, HASH))
    monkeypatch.setattr(main, "secret", new_secret(), raising=False)
    monkeypatch.setattr(main, "approver", Approver(secret=main.secret, mode="totp"))
    monkeypatch.setattr(approval_page, "BASE_URL", "https://clab.example:8110")


@pytest.fixture
def user():
    """The user's browser, logged in."""
    browser = TestClient(main.app, base_url="https://testserver")
    assert log_in(browser).status_code == 303
    return browser


def otp(steps=0):
    return hotp(normalize_secret(main.secret), int(time.time() // STEP_SECONDS) + steps)


def change_id(response):
    assert response.status_code == 200, response.text
    return response.text.split("Change ID: ")[1][:6]


def propose(change):
    return change_id(model.post("/propose_change", json=change, headers=API))


def confirm(code):
    return model.post("/confirm_change", params={"code": code}, headers=API)


def events(name=""):
    rows = [json.loads(line) for line in state.AUDIT_FILE.read_text().splitlines()]
    return [r for r in rows if not name or r["event"] == name]


# ------------------------------------------------------------- binding ---

def test_approve_then_confirm(user):
    a = propose(CHANGE_A)
    code = otp()
    assert approve(user, a, code).status_code == 303
    assert main.pool.sent == [], "the page itself applies nothing"
    assert "Approved" in user.get("/approval").text
    r = confirm(a)
    assert r.status_code == 200 and "APPLIED on r1" in r.text, r.text
    assert main.pool.sent == [("r1", ["interface Gi0/0/0/3", " no shutdown"])]
    assert confirm(a).status_code == 404                                    # single use
    (entry,) = events("change_approved")
    assert (entry["code"], entry["device"], entry["lines"], entry["user"]) == (
        a, "r1", ["interface Gi0/0/0/3", " no shutdown"], USER)
    assert events("confirm_change")[0]["approved_by"] == USER
    assert code not in state.AUDIT_FILE.read_text(), "the one-time code must never be logged"


def test_approval_of_a_counts_neither_for_b_nor_for_a_rollback(user):
    a, b = propose(CHANGE_A), propose(CHANGE_B)
    rollback = change_id(model.post("/rollback_change", params={"device": "r1"}, headers=API))
    code = otp()
    assert approve(user, a, code).status_code == 303
    assert confirm(b).status_code == 403 and confirm(rollback).status_code == 403
    assert main.pool.sent == []
    for other in (b, rollback):
        r = approve(user, other, code)
        assert r.status_code == 403 and "already used" in r.text
    assert confirm(b).status_code == 403


def test_reply_without_approval_applies_nothing(user):
    a = propose(CHANGE_A)
    r = confirm(a)
    assert r.status_code == 403 and f"https://clab.example:8110/approval#{a}" in r.text, r.text
    assert "never ask for a 6-digit code" in r.text
    assert approve(user, a, otp()).status_code == 303                       # still staged
    assert confirm(a).status_code == 200


def test_wrong_code_leaves_the_change_unapproved_and_locks_out(user):
    a = propose(CHANGE_A)
    for _ in range(main.approver.max_failures):
        r = approve(user, a, "abcdef")
        assert r.status_code == 403 and "NOT approved" in r.text
    assert approve(user, a, otp()).status_code == 429
    assert confirm(a).status_code == 403 and main.pool.sent == []
    assert len(events("approval_denied")) == main.approver.max_failures + 1


def test_non_ascii_digits_are_no_code(user):
    a = propose(CHANGE_A)
    assert approve(user, a, "١٢٣٤٥٦").status_code == 403


def test_approving_twice_does_not_use_up_a_code(user):
    a, b = propose(CHANGE_A), propose(CHANGE_B)
    approve(user, a, otp(-1))
    assert approve(user, a, otp()).status_code == 200
    assert approve(user, b, otp()).status_code == 303


def test_approval_ends_with_the_change(user, monkeypatch):
    a = propose(CHANGE_A)
    approve(user, a, otp())
    monkeypatch.setattr(state, "CHANGE_TTL", -1)
    assert confirm(a).status_code == 404 and main.pool.sent == []
    assert "no longer open" in approve_raw(user, a, otp(1)).text


def approve_raw(browser, code, digits):
    session = next(iter(main.sessions._sessions.values()))
    return browser.post("/approval/approve", data={"csrf": session.csrf, "change": code, "otp": digits})


def test_approval_survives_a_busy_device(user):
    """Nothing was sent, so the same approval still stands for the same lines."""
    a = propose(CHANGE_A)
    approve(user, a, otp())
    main.pool.busy = True
    r = confirm(a)
    assert r.status_code == 409 and "approval is kept" in r.text, r.text
    main.pool.busy = False
    assert confirm(a).status_code == 200


def test_staged_content_is_fixed():
    pc = main.changes.peek(propose(CHANGE_A))
    for name, value in [("lines", ("reload",)), ("device", "r2"), ("mode", "exec"), ("target", "x"), ("created", 0)]:
        with pytest.raises(AttributeError):
            setattr(pc, name, value)
    assert isinstance(pc.lines, tuple)


def test_a_change_id_is_never_reused_while_open(monkeypatch):
    ids = iter(["AAAAAA", "AAAAAA", "BBBBBB"])
    monkeypatch.setattr(state, "_new_change_id", lambda: next(ids))
    assert [propose(CHANGE_A), propose(CHANGE_B)] == ["AAAAAA", "BBBBBB"]


def test_device_replaced_after_approval_is_refused(user, monkeypatch):
    import dataclasses
    a = propose(CHANGE_A)
    approve(user, a, otp())
    moved = dataclasses.replace(main.inventory.get("r1"), host="9.9.9.9")
    monkeypatch.setattr(main.inventory, "get", lambda name: moved)
    r = confirm(a)
    assert r.status_code == 409 and "different device" in r.text and main.pool.sent == [], r.text


def test_device_without_approval(user):
    lab = propose({**CHANGE_A, "device": "lab"})
    page = user.get("/approval").text
    assert "needs no approval" in page and 'name="otp"' not in page
    assert confirm(lab).status_code == 200


# --------------------------------------------------------------- login ---

def test_nothing_is_shown_without_a_login():
    a = propose(CHANGE_A)
    stranger = TestClient(main.app, base_url="https://testserver")
    for headers in ({}, API, {"Cookie": "wirehand_approval=guess"}):        # the API key is no login
        r = stranger.get("/approval", headers=headers)
        assert r.status_code == 401 and a not in r.text and "Gi0/0/0/3" not in r.text
        r = stranger.post("/approval/approve", data={"change": a, "otp": otp()}, headers=headers)
        assert r.status_code == 401 and a not in r.text
    assert confirm(a).status_code == 403


@pytest.mark.parametrize("name, password_hash", [
    ("", ""), (USER, ""), ("", HASH), ("a b", HASH), (USER, PASSWORD), (USER, "scrypt:2:8:1:AAAA:AAAA"),
    (USER, HASH[:-4]),
])
def test_unusable_login_fails_closed(monkeypatch, name, password_hash):
    monkeypatch.setattr(main, "login", LocalLogin(name, password_hash))
    a = propose(CHANGE_A)
    browser = TestClient(main.app, base_url="https://testserver")
    assert log_in(browser).status_code == 503
    r = browser.get("/approval")
    assert r.status_code == 503 and "app.login --new" in r.text and a not in r.text
    assert PASSWORD not in r.text
    r = confirm(a)
    assert r.status_code == 503 and "app.login --new" in r.text and main.pool.sent == []
    assert main.health()["approval_ready"] is False


def test_session_cookie_and_expiry(user, monkeypatch):
    cookie = log_in(TestClient(main.app)).headers["set-cookie"]
    for part in ("HttpOnly", "SameSite=strict", "Path=/approval", "Max-Age=28800", "Secure"):
        assert part in cookie, cookie
    real = time.time()
    monkeypatch.setattr(login.time, "time", lambda: real + 28801)
    assert user.get("/approval").status_code == 401


def test_logout_ends_the_session_on_the_server(user):
    token = user.cookies["wirehand_approval"]
    user.post("/approval/logout", data={"csrf": csrf_token(user)})
    assert main.sessions.get(token) is None


def test_failed_logins_are_limited_and_logged(monkeypatch):
    browser = TestClient(main.app, base_url="https://testserver")
    for attempt in range(login.MAX_FAILURES_PER_CLIENT):
        who = {"user": "nobody"} if attempt % 2 else {"password": "typed-by-mistake"}
        assert log_in(browser, **who).status_code == 401
    r = log_in(browser)
    assert r.status_code == 429 and "set-cookie" not in r.headers           # even with the right password
    failed = events("approval_login_failed")
    assert len(failed) == login.MAX_FAILURES_PER_CLIENT + 1 and failed[0]["client"] == "testclient"
    assert "typed-by-mistake" not in state.AUDIT_FILE.read_text() and "nobody" not in state.AUDIT_FILE.read_text()


def test_login_limit_per_client_and_in_total(monkeypatch):
    monkeypatch.setattr(PasswordHash, "matches", lambda self, password: password == PASSWORD)
    check = LocalLogin(USER, HASH).check
    for _ in range(login.MAX_FAILURES_PER_CLIENT):
        assert not check(USER, "x", "10.0.0.1", now=1000).ok
    assert check(USER, PASSWORD, "10.0.0.1", now=1001).retry_after == login.FAILURE_WINDOW_SECONDS
    assert check(USER, PASSWORD, "10.0.0.2", now=1001).ok                   # somebody else is not locked out
    assert check(USER, PASSWORD, "10.0.0.1", now=1000 + login.FAILURE_WINDOW_SECONDS).ok
    for n in range(login.MAX_FAILURES_TOTAL):                               # ... unless it is spread out
        check(USER, "x", f"10.0.1.{n}", now=5000)
    assert check(USER, PASSWORD, "10.0.0.2", now=5001).retry_after > 0


def test_forms_need_the_token_and_their_own_origin(user):
    a = propose(CHANGE_A)
    form = {"change": a, "otp": otp(), "csrf": "guess"}
    assert user.post("/approval/approve", data=form).status_code == 403
    form["csrf"] = csrf_token(user)
    for origin in ("https://testserver:3000", "http://testserver", "http://evil.example", "null"):
        for path in ("login", "approve", "logout"):
            assert user.post(f"/approval/{path}", data=form, headers={"Origin": origin}).status_code == 403
    assert not main.changes.peek(a).approved
    r = user.post("/approval/approve", data=form, headers={"Origin": "https://testserver"}, follow_redirects=False)
    assert r.status_code == 303 and main.changes.peek(a).approved


def test_large_or_broken_forms_are_refused(user):
    assert user.post("/approval/login", content=b"user=" + b"x" * 9000).status_code == 413
    assert user.post("/approval/login", content=b"user=\xff").status_code == 400
    assert user.post("/approval/login", content=b"user=%ff").status_code == 400


def test_login_helper(tmp_path):
    def run(password, *args):
        return subprocess.run([sys.executable, "-m", "app.login", "--new", "--password-stdin", *args], text=True,
                              input=password + "\n", capture_output=True)
    lines = dict(l.split("=", 1) for l in run(PASSWORD, "--user", USER).stdout.splitlines())
    assert LocalLogin(lines["WIREHAND_APPROVAL_USER"], lines["WIREHAND_APPROVAL_PASSWORD_HASH"]).check(
        USER, PASSWORD, "x").ok
    assert not re.search(r"[$#\"'\\` ]", lines["WIREHAND_APPROVAL_PASSWORD_HASH"]), "Compose would change it"
    assert run("short", "--user", USER).returncode != 0
    assert run(PASSWORD, "--user", "a b").returncode != 0


# ---------------------------------------------------------------- page ---

def shown_lines(page):
    import html
    return [html.unescape(l) for l in re.findall(r"<li>(.*?)</li>", page)]


def test_page_shows_exactly_what_is_sent(user):
    config = "interface Ethernet3/0/0\n ip address 1.1.1.1 24\ninterface Ethernet3/0/1\n description a  b & <c>"
    code = propose({"device": "vrp8", "config": config, "reason": "why"})
    page = user.get("/approval").text
    assert "huawei_vrpv8, 1.1.1.5:22" in page and "Written by the model" in page and "Expires in" in page
    assert "&#x27;quit&#x27; line(s) added" in page                         # inserted by wirehand, so shown
    approve(user, code, otp())
    assert confirm(code).status_code == 200
    assert shown_lines(page) == main.pool.sent[0][1] and len(main.pool.sent[0][1]) == 5


def test_text_from_the_model_is_escaped_and_invisible_characters_are_shown(user):
    evil = "<script>alert(1)</script><img src=x onerror=alert(1)>\"'"
    propose({"device": "r1", "config": f"description {evil}\ndescription a\u202eb\tc\u200b\x03", "reason": evil})
    page = user.get("/approval").text
    assert "<script" not in page and "<img" not in page and "&lt;script&gt;" in page
    assert "a<mark>U+202E</mark>b<mark>U+0009</mark>c<mark>U+200B</mark><mark>U+0003</mark>" in page


def test_headers_forbid_framing_scripts_caching_and_cors(user):
    for r in (user.get("/approval", headers={"Origin": "http://evil.example"}),
              TestClient(main.app).get("/approval", headers={"Origin": "http://evil.example"})):
        assert "access-control-allow-origin" not in r.headers
        csp = r.headers["content-security-policy"]
        assert "frame-ancestors 'none'" in csp and "default-src 'none'" in csp and "script-src" not in csp
        assert r.headers["x-frame-options"] == "DENY" and r.headers["cache-control"] == "no-store"
    preflight = user.options("/approval/approve", headers={
        "Origin": "http://evil.example", "Access-Control-Request-Method": "POST"})
    assert preflight.status_code == 405 and "access-control-allow-origin" not in preflight.headers
    assert model.get("/openapi.json", headers={"Origin": "http://x"}).headers["access-control-allow-origin"] == "*"


def test_page_is_no_tool():
    assert not [p for p in model.get("/openapi.json").json()["paths"] if "approval" in p]


# ----------------------------------------------------- texts and links ---

@pytest.mark.parametrize("value, want", [
    ("https://clab:8110", "https://clab:8110"), ("http://clab:8110", ""), ("https://wh.example/approval/", "https://wh.example"), ("", ""),
    ("clab:8110", ""), ("javascript:alert(1)", ""), ("https://u:p@clab", ""), ("https://clab/sub", ""),
    ("https://clab:99999", ""), ("https://clab?x=1", ""), ("https://a b", ""),
])
def test_page_address_setting(value, want):
    assert approval_page.page_base_url(value) == want


def test_staging_answers_send_the_user_to_the_page(monkeypatch):
    staged = [model.post("/propose_change", json=CHANGE_A, headers=API),
              model.post("/rollback_change", params={"device": "r1"}, headers=API)]
    for r in staged:
        code = change_id(r)
        assert f"https://clab.example:8110/approval#{code}" in r.text and "STOP HERE" in r.text
        assert f"confirm_change(code='{code}')" in r.text and "run_read" in r.text
    monkeypatch.setattr(approval_page, "BASE_URL", "")
    r = model.post("/propose_change", json=CHANGE_A, headers=API)
    assert "WIREHAND_URL is not set" in r.text
