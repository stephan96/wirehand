# SPDX-FileCopyrightText: 2026 Stephan Baenisch
# SPDX-License-Identifier: Apache-2.0
"""End-to-end API test with a fake SSH pool (no real devices)."""
import os, sys, tempfile
from contextlib import contextmanager
os.environ["WIREHAND_API_KEY"] = "k"
os.environ["WIREHAND_DATA"] = tempfile.mkdtemp()
inv = tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False)
inv.write("""devices:
  r1: {host: 1.1.1.1, device_type: cisco_xr, username: u, password: p, access: rw}
  s1: {host: 1.1.1.2, device_type: linux, username: u, password: p, access: ro}
""")
inv.close()
os.environ["WIREHAND_INVENTORY"] = inv.name
os.environ["LAB"] = "x"
# The default is WIREHAND_CONFIRM_MODE=totp; the flows above predate it and are
# exercised without approval. The approval enforcement has its own section at the
# end of this file, and its unit tests live in tests/test_approval.py.
os.environ["WIREHAND_CONFIRM_MODE"] = "off"
for m in list(sys.modules):
    if m.startswith("app"):
        del sys.modules[m]

from fastapi.testclient import TestClient
from app import main

def change_id(text):
    """The 6-character staging handle from a propose_change / rollback_change response."""
    return text.split("Change ID: ")[1][:6]

RUNNING = "interface Loopback0\n ipv4 address 1.1.1.1/32\ninterface GigabitEthernet0/0/0/0\n description uplink\n"

class FakePool:
    def __init__(self): self.configured = []
    @contextmanager
    def hold(self, dev, budget): yield
    def snapshot(self, dev, budget=None): return self.run(dev, [dev.platform.snapshot])[0][1]
    def run(self, dev, cmds, timeout=60, prompts="no", **kw):
        return [(c, RUNNING if "running" in c else f"out of {c} on {dev.name}") for c in cmds]
    def configure(self, dev, lines, commit, **kw):
        self.configured.append((dev.name, lines, commit)); return "Commit complete"
    def close_all(self): pass

main.pool = FakePool()
main.check_devices = lambda devs: {d.name: True for d in devs}   # 1.1.1.x is not reachable
H = {"Authorization": "Bearer k"}
c = TestClient(main.app)

assert c.get("/list_devices").status_code == 401
assert "r1" in c.get("/list_devices", headers=H).text
assert "out of show version" in c.get("/get_facts", params={"device": "r1"}, headers=H).text
# A command both platforms accept; the fake pool answers anything with 'running' in it.
r = c.get("/run_read", params={"device": "r1,s1", "commands": "cat /tmp/running-config", "filter": "loopback", "context": 1}, headers=H)
assert "Loopback0" in r.text and "uplink" not in r.text and "=== s1" in r.text, r.text
# Read rules are per device_type: a vendor read verb is no Linux read.
r = c.get("/run_read", params={"device": "r1,s1", "commands": "show running-config"}, headers=H)
assert r.status_code == 403 and "s1: 'show running-config'" in r.text and "r1:" not in r.text, r.text
assert c.get("/run_read", params={"device": "s1", "commands": "sudo reboot"}, headers=H).status_code == 403
assert c.get("/run_read", params={"device": "nope", "commands": "uptime"}, headers=H).status_code == 404

p = c.post("/propose_change", json={"device": "r1", "config": "interface Loopback10\n description test"}, headers=H)
assert p.status_code == 200 and "STAGED" in p.text, p.text
code = change_id(p.text)
assert c.post("/propose_change", json={"device": "s1", "config": "echo hi"}, headers=H).status_code == 403
assert c.post("/confirm_change", params={"code": "ZZZZZZ"}, headers=H).status_code == 404
a = c.post("/confirm_change", params={"code": code}, headers=H)
assert a.status_code == 200 and "APPLIED" in a.text and main.pool.configured[0][1] == ["interface Loopback10", " description test"], a.text
assert c.post("/confirm_change", params={"code": code}, headers=H).status_code == 404  # single use
# rollback_change is a WRITE: it must stage like propose_change, not apply on its own
rb = c.post("/rollback_change", params={"device": "r1"}, headers=H)
assert rb.status_code == 200 and "STAGED, NOT APPLIED" in rb.text and "rollback configuration last 1" in rb.text, rb.text
rb_code = change_id(rb.text)
assert all("rollback configuration last 1" not in " ".join(lines) for _, lines, _ in main.pool.configured), main.pool.configured
a = c.post("/confirm_change", params={"code": rb_code}, headers=H)
assert a.status_code == 200 and "ROLLED BACK" in a.text and "rollback configuration last 1" in a.text, a.text
assert c.post("/confirm_change", params={"code": rb_code}, headers=H).status_code == 404       # single use
assert c.post("/rollback_change", params={"device": "s1"}, headers=H).status_code == 403       # ro device
assert c.get("/run_read", params={"device": "s1", "commands": "touch /tmp/x"}, headers=H).status_code == 403
assert c.get("/run_read", params={"device": "r1,nope", "commands": "show version"}, headers=H).status_code == 404
log = c.get("/get_audit_log", headers=H).text
assert "propose_change" in log and "confirm_change" in log
ops = [op["operationId"] for p_ in c.get("/openapi.json").json()["paths"].values() for op in p_.values()]
info = c.get("/openapi.json").json()["info"]
assert info["description"].startswith(f"wirehand {info['version']} - Tools to inspect"), info["description"]
print("tools:", ops)
print("OK")
pre = c.options("/openapi.json", headers={"Origin": "http://webui.example:3000", "Access-Control-Request-Method": "GET"})
assert pre.status_code == 200 and pre.headers.get("access-control-allow-origin"), pre.status_code
print("CORS OK")
pre = c.options("/get_facts", params={"device": "r1"}, headers={"Origin": "http://x", "Access-Control-Request-Method": "GET", "Access-Control-Request-Headers": "authorization,content-type,x-requested-with,accept"})
assert pre.status_code == 200, pre.text
print("CORS wide OK")
p = c.post("/propose_change", json={"device": "r1", "config": "reset ospf process 1", "mode": "exec"}, headers=H)
assert p.status_code == 200 and "user/exec view" in p.text, p.text
code2 = change_id(p.text)
a = c.post("/confirm_change", params={"code": code2}, headers=H)
assert "EXECUTED" in a.text and "reset ospf process 1" in a.text and len(main.pool.configured) == 1, a.text
assert c.post("/propose_change", json={"device": "r1", "config": "x", "mode": "wrong"}, headers=H).status_code == 400
print("EXEC MODE OK")
# fortinet: blocks with config/end allowed, missing end auto-appended, honest preview
import yaml as _yaml
inv2 = open(os.environ["WIREHAND_INVENTORY"]).read()
open(os.environ["WIREHAND_INVENTORY"], "w").write(inv2 + "  fgt: {host: 1.1.1.3, device_type: fortinet, username: u, password: p, access: rw}\n")
c.get("/list_devices", params={"refresh": "true"}, headers=H)
p = c.post("/propose_change", json={"device": "fgt", "config": "config system global\nset lldp-reception enable"}, headers=H)
assert p.status_code == 200 and "+ end" in p.text and "lldp-reception" in p.text, p.text
code3 = change_id(p.text)
a = c.post("/confirm_change", params={"code": code3}, headers=H)
assert a.status_code == 200 and main.pool.configured[-1][1][-1] == "end", a.text
# non-FortiGate platforms still refuse exec commands inside a config change
p = c.post("/propose_change", json={"device": "r1", "config": "interface Lo1\ndo reload"}, headers=H)
assert p.status_code == 400 and "do reload" in p.text, p.text
# a closing 'end' is dropped (the tool leaves config mode and commits itself), and the preview says so
p = c.post("/propose_change", json={"device": "r1", "config": "interface Lo1\n description x\n exit\nend"}, headers=H)
assert p.status_code == 200 and "+ end" not in p.text and "dropped from the end: ' exit', 'end'" in p.text, p.text
n = len(main.pool.configured)
a = c.post("/confirm_change", params={"code": change_id(p.text)}, headers=H)
assert a.status_code == 200 and main.pool.configured[n][1] == ["interface Lo1", " description x"], main.pool.configured
assert c.post("/propose_change", json={"device": "r1", "config": "end"}, headers=H).status_code == 400
# ... but in the middle it would leave config mode uncommitted (XR then asks and the session hangs)
p = c.post("/propose_change", json={"device": "r1", "config": "interface Lo1\nend\ninterface Lo2"}, headers=H)
assert p.status_code == 400 and "only allowed as the last line" in p.text, p.text
print("FORTINET BLOCKS OK")
# auth failure: 401 (not 502), no auto-retry inside the call, recoverable wording, audited
from app.transport import AuthError
class AuthFailPool(FakePool):
    def __init__(self): FakePool.__init__(self); self.attempts = 0
    def run(self, dev, cmds, timeout=60, prompts="no", **kw):
        if dev.name == "s1":
            self.attempts += 1
            raise AuthError("AUTHENTICATION FAILED for 's1' (linux, user 'u'). "
                            "Do NOT repeat this call with the same credentials. "
                            "This failure is NOT permanent: retry once they are corrected.")
        return FakePool.run(self, dev, cmds, timeout, prompts)
afp = AuthFailPool(); main.pool = afp
r = c.get("/get_facts", params={"device": "s1"}, headers=H)
assert r.status_code == 401 and "NOT permanent" in r.text, (r.status_code, r.text)
r = c.get("/run_read", params={"device": "s1,r1", "commands": "uptime"}, headers=H)
assert "AUTHENTICATION FAILED" in r.text and "=== r1" in r.text, r.text   # other devices still processed
assert afp.attempts == 2, afp.attempts                                    # one per call, no auto-retry
assert "auth_failed" in c.get("/get_audit_log", headers=H).text
main.pool = FakePool()
print("AUTH STOP OK")
# health check: duplicate mgmt IPs across labs -> 'up?' + warning
import app.main as _m
_m.inventory.reload()
orig_check = _m.check_devices
_m.check_devices = lambda devs: {d.name: True for d in devs}
inv3 = open(os.environ["WIREHAND_INVENTORY"]).read()
open(os.environ["WIREHAND_INVENTORY"], "w").write(
    inv3 + "  labA-x: {host: 172.20.20.2, device_type: linux, username: u, password: p}\n"
           "  labB-x: {host: 172.20.20.2, device_type: linux, username: u, password: p}\n")
r = c.get("/list_devices", params={"refresh": "true", "check": "true"}, headers=H).text
assert "up?" in r and "WARNING" in r and "172.20.20.2 -> labA-x, labB-x" in r, r
assert r.count("up?   ") == 2 and "ipv4-subnet" in r, r
# a shared IP that did not answer is not ambiguous: DOWN is true for every device on it
_m.check_devices = lambda devs: {d.name: not d.name.startswith("lab") for d in devs}
r = c.get("/list_devices", params={"check": "true"}, headers=H).text
assert "up?" not in r and "WARNING" not in r and r.count("DOWN") == 2, r
# with a second shared IP that does answer, only that one is listed
open(os.environ["WIREHAND_INVENTORY"], "a").write(
    "  labC-y: {host: 172.20.20.3, device_type: linux, username: u, password: p}\n"
    "  labD-y: {host: 172.20.20.3, device_type: linux, username: u, password: p}\n")
_m.check_devices = lambda devs: {d.name: not d.name.endswith("-x") for d in devs}
r = c.get("/list_devices", params={"refresh": "true", "check": "true"}, headers=H).text
assert "172.20.20.3 -> labC-y, labD-y" in r and "172.20.20.2 ->" not in r and r.count("up?   ") == 2, r
_m.check_devices = orig_check
print("SHARED IP WARNING OK")

# ---------------------------------------------------------------------------
# Approval: a model must not be able to confirm its own proposal.
# Reproduces what qwen3.6:35b-a3b did - propose_change, then immediately reply
# to itself with the code it had just been handed.
# ---------------------------------------------------------------------------
import time
from app.approval import STEP_SECONDS, Approver, hotp, new_secret, normalize_secret

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fakes import PASSWORD, USER, approve, log_in
from app.login import LocalLogin, hash_password

secret = new_secret()
main.approver = Approver(secret=secret, mode="totp", max_failures=3, lockout=60)
main.login = LocalLogin(USER, hash_password(PASSWORD))
browser = TestClient(main.app, base_url="https://testserver")          # the user's browser: a session, but no API key
assert log_in(browser).status_code == 303
main.pool = FakePool()

p = c.post("/propose_change", json={"device": "r1", "config": "interface Loopback9\n description gated"}, headers=H)
assert p.status_code == 200 and "STOP HERE" in p.text and "approval page" in p.text and "Change ID: " in p.text, p.text
gated = change_id(p.text)

r = c.post("/confirm_change", params={"code": gated}, headers=H)                      # self-confirm
assert r.status_code == 403 and main.pool.configured == [], (r.status_code, r.text)
r = c.post("/confirm_change", params={"code": gated, "approval": "123456"}, headers=H)  # invented code
assert r.status_code == 403 and main.pool.configured == [], (r.status_code, r.text)
assert any(x["code"] == gated for x in main.changes.list()), "a refused approval must not discard the change"

now = time.time()
human = hotp(normalize_secret(secret), int(now // STEP_SECONDS))                      # user reads their app
r = c.post("/confirm_change", params={"code": gated, "approval": human}, headers=H)   # ... and sends it in the chat
assert r.status_code == 403 and main.pool.configured == [], (r.status_code, r.text)
assert approve(browser, gated, human).status_code == 303                              # ... enters it on the page
a = c.post("/confirm_change", params={"code": gated}, headers=H)
assert a.status_code == 200 and "APPLIED" in a.text, a.text
assert main.pool.configured[-1][1] == ["interface Loopback9", " description gated"], main.pool.configured

p2 = c.post("/propose_change", json={"device": "r1", "config": "interface Loopback8"}, headers=H)
g2 = change_id(p2.text)
r = approve(browser, g2, human)                                                        # replay
assert r.status_code == 403 and "already used" in r.text, r.text
assert c.post("/confirm_change", params={"code": g2}, headers=H).status_code == 403
assert len(main.pool.configured) == 1, main.pool.configured

rb = c.post("/rollback_change", params={"device": "r1"}, headers=H)                    # rollback is gated too
assert "STOP HERE" in rb.text, rb.text
rbc = change_id(rb.text)
assert c.post("/confirm_change", params={"code": rbc}, headers=H).status_code == 403
print("APPROVAL ENFORCED OK")

# per-device bypass: disposable lab nodes may be confirmed by the model alone
inv4 = open(os.environ["WIREHAND_INVENTORY"]).read()
open(os.environ["WIREHAND_INVENTORY"], "w").write(
    inv4 + "  lab1: {host: 1.1.1.9, device_type: cisco_xr, username: u, password: p, access: rw, confirm: off}\n")
c.get("/list_devices", params={"refresh": "true"}, headers=H)
p = c.post("/propose_change", json={"device": "lab1", "config": "interface Loopback7"}, headers=H)
assert "If the user agrees in the chat" in p.text and "No authenticator code is needed" in p.text, p.text
assert "STOP HERE" not in p.text and "Ask the user to approve" not in p.text, p.text
a = c.post("/confirm_change", params={"code": change_id(p.text)}, headers=H)
assert a.status_code == 200 and "APPLIED" in a.text, a.text

# ... and a missing/broken secret fails CLOSED, with a setup hint for the operator
main.approver = Approver(secret="", mode="totp")
p = c.post("/propose_change", json={"device": "r1", "config": "interface Loopback6"}, headers=H)
r = c.post("/confirm_change", params={"code": change_id(p.text)}, headers=H)
assert r.status_code == 503 and "WIREHAND_TOTP_SECRET" in r.text, (r.status_code, r.text)

log = c.get("/get_audit_log", params={"n": 200}, headers=H).text
assert "confirm_denied" in log, log[-500:]
print("BYPASS + FAIL-CLOSED + AUDIT OK")

# ---------------------------------------------------------------------------
# A device that is still asking a question has NOT done the work: confirm_change
# must say so instead of reporting success (the VRPv8 rollback case).
# ---------------------------------------------------------------------------
from app.platforms import pending_prompt

STUCK = ("Warning: This operation will revert configuration changes to the previous status. "
         "Continue? [Y/N]:")

class StuckPool(FakePool):
    """A pool whose devices ask and never get an answer (unknown prompt)."""
    def __init__(self): FakePool.__init__(self); self.reset_called = []
    def run(self, dev, cmds, timeout=60, prompts="no", **kw):
        return [(c, RUNNING if "running" in c else STUCK) for c in cmds]
    def reset(self, dev): self.reset_called.append(dev.name)

main.approver = Approver(secret=secret, mode="off")
main.pool = StuckPool()
rb = c.post("/rollback_change", params={"device": "r1"}, headers=H)
assert rb.status_code == 200 and "STAGED" in rb.text, rb.text
r = c.post("/confirm_change", params={"code": change_id(rb.text)}, headers=H)
assert r.status_code == 502, (r.status_code, r.text)
assert "NOT COMPLETED" in r.text and "[Y/N]" in r.text, r.text
assert main.pool.reset_called == ["r1"], "the session left at a prompt must be dropped"
assert "confirm_incomplete" in c.get("/get_audit_log", params={"n": 200}, headers=H).text
assert pending_prompt(STUCK) and not pending_prompt(RUNNING)
print("STUCK PROMPT NOT REPORTED AS SUCCESS OK")

# ---------------------------------------------------------------------------
# list_devices shows the EFFECTIVE approval mode per device (CONFIRM column), so
# the model knows before proposing whether the user will need an authenticator code.
# ---------------------------------------------------------------------------
from pathlib import Path
from app.inventory import Inventory

def confirm_col(out: str) -> dict:
    lines = out.splitlines()
    assert lines[0].split()[:4] == ["NAME", "PLATFORM", "ACC", "CONFIRM"], lines[0]
    rows = [l for l in lines[1:] if l and not l[0].isspace()][:len(main.inventory.all())]
    return {l.split()[0]: l.split()[3] for l in rows}

open(os.environ["WIREHAND_INVENTORY"], "w").write("""devices:
  c-off:  {host: 1.1.2.1, device_type: cisco_xr, username: u, password: p, access: rw, confirm: off}
  c-totp: {host: 1.1.2.2, device_type: cisco_xr, username: u, password: p, access: rw, confirm: totp}
  c-glob: {host: 1.1.2.3, device_type: cisco_xr, username: u, password: p, access: rw}
  c-ro:   {host: 1.1.2.4, device_type: linux, username: u, password: p, access: ro, confirm: off}
  forti-hui-xrd-test1-viosl2_1: {host: 1.1.2.5, device_type: cisco_ios, username: u, password: p, access: rw}
""")
main.inventory.reload()
_m.check_devices = lambda devs: {d.name: True for d in devs}
# both global modes; the totp one with a broken secret, which must still SHOW totp (fail-closed)
for glob, approver in (("off", Approver(secret=secret, mode="off")), ("totp", Approver(secret="nope", mode="totp"))):
    main.approver = approver
    want = {"c-off": "off", "c-totp": "totp", "c-glob": glob, "c-ro": "-", "forti-hui-xrd-test1-viosl2_1": glob}
    plain = c.get("/list_devices", headers=H).text
    checked = c.get("/list_devices", params={"check": "true"}, headers=H).text
    assert confirm_col(plain) == want, plain
    assert confirm_col(checked) == want, checked
    assert checked.splitlines()[0].split()[4] == "STATE" and all(
        l.split()[4] == "up" for l in checked.splitlines()[1:6]), checked
    # fixed-width: every column starts at the same offset as its header, also next
    # to a name longer than the default NAME width
    for out, cols in ((plain, ["PLATFORM", "CONFIRM", "MGMT-IP"]), (checked, ["PLATFORM", "CONFIRM", "STATE", "MGMT-IP"])):
        head, *rows = out.splitlines()
        for name in cols:
            assert all(r[head.index(name) - 1] == " " and r[head.index(name)] != " " for r in rows[:5]), out

# containerlab: per-kind confirm and default_confirm reach the column
clab_root = Path(tempfile.mkdtemp())
(clab_root / "t" / "clab-t").mkdir(parents=True)
(clab_root / "t" / "clab-t" / "ansible-inventory.yml").write_text("""all:
  children:
    cisco_xrd:
      vars: {ansible_user: clab, ansible_password: clab@123}
      hosts: {clab-t-xrd1: {ansible_host: 172.20.20.2}}
    fortinet_fortigate:
      vars: {ansible_user: admin, ansible_password: x}
      hosts: {clab-t-fgt1: {ansible_host: 172.20.20.9}}
    linux:
      hosts: {clab-t-srv: {ansible_host: 172.20.20.5}}
""")
clab_inv = clab_root / "inventory.yaml"
clab_inv.write_text("""devices: {}
containerlab:
  default_access: rw
  default_confirm: totp
  kinds:
    cisco_xrd: {confirm: off}
    linux: {access: ro}
  credentials:
    linux: {username: u, password: p}
""")
orig_inventory = main.inventory
main.inventory = Inventory(clab_inv, str(clab_root))
main.approver = Approver(secret=secret, mode="off")     # global off: default_confirm must win
assert confirm_col(c.get("/list_devices", headers=H).text) == {"t-xrd1": "off", "t-fgt1": "totp", "t-srv": "-"}
main.inventory = orig_inventory
_m.check_devices = orig_check
print("LIST_DEVICES CONFIRM COLUMN OK")
