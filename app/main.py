# SPDX-FileCopyrightText: 2026 Stephan Baenisch
# SPDX-License-Identifier: Apache-2.0
"""wirehand: SSH-backed device analysis & change tool for LLM front-ends.

Exposed as an OpenAPI tool server. Register http://host.docker.internal:8110
in Open WebUI (Admin -> Settings -> External Tools) and in Onyx (Actions ->
OpenAPI schema). Auth: `Authorization: Bearer <WIREHAND_API_KEY>`.

Design rules (see README):
  * few tools, flat string arguments, plain-text responses
  * read path is always safe: hard refusals + blocklist, allow-list only on
    shell-like (Linux) devices, no privilege escalation
  * every write is two-stage (propose_change / rollback_change -> human
    approval -> confirm_change), and the approval is given outside the chat, for
    one change, on a page the model has no access to (app/approval_page.py),
    unless confirmation is switched off
  * output capped (~20k tokens) with server-side regex filter
"""
from __future__ import annotations

import logging
import os
import threading
from concurrent.futures import Future, TimeoutError as FutureTimeout
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field

from . import approval_page, platforms, safety
from .approval import Approver
from .inventory import Inventory
from .login import LocalLogin, SessionStore
from .safety import DEFAULT_MAX_OUTPUT_CHARS, check_read_command, filter_lines, split_commands, truncate
from . import state
from .state import ChangeStore, PendingChange, audit, read_audit
from .platforms import pending_prompt
from . import transport
from .transport import (AuthError, Budget, ConfigRejected, DeadlineExceeded, DeviceBusy, OutcomeUnknown, Pool,
                        check_devices)

logging.basicConfig(level=os.environ.get("WIREHAND_LOG_LEVEL", "INFO"), format="%(asctime)s %(name)s %(levelname)s %(message)s")
log = logging.getLogger("wirehand")

API_KEY = os.environ.get("WIREHAND_API_KEY", "")
MAX_OUT = int(os.environ.get("WIREHAND_MAX_OUTPUT_CHARS", DEFAULT_MAX_OUTPUT_CHARS))
# Overall time limit per tool call, in seconds. The front-end's own tool timeout
# must be longer, or it gives up first and never sees the 504.
DEADLINE_READ = float(os.environ.get("WIREHAND_DEADLINE_READ", "60"))        # run_read, get_facts, create_snapshot
DEADLINE_CONFIRM = float(os.environ.get("WIREHAND_DEADLINE_CONFIRM", "60"))  # confirm_change: snapshot + change
PRUNE_INTERVAL = 86400   # seconds between snapshot cleanups (also at startup and after every snapshot)

inventory = Inventory()
pool = Pool()
changes = ChangeStore()
approver = Approver()
login = LocalLogin()              # who may open the approval page
sessions = SessionStore()


@asynccontextmanager
async def lifespan(app: FastAPI):
    if not API_KEY:
        log.warning("WIREHAND_API_KEY is empty - API is unauthenticated!")
    if approver.mode_invalid:
        log.warning("WIREHAND_CONFIRM_MODE is not 'totp' or 'off' - falling back to 'totp'")
    if approver.mode == "totp" and not approver.configured:
        log.warning("confirm_change will REFUSE every change: %s", approver.setup_hint())
    elif approver.mode == "off":
        log.warning("WIREHAND_CONFIRM_MODE=off - the model can apply its own proposals without a human")
    else:
        log.info("changes require approval on the approval page (WIREHAND_CONFIRM_MODE=totp)")
    if approver.mode == "totp" and not login.configured:
        log.warning("confirm_change will REFUSE every change: %s", login.setup_hint())
    if approver.mode == "totp" and not approval_page.BASE_URL:
        log.warning("WIREHAND_APPROVAL_URL is not set - tool answers cannot contain a working link to the approval page")
    plats = platforms.registry()   # raises PlatformError -> startup fails, which is the point
    log.info("platforms: %s (%s)", plats.summary(), plats.path)
    rules = safety.rules()   # raises RuleError -> startup fails, which is the point
    log.info("read-path safety rules: %s (%s)", rules.summary(), rules.path)
    for step, value, deadline, dname in _step_limits():
        if value >= deadline:
            log.warning("%s=%gs is not below %s=%gs: that step never ends on its own timeout, the "
                        "deadline cuts it off (504) instead", step, value, dname, deadline)
    log.info("loaded %d devices (inventory.yaml=%s, containerlab=%s)", len(inventory.all()), inventory.path, inventory.clab_dir or "off")
    log.info("snapshot retention: %s (WIREHAND_SNAPSHOT_KEEP / _MAX_AGE_DAYS / _UNAPPLIED_DAYS)",
             state.retention_summary())
    if not state.SNAPSHOT_KEEP and not state.SNAPSHOT_MAX_AGE_DAYS:
        log.warning("WIREHAND_SNAPSHOT_KEEP=0 and WIREHAND_SNAPSHOT_MAX_AGE_DAYS=0 - snapshots of applied "
                    "changes are never removed and grow without limit")
    _prune("startup")
    stop = threading.Event()
    pruner = threading.Thread(target=_prune_daily, args=(stop,), daemon=True, name="wirehand-prune")
    pruner.start()
    yield
    stop.set()
    pruner.join(timeout=5)
    pool.close_all()


def _prune(when: str) -> None:
    try:
        removed = changes.prune()
    except Exception:
        log.exception("snapshot cleanup (%s) failed", when)
        return
    if removed:
        log.info("snapshot cleanup (%s): removed %d snapshot(s)", when, len(removed))


def _prune_daily(stop: threading.Event) -> None:
    while not stop.wait(PRUNE_INTERVAL):
        _prune("daily")


# Also the start of the description: Open WebUI shows that on mouse-over in the
# chat's tool selection, so users see which version they are talking to.
VERSION = "0.8.0"

app = FastAPI(
    title="wirehand",
    version=VERSION,
    license_info={"name": "Apache-2.0", "identifier": "Apache-2.0"},
    description=(
        f"wirehand {VERSION} - Tools to inspect and configure Linux servers and network devices "
        "(Cisco IOS/IOS-XR, Huawei VRP, FortiGate, ...) over SSH. Device names come "
        "from list_devices. Read tools are safe to call freely. Configuration changes "
        "require propose_change followed by human approval and confirm_change."
    ),
    lifespan=lifespan,
)

# Browsers (Open WebUI / Onyx front-end) fetch /openapi.json directly and send a
# CORS preflight first -> without this every OPTIONS request returns 405.
# Not for the approval page, which no other origin may read.
app.add_middleware(
    approval_page.ApiOnlyCORSMiddleware,
    allow_origins=[o.strip() for o in os.environ.get("WIREHAND_CORS_ORIGINS", "*").split(",") if o.strip()],
    allow_methods=["*"],
    allow_headers=["*"],   # Open WebUI sends extra headers in the preflight; auth is enforced separately
)


def auth(authorization: Annotated[str | None, Header()] = None):
    if not API_KEY:
        return
    if authorization != f"Bearer {API_KEY}":
        raise HTTPException(401, "invalid or missing bearer token")


def _device(name: str):
    try:
        return inventory.get(name.strip())
    except KeyError as exc:
        raise HTTPException(404, str(exc))


def _filtered(text: str, flt: str = "", context: int = 0) -> str:
    """The `filter` / `context` semantics of run_read, for any text."""
    return filter_lines(text, flt, context) if flt else text


def _fmt(device: str, results: list[tuple[str, str]], flt: str = "", context: int = 0) -> str:
    blocks = []
    for cmd, out in results:
        blocks.append(f"=== {device} : {cmd} ===\n{_filtered(out, flt, context).rstrip()}\n")
    return truncate("\n".join(blocks), MAX_OUT)


def _step_limits():
    """(step name, step seconds, deadline seconds, deadline name): every step
    limit should be below the deadline it runs under."""
    t = transport
    return [
        ("WIREHAND_CMD_TIMEOUT", t.CMD_TIMEOUT, DEADLINE_READ, "WIREHAND_DEADLINE_READ"),
        ("WIREHAND_CMD_TIMEOUT", t.CMD_TIMEOUT, DEADLINE_CONFIRM, "WIREHAND_DEADLINE_CONFIRM"),
        ("WIREHAND_CHANGE_CMD_TIMEOUT", t.CHANGE_CMD_TIMEOUT, DEADLINE_CONFIRM, "WIREHAND_DEADLINE_CONFIRM"),
    ] + [("WIREHAND_LOCK_WAIT", t.LOCK_WAIT, d, n) for d, n in (
        (DEADLINE_READ, "WIREHAND_DEADLINE_READ"), (DEADLINE_CONFIRM, "WIREHAND_DEADLINE_CONFIRM"))]


class ToolTimeout(Exception):
    """The device work of a tool call did not finish within its deadline."""
    def __init__(self, budget: Budget):
        super().__init__(f"deadline of {budget.seconds:g}s reached")
        self.seconds, self.elapsed, self.device = budget.seconds, budget.elapsed(), budget.device


def _within(seconds: float, work):
    """Run work(budget) in a worker thread and wait at most `seconds` for it.

    On timeout the connection the worker is using is force-closed (Pool.abort),
    so the worker fails, frees the device's lock and ends; the caller gets
    ToolTimeout. Exceptions from the worker are re-raised here unchanged."""
    budget = Budget(seconds)
    fut: Future = Future()

    def runner():
        try:
            fut.set_result(work(budget))
        except BaseException as exc:
            fut.set_exception(exc)
    threading.Thread(target=runner, daemon=True, name="wirehand-call").start()
    try:
        return fut.result(timeout=seconds)
    except (FutureTimeout, DeadlineExceeded):
        pool.abort(budget)
        raise ToolTimeout(budget) from None


def _read_timeout(t: ToolTimeout, dev, tool: str, **fields) -> HTTPException:
    name = t.device or dev.name
    audit("read_timeout", name, tool=tool, seconds=round(t.elapsed, 1), **fields)
    return HTTPException(504, (
        f"TIMED OUT on {name} after {t.elapsed:.1f}s (deadline {t.seconds:g}s). Nothing was "
        f"changed - this tool only reads. The connection was closed; the next call reconnects. "
        f"Check the device with list_devices(check=true), or use a narrower command or a filter, "
        f"before retrying."))


def _require_reachable(dev, tool: str) -> None:
    """Staging sends nothing to the device, so a dead one would only be noticed
    in confirm_change - after the user has already approved the change."""
    if check_devices([dev]).get(dev.name):
        return
    audit("device_unreachable", dev.name, tool=tool)
    raise HTTPException(502, (
        f"{dev.name} does not answer on its SSH port ({dev.host}:{dev.port}). Nothing was staged and "
        f"nothing was applied - there is no change ID. Tell the user; check the device with "
        f"list_devices(check=true) before calling {tool} again."))


def _busy(dev, exc: DeviceBusy, **fields) -> HTTPException:
    audit("device_busy", dev.name, **fields)
    return HTTPException(409, str(exc))


NO_SNAPSHOT = ("No config snapshot: this platform has none. Backups are part of the change itself - "
               "include them in it, e.g. 'sudo cp /etc/x /etc/x.bak'.")


def _snapshot_plan(dev) -> str:
    """What the staging answer says about the snapshot."""
    if not dev.platform.snapshot:
        return NO_SNAPSHOT
    return "confirm_change saves a configuration snapshot right before it applies this."


def _snapshot_before(dev, pc, budget: Budget) -> None:
    """Save the configuration a change is about to replace. Runs inside
    pool.hold(), so it is exactly the configuration the change is applied to.
    Platforms without a snapshot command (Linux) save nothing at all."""
    if not dev.platform.snapshot:
        return
    text = pool.snapshot(dev, budget=budget)
    path = changes.save_snapshot(dev.name, text, "snapshot_saved", code=pc.code, mode=pc.mode)
    try:
        budget.require()
    except DeadlineExceeded:
        changes.discard_snapshot(dev.name, path)     # no time left to send the change
        raise
    pc.snapshot_path = str(path)


def _still_staged(pc) -> str:
    """The end of every answer to a confirm_change that sent nothing and put the
    change back. An approval is kept, see ChangeStore.restore()."""
    again = ("The user's approval is kept, because nothing was sent: no new approval is needed. "
             if pc.approved else "")
    return (f"NOT APPLIED. The change is still staged as {pc.code} until it expires. {again}"
            f"Tell the user; once the cause is gone, call confirm_change again.")


def _not_sent(dev, pc, status: int, why: str) -> HTTPException:
    """confirm_change failed before the change was sent (connecting, or the
    snapshot): the device is unchanged and the change goes back on stage."""
    changes.restore(pc)
    audit("confirm_not_sent", dev.name, code=pc.code, mode=pc.mode, error=why)
    return HTTPException(status, (
        f"{why}. Nothing of the change was sent to {dev.name}: wirehand does not change a device it cannot "
        f"connect to or save the configuration of first. Check it with list_devices(check=true). "
        f"{_still_staged(pc)}"))


def _before(dev, pc, what: str = "this change") -> str:
    """Where the configuration from before a change is, for confirm_change answers."""
    if not pc.snapshot_path:
        return f"There is no configuration snapshot from before {what} on this platform."
    name = Path(pc.snapshot_path).stem
    return (f"The configuration from before {what} was saved as snapshot {name}: "
            f"get_snapshot(device='{dev.name}', name='{name}').")


def _rejected_text(dev, pc, exc: ConfigRejected) -> str:
    """confirm_change answer when the device rejected a line. Never 'APPLIED':
    the change stopped at that line and was neither committed nor saved."""
    n, total = exc.index + 1, len(exc.lines)
    sent = exc.lines[:exc.index]
    head = f"line {n} of {total} ({exc.line!r}) was rejected by the device: {exc.error}"
    if exc.state == "discarded":
        what = (f"NOT APPLIED on {dev.name}: {head}. Nothing was committed - the lines sent before it "
                f"were discarded, the device is unchanged.")
    elif exc.state == "unverified":
        what = (f"NOT APPLIED on {dev.name}: {head}. Nothing was committed, but wirehand could not "
                f"verify that the uncommitted lines were discarded (the session was closed). Check "
                f"with run_read that the configuration is unchanged before proposing again.")
    elif exc.state == "nothing":
        what = f"NOT APPLIED on {dev.name}: {head}. It was the first line; nothing was sent after it."
    elif dev.platform.finish == "none":
        what = (f"PARTIALLY APPLIED on {dev.name}: {head}. This device applies and saves every entry as "
                f"soon as it is complete, so what the {len(sent)} line(s) before it completed IS ACTIVE "
                f"AND SAVED; the unfinished entry was discarded and the lines after it were not sent. "
                f"Tell the user, check the result with run_read, and propose a corrective change (or the "
                f"missing lines) - {_before(dev, pc)}")
    else:
        what = (f"PARTIALLY APPLIED on {dev.name}: {head}. The {len(sent)} line(s) before it ARE ACTIVE "
                f"in the running configuration but were NOT saved; the lines after it were not sent. "
                f"Tell the user, and propose a corrective change (or the missing lines) - "
                f"{_before(dev, pc)}")
    if pc.mode == "rollback":
        parts = [what, f"The rollback did not run and the change ID {pc.code} is used up. Report the "
                       f"device's error to the user."]
    else:
        parts = [what, f"The change ID {pc.code} is used up; fix the change and stage it again with "
                       f"propose_change."]
    if dev.platform.error_hint and pc.mode != "rollback":
        parts.append(f"Hint: {dev.platform.error_hint}")
    return " ".join(parts) + f"\n\n{truncate(exc.output, 4000)}"


def _next_step(dev, pc) -> str:
    """What the model must do to get the staged change applied. In totp mode it
    cannot do it alone, and the text says so in the imperative the small models
    actually follow - the old 'Ask the user to approve. Then call confirm_change'
    was read by some as 'call confirm_change now'. In off mode nothing enforces a
    human step, so the text does not pretend one exists."""
    if not approver.requires_approval(dev.confirm):
        return (f"Show the preview above to the user. If the user agrees in the chat, apply it "
                f"with confirm_change(code='{pc.code}'). No authenticator code is needed for this device.")
    return (
        f"STOP HERE and do not call any tool now. A human must approve this change outside the chat, on "
        f"wirehand's approval page: {approval_page.link(pc.code)}\n"
        f"Show the user the preview, the change ID {pc.code} and this link, unchanged, and ask them to approve "
        f"it there and then to reply here, e.g. 'approved'. Never ask for a 6-digit authenticator code: "
        f"it belongs on that page only, and a code sent in the chat approves nothing.\n"
        f"AFTER the user's reply, call confirm_change(code='{pc.code}') and then verify the result with run_read."
    )


def _target(dev) -> str:
    """Platform and address of a device. Stored with a staged change, so that it
    is not applied to another box that has got the same name in the meantime."""
    return f"{dev.device_type}, {dev.host}:{dev.port}"


def _needs_page_approval(pc: PendingChange) -> bool:
    """Does the device of a staged change need an approval right now? Also yes
    if the device is gone from the inventory."""
    try:
        return approver.requires_approval(inventory.get(pc.device).confirm)
    except KeyError:
        return True


def _require_approval(dev, pc: PendingChange) -> None:
    """HTTPException unless this change may be applied: the user has approved
    exactly this one on the approval page, or its device needs no approval."""
    if pc.approved or not approver.requires_approval(dev.confirm):
        return
    # Fail closed: without a login or a secret nobody can approve anything.
    for part in (approver, login):
        if not part.configured:
            audit("confirm_denied", dev.name, code=pc.code, reason="approval not configured")
            raise HTTPException(503, f"NOT APPLIED - {part.setup_hint()}")
    audit("confirm_denied", dev.name, code=pc.code, reason="not approved on the approval page")
    raise HTTPException(403, (
        f"NOT APPLIED - the user has not approved change {pc.code} on wirehand's approval page. A reply or a "
        f"code in the chat approves nothing. The change is still staged as {pc.code} until it expires. Give "
        f"the user this link: {approval_page.link(pc.code)}\n"
        f"Then stop and wait. Do not call confirm_change again until the user says that they have approved "
        f"it there, and never ask for a 6-digit code."))


def _confirm_label(dev) -> str:
    """The effective approval mode for list_devices: '-' for read-only devices,
    otherwise 'totp' or 'off' after the device > containerlab > global resolution.
    A totp device with a missing/broken secret still says 'totp' (fail-closed)."""
    if not dev.writable:
        return "-"
    return "totp" if approver.requires_approval(dev.confirm) else "off"


# ---------------------------------------------------------------- tools ---

@app.get("/list_devices", operation_id="list_devices", response_class=PlainTextResponse,
         summary="List all devices you may work with",
         description=(
             "Returns device names, platform and access level (ro = read only, rw = changes allowed). "
             "CONFIRM says what applying a change needs: totp = the user must approve it on wirehand's "
             "approval page, outside the chat; off = no approval page needed; confirm_change "
             "only needs the change ID; "
             "- = read-only device. "
             "Call this first if you do not know the exact device name. "
             "With check=true, also tests which devices are currently reachable from the wirehand "
             "host (TCP connect to the SSH port; verifies network path, not credentials) and adds "
             "a STATE column: up / DOWN / 'up?' (ambiguous - several devices share that management "
             "IP; read and relay the WARNING at the end of the output in that case). "
             "Examples: list_devices() | list_devices(check=true) - 'which devices are up right now?'"
         ), dependencies=[Depends(auth)])
def list_devices(
    refresh: bool = Query(False, description="Re-read inventory.yaml and safety.yaml and rescan containerlab labs now"),
    check: bool = Query(False, description="Also check reachability (SSH port) of every device"),
) -> str:
    if refresh:
        inventory.reload()
        safety.reload()
    devs = inventory.all()
    # containerlab names are <lab>-<node> and easily exceed 24 characters; a fixed
    # width would shift every column of those rows.
    w = max([24] + [len(d.name) for d in devs])
    if not check:
        rows = [f"{d.name:<{w}} {d.device_type:<14} {d.access:<3} {_confirm_label(d):<7} {d.host:<15} {d.description}"
                for d in devs]
        return f"{'NAME':<{w}} PLATFORM       ACC CONFIRM MGMT-IP         DESCRIPTION\n" + "\n".join(rows)
    state = check_devices(devs)
    # Several containerlab labs share the default management subnet (172.20.20.0/24),
    # so the same IP can appear in more than one lab's inventory. A TCP probe cannot
    # tell WHICH lab answered -> mark those entries instead of claiming certainty.
    by_host: dict[str, list[str]] = {}
    for d in devs:
        by_host.setdefault(d.host, []).append(d.name)
    shared = {h: names for h, names in by_host.items() if len(names) > 1}

    rows = []
    for d in devs:
        if not state.get(d.name):
            st = "DOWN"
        elif d.host in shared:
            st = "up?"
        else:
            st = "up"
        rows.append(f"{d.name:<{w}} {d.device_type:<14} {d.access:<3} {_confirm_label(d):<7} {st:<5} {d.host:<15} {d.description}")
    up = sum(1 for v in state.values() if v)
    audit("check_devices", "", up=up, total=len(devs), shared_ips=len(shared))

    out = (f"{'NAME':<{w}} PLATFORM       ACC CONFIRM STATE MGMT-IP         DESCRIPTION\n"
           + "\n".join(rows)
           + f"\n\n{up}/{len(devs)} devices answered on the SSH port "
             "(checked from the wirehand host; this tests the network path, not the credentials).")
    # Only an IP that answered is ambiguous: if it did not, every device behind it
    # is down and 'DOWN' is the truth, whichever lab the name belongs to.
    ambiguous = {h: n for h, n in shared.items() if any(state.get(x) for x in n)}
    if ambiguous:
        groups = "; ".join(f"{h} -> {', '.join(sorted(n))}" for h, n in sorted(ambiguous.items()))
        out += (
            "\n\nWARNING - ambiguous results, marked 'up?':\n"
            f"These devices share a management IP: {groups}\n"
            "containerlab gives every lab the same default management subnet "
            "(172.20.20.0/24), so nodes of different labs can end up with identical IPs. "
            "A reachable IP may therefore belong to a DIFFERENT lab than the name suggests, "
            "and a node shown as 'up?' may in fact be down. Tell the user: give each lab its "
            "own subnet in its .clab.yml, e.g.\n"
            "  mgmt:\n"
            "    network: clab-<labname>\n"
            "    ipv4-subnet: 172.20.30.0/24\n"
            "and remove stale lab folders of labs that are no longer deployed "
            "(destroy with --cleanup)."
        )
    return out


@app.get("/get_facts", operation_id="get_facts", response_class=PlainTextResponse,
         summary="One-call health/overview bundle for a device",
         description=(
             "Runs a fixed set of overview commands (version, interfaces, routing summary, "
             "neighbors, recent log) and returns them together. Use this as the FIRST step of "
             "any analysis instead of running the commands one by one. "
             "Example: get_facts(device='r1')"
         ), dependencies=[Depends(auth)])
def get_facts(device: str = Query(..., description="Device name from list_devices")) -> str:
    dev = _device(device)
    cmds = list(dev.platform.facts)
    try:
        res = _within(DEADLINE_READ, lambda b: pool.run(dev, cmds, budget=b))
    except ToolTimeout as t:
        raise _read_timeout(t, dev, "get_facts")
    except AuthError as exc:
        audit("auth_failed", dev.name)
        raise HTTPException(401, str(exc))
    except DeviceBusy as exc:
        raise _busy(dev, exc, tool="get_facts")
    except RuntimeError as exc:
        raise HTTPException(502, str(exc))
    audit("get_facts", dev.name)
    return _fmt(dev.name, res)


@app.get("/run_read", operation_id="run_read", response_class=PlainTextResponse,
         summary="Run read-only show/display/get/cat/grep commands on one or more devices",
         description=(
             "Executes commands in exec mode and returns the raw output. Safe to call repeatedly. "
             "Write commands (configure, commit, rm, systemctl restart, sudo, ...) are refused here - "
             "use propose_change for those. On Linux devices only known read-only commands run at all "
             "(cat, grep, ls, ip, ss, systemctl status, journalctl, docker ps, ...); anything else is "
             "refused even if it looks harmless, so do not try to work around it - use propose_change. "
             "Put several commands on separate lines or separate them with ';'. "
             "Several devices: comma-separated names. "
             "For long outputs (show running-config, large logs) ALWAYS set filter to a regex so "
             "only matching lines are returned; use context to include surrounding lines. "
             "Examples: "
             "run_read(device='r1', commands='show bgp summary') | "
             "run_read(device='r1', commands='show running-config', filter='interface Gig|description', context=2) | "
             "run_read(device='srv1,srv2', commands='df -h; free -m') | "
             "run_read(device='srv1', commands='journalctl -u nginx -n 200 --no-pager', filter='error|fail')"
         ), dependencies=[Depends(auth)])
def run_read(
    device: str = Query(..., description="Device name, or several names separated by commas"),
    commands: str = Query(..., description="One command per line, or ';'-separated"),
    filter: str = Query("", description="Optional case-insensitive regex; only matching lines are returned"),
    context: int = Query(0, ge=0, le=20, description="Lines of context around each filter match"),
) -> str:
    cmds = split_commands(commands)
    if not cmds:
        raise HTTPException(400, "no commands given")
    names = [n.strip() for n in device.split(",") if n.strip()]
    if not names:
        raise HTTPException(400, "no device given")
    # Resolve every device BEFORE running anything: an unknown name in a list
    # must not leave the earlier devices already executed. What counts as a safe
    # read depends on the platform - a Linux shell needs the strict allow-list,
    # a vendor exec view does not - so check each command per target device type.
    devs = [_device(n) for n in names]
    refused = [(d.name, c, v.reason) for d in devs for c in cmds
               if not (v := check_read_command(c, d.device_type)).allowed]
    if refused:
        msg = "; ".join(f"{d}: '{c}': {r}" for d, c, r in refused)
        raise HTTPException(403, f"refused on read path: {msg}")

    def work(budget):
        out = []
        for dev in devs:
            try:
                res = pool.run(dev, cmds, budget=budget)
            except DeadlineExceeded:
                raise
            except AuthError as exc:
                audit("auth_failed", dev.name, commands=cmds)
                out.append(f"=== {dev.name} ===\n[{exc}]\n")
                continue
            except DeviceBusy as exc:
                if len(devs) == 1:
                    raise _busy(dev, exc, tool="run_read")
                audit("device_busy", dev.name, tool="run_read")
                out.append(f"=== {dev.name} ===\n[{exc}]\n")
                continue
            except RuntimeError as exc:
                out.append(f"=== {dev.name} ===\n[connection error - device unreachable or not "
                           f"responding: {exc}. Verify with list_devices(check=true) before retrying.]\n")
                audit("run_read_error", dev.name, commands=cmds, error=str(exc))
                continue
            audit("run_read", dev.name, commands=cmds, filter=filter)
            out.append(_fmt(dev.name, res, filter, context))
        return out

    try:
        out = _within(DEADLINE_READ, work)
    except ToolTimeout as t:
        raise _read_timeout(t, devs[0], "run_read", commands=cmds)
    return truncate("\n".join(out), MAX_OUT)


class ProposeIn(BaseModel):
    device: str = Field(..., description="Device name (must have access=rw)")
    config: str = Field(..., description=(
        "Configuration lines, ONE PER LINE, exactly as typed on the device. "
        "Cisco/Huawei/Arista/Junos: config-mode lines only (no 'configure terminal', no 'commit' - "
        "the tool adds them). "
        "Huawei: indent sub-view lines by one space per level, as in 'display current-configuration' "
        "(e.g. 'interface LoopBack1\\n description x\\ninterface LoopBack2') - the tool inserts the "
        "'quit' lines the device needs between views, and the preview shows them. "
        "FortiGate: full section blocks INCLUDING 'config ...', 'next' and 'end' lines, e.g. "
        "'config system global\\nset lldp-reception enable\\nset lldp-transmission enable\\nend' "
        "(missing 'end' lines are appended automatically). "
        "Linux: shell commands run sequentially; prefix with 'sudo' if root is required."))
    reason: str = Field("", description="Short human-readable purpose, goes into the audit log")
    mode: str = Field("config", description=(
        "config (default): configuration lines applied in config/system view and committed/saved. "
        "exec: operational maintenance commands run in user/exec view WITHOUT entering config mode - "
        "use this for reset/clear/process-restart commands (e.g. Huawei 'reset ospf process 1', "
        "Cisco 'clear bgp ipv4 unicast *'). Both modes are only staged here and applied via confirm_change."))


@app.post("/propose_change", operation_id="propose_change", response_class=PlainTextResponse,
          summary="Stage a configuration change (does NOT apply it)",
          description=(
              "Step 1 of 2 for any change. Shows a preview and returns a 6-character change ID. "
              "NOTHING is applied yet. No snapshot is needed first: confirm_change saves one itself. "
              "Show the preview to the user. If the response contains a link to the approval page, pass "
              "it on and STOP: wait for the user's reply, then call confirm_change with the change ID "
              "and verify the result with run_read. Never ask for an authenticator code in the chat. "
              "Whether an approval is needed depends on the device's CONFIRM mode (see list_devices); "
              "the response says which. "
              "Change IDs are single-use and expire after 10 minutes. "
              "Examples: propose_change(device='r1', config='interface Loopback10\\n description test\\n ipv4 address 10.0.0.10/32', reason='add test loopback') | "
              "maintenance: propose_change(device='ne1', config='reset ospf process 1', mode='exec', reason='restart OSPF after area change')"
          ), dependencies=[Depends(auth)])
def propose_change(body: ProposeIn) -> str:
    dev = _device(body.device)
    if not dev.writable:
        raise HTTPException(403, f"device '{dev.name}' is read-only (access=ro)")
    plat = dev.platform
    lines = [ln.rstrip() for ln in body.config.splitlines() if ln.strip() and not ln.strip().startswith(plat.comment_prefixes)]
    if not lines:
        raise HTTPException(400, "config is empty")
    if body.mode not in ("config", "exec"):
        raise HTTPException(400, "mode must be 'config' or 'exec'")
    dropped: list[str] = []
    added: dict[int, str] = {}
    if body.mode == "config":
        refused = plat.refused_lines(lines)      # change.refuse_in_config
        if refused:
            raise HTTPException(400, f"do not include {refused} - {plat.refuse_reason}")
        # A closing 'end'/'return' is what models habitually add; on platforms that
        # commit, leaving config mode with uncommitted changes makes the device ask
        # a question the commit step then stumbles over. The tool leaves config
        # mode itself, so the line is dropped - and the preview says so.
        lines, dropped = plat.split_trailing(lines)
        if not lines:
            raise HTTPException(400, f"config is empty once {dropped} is dropped - the tool leaves config mode itself")
        # In the middle of a change the same line leaves config mode with the change
        # uncommitted; the device then asks whether to commit and the session hangs.
        misplaced = plat.misplaced_lines(lines)
        if misplaced:
            raise HTTPException(400, (
                f"{misplaced} is only allowed as the last line - in the middle of a change it leaves "
                f"config mode with the change uncommitted. Remove it (the tool leaves config mode "
                f"itself), or split the change into separate propose_change calls"))
        # Huawei mmi-mode: an indented change that moves on from a sub-view without
        # 'quit' gets it inserted (change.close_views), so the staged lines - and the
        # preview - are what will be sent. A flat change is left as it is;
        # confirm_change leaves a view where the device rejects a line.
        lines, added = plat.close_views(lines)
        if plat.balance_end:
            # FortiOS applies a section only at 'end' - balance missing ends automatically.
            opens = sum(1 for ln in lines if ln.strip().lower().startswith("config "))
            ends = sum(1 for ln in lines if ln.strip().lower() == "end")
            if opens > ends:
                lines = lines + ["end"] * (opens - ends)

    _require_reachable(dev, "propose_change")

    # Preview: ALWAYS the exact lines that will be sent. (An earlier version diffed
    # against a snapshot's line-set; on hierarchical configs the same 'set ...' line can
    # exist under a different section, which made the preview claim changes were
    # already present. Honest beats clever here.)
    notes: list[str] = []
    if body.mode == "exec":
        preview = "Maintenance commands (user/exec view):\n" + "\n".join(f"  > {ln}" for ln in lines)
    elif plat.shell:
        preview = "Commands to run:\n" + "\n".join(f"  $ {ln}" for ln in lines)
    else:
        preview = "Configuration lines to send:\n" + "\n".join(
            f"  + {ln}" + (f"   (added: leaves {added[i]!r})" if i in added else "")
            for i, ln in enumerate(lines))
        if added:
            notes.append(f"({len(added)} '{plat.close_cmd}' line(s) added - this device rejects a line "
                         f"that does not belong to the current view)")
        if plat.retry_rx and len(lines) > 1:
            notes.append(f"(if the device does not know a line inside a sub-view, wirehand leaves the view "
                         f"with '{plat.close_cmd}' and sends the line again - the result lists every one)")
        if dropped:
            notes.append(f"(dropped from the end: {', '.join(repr(d) for d in dropped)} - "
                         f"the tool leaves config mode itself)")
        preview = "\n".join([preview, *notes])
        notes.append("(around these lines wirehand sends what the platform needs to enter configuration "
                     "mode and to commit or save)")
    pc = changes.create(dev.name, lines, preview, mode=body.mode, target=_target(dev), reason=body.reason, notes=notes)
    audit("propose_change", dev.name, code=pc.code, lines=lines, reason=body.reason, mode=body.mode)
    return (
        f"STAGED, NOT APPLIED. Change ID: {pc.code}  (device {dev.name}, expires in 10 min)\n"
        f"{_snapshot_plan(dev)}\n\n{preview}\n\n"
        + _next_step(dev, pc)
    )


@app.post("/confirm_change", operation_id="confirm_change", response_class=PlainTextResponse,
          summary="Apply a previously staged change",
          description=(
              "Step 2 of 2. Applies the staged change identified by the change ID from propose_change "
              "or rollback_change: saves a snapshot of the current configuration, then sends the "
              "change, commits/saves it and returns the device output. If the snapshot fails, nothing "
              "is applied. Most devices additionally require that the USER has approved this change on "
              "wirehand's approval page. Call this tool only after the user has replied to your proposal. "
              "Without the approval it answers 403 with the link to the page and the change stays "
              "staged: pass the link on and wait, do not retry on your own. There is no place for an "
              "authenticator code here - never ask for one. Afterwards verify the result with run_read. "
              "Example: confirm_change(code='A1B2C3')"
          ), dependencies=[Depends(auth)])
def confirm_change(
    code: str = Query(..., min_length=6, max_length=6, description="6-character change ID from propose_change / rollback_change"),
) -> str:
    # peek, not pop: a missing approval must not throw the staged change away.
    try:
        pc = changes.peek(code)
    except KeyError as exc:
        raise HTTPException(404, str(exc))
    dev = _device(pc.device)
    if not dev.writable:
        raise HTTPException(403, f"device '{dev.name}' is read-only (access=ro)")
    if pc.target != _target(dev):
        audit("confirm_denied", dev.name, code=pc.code, reason="device changed after staging")
        raise HTTPException(409, (
            f"NOT APPLIED - '{dev.name}' is a different device now ({_target(dev)}) than when the change was "
            f"staged ({pc.target}). Nothing was sent. Tell the user and stage the change again."))
    _require_approval(dev, pc)
    try:
        pc = changes.pop(code)   # single use; consumed only once the approval holds
    except KeyError as exc:
        raise HTTPException(404, str(exc))
    sending = threading.Event()     # not set = the device has not seen any of the change

    def work(budget):
        with pool.hold(dev, budget):
            _snapshot_before(dev, pc, budget)
            sending.set()
            return apply(budget)

    def apply(budget):
        if pc.mode == "rollback" and dev.platform.rollback_in_config:
            return pool.configure(dev, list(pc.lines), commit=True, budget=budget)
        if pc.mode in ("exec", "rollback"):
            # prompts="yes": a human approved this operation, so a device that asks
            # "Continue? [Y/N]" gets its answer instead of stalling the session.
            # idempotent=False: never re-send a change command after an error.
            res = pool.run(dev, list(pc.lines), timeout=transport.CHANGE_CMD_TIMEOUT, prompts="yes",
                           idempotent=False, budget=budget)
            return "\n".join(f"> {c}\n{o}" for c, o in res)
        return pool.configure(dev, list(pc.lines), commit=dev.platform.commits, budget=budget)

    try:
        out = _within(DEADLINE_CONFIRM, work)
    except ToolTimeout as t:
        if not sending.is_set():
            # Safe to say: past the deadline no step starts any more (Budget.require).
            raise _not_sent(dev, pc, 504, f"TIMED OUT on {dev.name} after {t.elapsed:.1f}s (deadline {t.seconds:g}s) "
                                          f"while connecting or taking the configuration snapshot")
        # No automatic rollback: wirehand cannot tell what the device did, and
        # undoing a change that never landed is a change of its own.
        audit("confirm_timeout", dev.name, code=pc.code, mode=pc.mode, seconds=round(t.elapsed, 1))
        raise HTTPException(504, (
            f"OUTCOME UNKNOWN on {dev.name} after {t.elapsed:.1f}s (deadline {t.seconds:g}s). The "
            f"change may or may not have been applied. Do NOT retry: the change ID {code} is used up and "
            f"the staged change is gone. Verify the current state with run_read and report it to the "
            f"user. {_before(dev, pc)}"))
    except AuthError as exc:
        audit("auth_failed", dev.name, code=pc.code)
        raise HTTPException(401, (
            f"{exc}\nNOT APPLIED. The change ID {pc.code} is used up: once the credentials are corrected, "
            f"stage the change again."))
    except DeviceBusy as exc:
        # Nothing was sent: the change is staged again under the same change ID. A
        # snapshot taken before the device refused config mode belongs to no change.
        if pc.snapshot_path:
            changes.discard_snapshot(dev.name, Path(pc.snapshot_path))
            pc.snapshot_path = ""
        changes.restore(pc)
        audit("device_busy", dev.name, tool="confirm_change", code=pc.code)
        raise HTTPException(409, f"{exc} {_still_staged(pc)}")
    except ConfigRejected as exc:
        audit("confirm_rejected", dev.name, code=pc.code, line=exc.index + 1, rejected=exc.line,
              error=exc.error, state=exc.state, saved=dev.platform.finish == "none")
        raise HTTPException(422, _rejected_text(dev, pc, exc))
    except OutcomeUnknown as exc:
        # Something went wrong after the change reached the device: it may or may
        # not have been applied. Saying "APPLIED" or "failed" would both be guesses.
        audit("confirm_unknown", dev.name, code=pc.code, mode=pc.mode, error=str(exc))
        raise HTTPException(502, (
            f"NOT CONFIRMED - OUTCOME UNKNOWN on {dev.name}: {exc}. The change may or may not have "
            f"been applied. Do NOT retry confirm_change; the change ID {code} is used up. Verify the "
            f"current state with run_read and report it to the user. {_before(dev, pc)}"))
    except Exception as exc:
        if not sending.is_set():
            raise _not_sent(dev, pc, 502, f"No configuration snapshot of {dev.name}: {type(exc).__name__}: {exc}"
                            if dev.platform.snapshot else f"{type(exc).__name__}: {exc}")
        audit("confirm_change_error", dev.name, code=pc.code, error=str(exc))
        raise HTTPException(502, f"change failed on {dev.name}: {type(exc).__name__}: {exc}. {_before(dev, pc)}")
    # Never report success while the device is still asking a question: the
    # command has not run then, and saying "ROLLED BACK" when nothing was rolled
    # back is worse than failing.
    stuck = pending_prompt(out, dev.device_type)
    if stuck:
        pool.reset(dev)          # the session is sitting at that question
        audit("confirm_incomplete", dev.name, code=pc.code, mode=pc.mode, question=stuck[0])
        raise HTTPException(502, (
            f"NOT COMPLETED on {dev.name}: the device asked '{stuck[0]}' and is still waiting, "
            f"so the operation did NOT run. Nothing was applied by this call. Report this to the "
            f"user - it needs a fix on the wirehand host (the prompt is unknown to the "
            f"'prompts' in config/platforms/), not another attempt.\n\n{truncate(out, 4000)}"))
    audit("confirm_change", dev.name, code=pc.code, lines=pc.lines, mode=pc.mode,
          approval=approver.mode_for(dev.confirm), approved_by=pc.approved_by)
    saved = f" {_before(dev, pc)}" if pc.snapshot_path else ""
    if pc.mode == "rollback":
        return truncate(f"ROLLED BACK on {dev.name} (change ID {code}). The device is back to the state "
                        f"before its last commit. {_before(dev, pc, 'this rollback')}\n\n{out}", MAX_OUT)
    if pc.mode == "exec":
        return truncate(f"EXECUTED on {dev.name} (change ID {code}, exec mode - nothing was committed)."
                        f"{saved}\n\n{out}", MAX_OUT)
    if dev.platform.rollback_last:
        rb = "native rollback available via rollback_change"
    elif pc.snapshot_path:
        rb = "no native rollback on this platform - rollback_change returns the snapshot from before this change for a manual restore"
    else:
        rb = "no rollback and no configuration snapshot on this platform - undo it with a corrective propose_change"
    return truncate(f"APPLIED on {dev.name} (change ID {code}). {rb}.{saved}\n\n{out}", MAX_OUT)


@app.post("/rollback_change", operation_id="rollback_change", response_class=PlainTextResponse,
          summary="Stage an undo of the last applied change (does NOT apply it)",
          description=(
              "Step 1 of 2, exactly like propose_change: on IOS-XR / Huawei VRPv8 / Junos this STAGES "
              "a native rollback of the last commit and returns a 6-character change ID - "
              "nothing is undone yet. Show the preview to the user. If the response contains a link to "
              "the approval page, pass it on and STOP: wait for the user's reply, then call "
              "confirm_change with that change ID and verify the result with run_read. On platforms without a native rollback it "
              "changes nothing and returns the snapshot taken before the last APPLIED change instead, "
              "so you can derive a corrective propose_change from it. "
              "Example: rollback_change(device='r1')"
          ), dependencies=[Depends(auth)])
def rollback_change(device: str = Query(..., description="Device name")) -> str:
    dev = _device(device)
    if not dev.writable:
        raise HTTPException(403, f"device '{dev.name}' is read-only (access=ro)")
    cmds = list(dev.platform.rollback_last or [])
    if not cmds:
        if dev.platform.snapshot is None:
            audit("rollback_snapshot", dev.name, snapshot="", code="")
            return (f"No native rollback on {dev.device_type}, and no configuration snapshots either: "
                    f"there is no configuration to snapshot. Nothing was changed. Undo a change with a "
                    f"corrective propose_change, using the backups that change made (e.g. "
                    f"'sudo cp /etc/x.bak /etc/x').")
        return _rollback_snapshot(dev)

    # A native rollback overwrites the running configuration - that is a write, so
    # it goes through the same two-stage gate (and the device's confirm mode) as any
    # other change instead of applying on a single call.
    _require_reachable(dev, "rollback_change")
    where = "configuration mode, then commit" if dev.platform.rollback_in_config else "user/exec view"
    preview = f"Rollback commands ({where}):\n" + "\n".join(f"  > {c}" for c in cmds)
    pc = changes.create(dev.name, cmds, preview, mode="rollback", target=_target(dev))
    audit("rollback_staged", dev.name, code=pc.code, lines=cmds)
    return (
        f"STAGED, NOT APPLIED. Change ID: {pc.code}  (device {dev.name}, expires in 10 min)\n"
        f"This undoes the last commit on {dev.name}. {_snapshot_plan(dev)}\n\n{preview}\n\n"
        + _next_step(dev, pc)
    )


def _rollback_snapshot(dev) -> str:
    """rollback_change without a native rollback: return the snapshot of the last
    APPLIED change, which changes nothing on the device. Not simply the newest
    snapshot - that may belong to a proposal that was never applied."""
    index = state.snapshot_index(dev.name)
    info = state.last_applied(dev.name, index=index)
    if info is None:
        audit("rollback_snapshot", dev.name, snapshot="", code="")
        return (f"No native rollback on {dev.device_type}, and no applied change on {dev.name} has a "
                f"saved snapshot. Nothing was changed. Do not use the newest snapshot instead - it may "
                f"belong to a change that was never applied. list_snapshots(device='{dev.name}') shows "
                f"what is there.")
    path = state.snapshot_path(dev.name, info.name)
    audit("rollback_snapshot", dev.name, snapshot=str(path), code=info.code)
    head = (f"No native rollback on {dev.device_type}. Nothing was changed.\n"
            f"Snapshot {info.name} is the configuration BEFORE change {info.code} - the last change "
            f"applied on {dev.name} (applied {info.applied_ts}, reason: {info.reason or '-'}). "
            f"Derive a corrective propose_change from it.\n")
    newer = [n for n, i in sorted(index.items(), reverse=True)
             if n > info.name and not i.applied and not i.on_demand and state.snapshot_path(dev.name, n).is_file()]
    if newer:
        head += (f"Newer snapshots belong to changes that were never applied and are NOT the rollback "
                 f"base: {', '.join(newer[:5])}{', ...' if len(newer) > 5 else ''}.\n")
    return truncate(f"{head}\n{path.read_text()}", MAX_OUT)


def _size(n: int) -> str:
    if n < 1000:
        return str(n)
    if n < 1000 * 1024:
        return f"{n / 1024:.1f}k"
    return f"{n / 1024 / 1024:.1f}M"


PLACEHOLDER_NOTE = ("[placeholder] = an empty marker from before 0.6.3: this platform has no "
                    "configuration to snapshot. Removed by the normal cleanup.")


@app.post("/create_snapshot", operation_id="create_snapshot", response_class=PlainTextResponse,
          summary="Save the current configuration of a device as a snapshot",
          description=(
              "Reads the device's current configuration and saves it on the wirehand server, e.g. as a "
              "baseline before a maintenance window. Changes nothing on the device, needs no approval "
              "and also works on read-only devices. Use it only when the user asks for a snapshot or "
              "backup: confirm_change already saves one before every change. Returns the snapshot name, "
              "not the content - read it with get_snapshot. Linux devices have no snapshots. "
              "Example: create_snapshot(device='r1', reason='baseline before maintenance')"
          ), dependencies=[Depends(auth)])
def create_snapshot(
    device: str = Query(..., description="Device name from list_devices"),
    reason: str = Query("", description="Short purpose, shown by list_snapshots"),
) -> str:
    dev = _device(device)
    if not dev.platform.snapshot:
        raise HTTPException(400, (
            f"No snapshot saved: {dev.device_type} has no configuration to snapshot. Read the files of "
            f"interest with run_read, or make backups part of a change (e.g. 'sudo cp /etc/x /etc/x.bak')."))
    try:
        text = _within(DEADLINE_READ, lambda b: pool.snapshot(dev, budget=b))
    except ToolTimeout as t:
        raise _read_timeout(t, dev, "create_snapshot")
    except AuthError as exc:
        audit("auth_failed", dev.name)
        raise HTTPException(401, str(exc))
    except DeviceBusy as exc:
        raise _busy(dev, exc, tool="create_snapshot")
    except RuntimeError as exc:
        audit("create_snapshot_error", dev.name, error=str(exc))
        raise HTTPException(502, f"No snapshot saved: {exc}")
    path = changes.save_snapshot(dev.name, text, "create_snapshot", reason=reason)
    return (f"Snapshot {path.stem} of {dev.name} saved ({_size(path.stat().st_size)}). Nothing was changed "
            f"on the device.\n"
            f"Read it with get_snapshot(device='{dev.name}', name='{path.stem}').\n"
            f"Retention - kept: {state.retention_summary()}.")


@app.get("/list_snapshots", operation_id="list_snapshots", response_class=PlainTextResponse,
         summary="List the saved configuration snapshots of a device",
         description=(
             "confirm_change saves the device's configuration every time, right before it applies a "
             "change: such a snapshot is the configuration BEFORE that change. create_snapshot adds "
             "more on demand. This lists them, newest first, with the change ID, what became of the "
             "change (applied, rejected, outcome unknown, ...; 'on demand' = from create_snapshot) and "
             "the reason, and names the rollback base: the snapshot "
             "of the last applied change. Read one with get_snapshot. "
             "Example: list_snapshots(device='r1')"
         ), dependencies=[Depends(auth)])
def list_snapshots(device: str = Query(..., description="Device name from list_devices")) -> str:
    dev = _device(device)
    files = changes.list_snapshots(dev.name)
    audit("list_snapshots", dev.name, count=len(files))
    retention = f"Retention - kept: {state.retention_summary()}."
    if not files:
        if dev.platform.snapshot is None:
            why = (f"{dev.device_type} has no configuration to snapshot, so wirehand saves none. "
                   f"Backups of changed files must be part of the change itself.")
        elif not dev.writable:
            why = ("the device is read-only (access=ro), so no change was ever applied to it. "
                   "create_snapshot saves one on demand.")
        else:
            why = ("no change has been applied to it yet (or the snapshots were removed by the cleanup). "
                   "confirm_change saves one before every change, create_snapshot saves one on demand.")
        return f"No snapshots for {dev.name}: {why}\n{retention}"
    index = state.snapshot_index(dev.name)
    base = state.last_applied(dev.name, index=index)
    infos = [index.get(p.stem) or state.SnapshotInfo(name=p.stem) for p in files]
    placeholders = {p.stem for p in files if state.is_placeholder(p)}
    sw = max([len("STATUS")] + [len(i.status) for i in infos])
    rows = []
    for p, i in zip(files, infos):
        reason = i.reason or "-"
        if p.stem in placeholders:
            reason = "[placeholder] " + (i.reason or "")
        rows.append(f"{p.stem:<17} {_size(p.stat().st_size):<7} {i.trigger or '-':<16} {i.code or '-':<7} "
                    f"{i.status:<{sw}}  {reason}".rstrip())
    out = [f"Snapshots for {dev.name} ({len(files)}, newest first). Each snapshot is the configuration "
           f"BEFORE the change (on demand: when it was created).", "",
           f"{'NAME':<17} {'SIZE':<7} {'TRIGGER':<16} {'CHANGE':<7} {'STATUS':<{sw}}  REASON", *rows, ""]
    if placeholders:
        out.append(PLACEHOLDER_NOTE)
    example = base.name if base else files[0].stem
    out += [f"Rollback base (last applied change): {base.name if base else 'none'}",
            f"Read one with get_snapshot(device='{dev.name}', name='{example}').",
            retention]
    return truncate("\n".join(out), MAX_OUT)


@app.get("/get_snapshot", operation_id="get_snapshot", response_class=PlainTextResponse,
         summary="Read a saved configuration snapshot of a device",
         description=(
             "Returns one snapshot from list_snapshots: the device's configuration as it was BEFORE "
             "the change named in the header (on demand: when it was created), unmodified. "
             "name is the NAME column of list_snapshots "
             "or 'latest' (the newest snapshot, which is not necessarily the one before the last "
             "APPLIED change - list_snapshots names that one as rollback base). Snapshots are long: "
             "set filter to a regex so only matching lines are returned; use context to include "
             "surrounding lines. "
             "Examples: get_snapshot(device='r1', name='20261015-201502') | "
             "get_snapshot(device='r1', name='latest', filter='router ospf|cost', context=2)"
         ), dependencies=[Depends(auth)])
def get_snapshot(
    device: str = Query(..., description="Device name from list_devices"),
    name: str = Query(..., description="Snapshot NAME from list_snapshots (YYYYmmdd-HHMMSS), or 'latest'"),
    filter: str = Query("", description="Optional case-insensitive regex; only matching lines are returned"),
    context: int = Query(0, ge=0, le=20, description="Lines of context around each filter match"),
) -> str:
    dev = _device(device)
    try:
        path = changes.get_snapshot(dev.name, name)
    except ValueError:
        raise HTTPException(400, (
            f"invalid snapshot name '{name}': use a NAME from list_snapshots, format YYYYmmdd-HHMMSS "
            f"without '.txt' (e.g. 20261015-201502), or 'latest'"))
    if path is None:
        raise HTTPException(404, (
            f"no snapshot '{name}' for {dev.name}. list_snapshots(device='{dev.name}') shows the "
            f"available ones."))
    info = state.snapshot_index(dev.name).get(path.stem) or state.SnapshotInfo(name=path.stem)
    audit("get_snapshot", dev.name, snapshot=path.stem, filter=filter)
    head = (f"=== {dev.name} : snapshot {path.stem} ===\n"
            f"Status: {info.status} | Change ID: {info.code or '-'} | Trigger: {info.trigger or '-'} | "
            f"Reason: {info.reason or '-'}\n")
    if info.code:
        head += f"This is the configuration BEFORE change {info.code} (staged {info.staged_ts}).\n"
    elif info.on_demand:
        head += f"Created on demand with create_snapshot ({info.staged_ts}); it belongs to no change.\n"
    else:
        head += "No audit entry names this snapshot: it is the configuration before an unknown change.\n"
    if state.is_placeholder(path):
        head += "Placeholder from before 0.6.3 - this platform has no configuration to snapshot.\n"
    return truncate(head + "\n" + _filtered(path.read_text(), filter, context).rstrip() + "\n", MAX_OUT)


@app.get("/get_audit_log", operation_id="get_audit_log", response_class=PlainTextResponse,
         summary="Show recent tool activity (who ran what, what was changed)",
         description="Returns the last n audit entries, optionally for one device. Example: get_audit_log(device='r1', n=20)",
         dependencies=[Depends(auth)])
def get_audit_log(device: str = Query("", description="Optional device name"), n: int = Query(20, ge=1, le=200)) -> str:
    rows = read_audit(device, n)
    if not rows:
        return "(audit log empty)"
    lines = []
    for r in rows:
        extra = {k: v for k, v in r.items() if k not in ("ts", "event", "device")}
        lines.append(f"{r['ts']}  {r['event']:<20} {r['device']:<14} {extra if extra else ''}")
    return truncate("\n".join(lines), MAX_OUT)


# ------------------------------------------------------------ operational --

@app.get("/health", include_in_schema=False)
def health():
    return {"status": "ok", "devices": len(inventory.all()), "pending_changes": len(changes.list()),
            "confirm_mode": approver.mode, "approval_ready": approver.configured and login.configured}


@app.get("/pending", include_in_schema=False, dependencies=[Depends(auth)])
def pending():
    return changes.list()


# --------------------------------------------------------- approval page --

app.include_router(approval_page.build_router(lambda: approval_page.Services(
    changes=changes, approver=approver, login=login, sessions=sessions, needs_code=_needs_page_approval)))
