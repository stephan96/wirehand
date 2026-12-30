# SPDX-FileCopyrightText: 2026 Stephan Baenisch
# SPDX-License-Identifier: Apache-2.0
"""Audit log, pending-change store and configuration snapshots.

Audit: append-only JSONL at $WIREHAND_DATA/audit.jsonl. Never contains credentials.
Pending changes: in-memory, TTL-bound. A human's approval is stored on the change.
Snapshots: $WIREHAND_DATA/snapshots/<device>/<YYYYmmdd-HHMMSS>.txt, the
configuration right BEFORE a change was applied, or on demand (create_snapshot).
What a snapshot belongs to is not stored next to the file; snapshot_index()
derives it from the audit log."""
from __future__ import annotations

import json
import os
import re
import secrets
import threading
import time
from dataclasses import dataclass, field, asdict
from pathlib import Path

DATA_DIR = Path(os.environ.get("WIREHAND_DATA", "/app/data"))
AUDIT_FILE = DATA_DIR / "audit.jsonl"
SNAP_DIR = DATA_DIR / "snapshots"
CHANGE_TTL = int(os.environ.get("WIREHAND_CHANGE_TTL", "600"))

SNAP_NAME = re.compile(r"^\d{8}-\d{6}$")
SNAP_TIME_FORMAT = "%Y%m%d-%H%M%S"
# What propose_change wrote on platforms without a snapshot command before 0.6.3,
# e.g. "(no config snapshot on this platform; ...)" or "(linux: no config snapshot; ...)".
PLACEHOLDER_MARK = "no config snapshot"

# Snapshot retention per device; 0 switches a rule off. See prune().
SNAPSHOT_KEEP = int(os.environ.get("WIREHAND_SNAPSHOT_KEEP", "20"))
SNAPSHOT_MAX_AGE_DAYS = float(os.environ.get("WIREHAND_SNAPSHOT_MAX_AGE_DAYS", "90"))
SNAPSHOT_UNAPPLIED_DAYS = float(os.environ.get("WIREHAND_SNAPSHOT_UNAPPLIED_DAYS", "7"))

_audit_lock = threading.Lock()


def audit(event: str, device: str = "", **fields) -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "event": event, "device": device, **fields}
    with _audit_lock, AUDIT_FILE.open("a") as fh:
        fh.write(json.dumps(rec, ensure_ascii=False) + "\n")


def read_audit(device: str = "", n: int = 20) -> list[dict]:
    if not AUDIT_FILE.exists():
        return []
    rows = []
    for line in AUDIT_FILE.read_text().splitlines():
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not device or rec.get("device") == device:
            rows.append(rec)
    return rows[-n:]


def _audit_rows(device: str) -> list[dict]:
    """Every audit entry of one device, oldest first. Broken lines are skipped
    like in read_audit()."""
    if not AUDIT_FILE.exists():
        return []
    rows = []
    for line in AUDIT_FILE.read_text().splitlines():
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(rec, dict) and rec.get("device") == device:
            rows.append(rec)
    return rows


@dataclass
class SnapshotInfo:
    """A snapshot and the change it was taken for. The snapshot is the
    configuration BEFORE that change; one from create_snapshot has no change."""
    name: str
    trigger: str | None = None     # propose_change | rollback_staged | create_snapshot | None (no audit entry)
    code: str | None = None
    mode: str | None = None        # config | exec | rollback
    reason: str = ""
    status: str = "no audit entry"
    staged_ts: str | None = None
    applied_ts: str | None = None
    applied_seq: int = field(default=-1, repr=False)   # audit line of confirm_change: orders applies

    @property
    def applied(self) -> bool:
        return self.status.startswith("applied")

    @property
    def on_demand(self) -> bool:
        return self.trigger == "create_snapshot"

    @property
    def protected(self) -> bool:
        """Never removed by the cleanup: the change may have been applied without
        wirehand knowing."""
        return self.status == "outcome unknown"

    @property
    def unapplied(self) -> bool:
        return self.status in ("expired", "denied", "incomplete", "failed", "rejected", "no audit entry")


def _code(value) -> str:
    return str(value or "").strip().upper()


def snapshot_index(device: str) -> dict[str, SnapshotInfo]:
    """Snapshot name -> what became of the change it was taken for.

    Reads the WHOLE audit log once (read_audit(n) would lose old snapshots).
    Which change a snapshot belongs to: confirm_change logs 'snapshot_saved' with
    the change's code before it sends anything. Until 0.6.x the snapshot was taken
    at staging and the staging event itself named it - those are still read.
    Files on disk that no event names are included as 'no audit entry'.

    The status is the strongest outcome of the change's code, because a wrong
    approval (confirm_denied) does not discard the staged change:
      applied > applied partially > outcome unknown > incomplete / failed / rejected >
      denied > expired
    'snapshot_saved' without any outcome is 'outcome unknown': the change is being
    applied right now, or wirehand was stopped while it was. 'denied' and 'expired'
    therefore only occur for snapshots from before 0.7.0.
    A rejected line (confirm_rejected) leaves nothing behind - except on a platform
    without a candidate (state 'partial'), where the lines before it are active:
    that counts as applied, so its snapshot is the rollback base.
    """
    staged: dict[str, dict] = {}            # snapshot name -> staging event
    by_code: dict[str, dict] = {}           # code -> staging event
    at_confirm: set[str] = set()            # snapshots taken by confirm_change
    index: dict[str, SnapshotInfo] = {}
    events: dict[str, list[tuple[int, dict]]] = {}
    for seq, rec in enumerate(_audit_rows(device)):
        ev = rec.get("event")
        # Match on the file name, not the path: robust against a moved WIREHAND_DATA.
        name = Path(str(rec.get("snapshot") or "")).stem
        if ev in ("propose_change", "rollback_staged"):
            by_code[_code(rec.get("code"))] = rec
            if name:
                staged[name] = rec
        elif ev == "snapshot_saved":
            if name:
                at_confirm.add(name)
                staged[name] = by_code.get(_code(rec.get("code"))) or {
                    **rec, "event": "rollback_staged" if rec.get("mode") == "rollback" else "propose_change"}
        elif ev == "create_snapshot":
            if name:
                index[name] = SnapshotInfo(name=name, trigger=ev, reason=rec.get("reason") or "",
                                           status="on demand", staged_ts=rec.get("ts"))
        elif rec.get("code"):
            events.setdefault(_code(rec["code"]), []).append((seq, rec))

    for name, rec in staged.items():
        code = _code(rec.get("code")) or None
        ev = rec["event"]
        mode = "rollback" if ev == "rollback_staged" else (rec.get("mode") or "config")
        info = SnapshotInfo(name=name, trigger=ev, code=code, mode=mode, reason=rec.get("reason") or "",
                            staged_ts=rec.get("ts"))
        seen = events.get(code or "", [])
        names = {r.get("event") for _, r in seen}
        applied = [(seq, r) for seq, r in seen if r.get("event") == "confirm_change"]
        partial = [(seq, r) for seq, r in seen
                   if r.get("event") == "confirm_rejected" and r.get("state") == "partial"]
        if applied:
            info.applied_seq, last = applied[-1]
            info.applied_ts = last.get("ts")
            info.status = "applied (rollback)" if mode == "rollback" else "applied"
        elif partial:
            info.applied_seq, last = partial[-1]
            info.applied_ts = last.get("ts")
            info.status = (f"applied partially (line {last.get('line')} rejected"
                           f"{'' if last.get('saved') else ', not saved'})")
        elif names & {"confirm_unknown", "confirm_timeout"} or any(
                r.get("event") == "confirm_rejected" and r.get("state") == "unverified" for _, r in seen):
            info.status = "outcome unknown"
        elif "confirm_incomplete" in names:
            info.status = "incomplete"
        elif names & {"confirm_change_error", "auth_failed"}:
            info.status = "failed"          # nothing reached the device
        elif "confirm_rejected" in names:
            info.status = "rejected"        # stopped at a rejected line, nothing left behind
        elif name in at_confirm:
            info.status = "outcome unknown"
        elif "confirm_denied" in names:
            info.status = "denied"
        else:
            info.status = "expired"
        index[name] = info

    d = SNAP_DIR / device
    if d.is_dir():
        for p in d.glob("*.txt"):
            if SNAP_NAME.match(p.stem) and p.stem not in index:
                index[p.stem] = SnapshotInfo(name=p.stem)
    return index


def snapshot_path(device: str, name: str) -> Path:
    return SNAP_DIR / device / f"{name}.txt"


def is_placeholder(path: Path) -> bool:
    """A pre-0.6.3 marker file from a platform without a snapshot command."""
    try:
        with path.open() as fh:
            head = fh.read(80)
    except (OSError, UnicodeDecodeError):
        return False
    return head.startswith("(") and PLACEHOLDER_MARK in head


def last_applied(device: str, config_only: bool = True,
                 index: dict[str, SnapshotInfo] | None = None) -> SnapshotInfo | None:
    """The most recently applied change whose snapshot still exists. With
    config_only, exec-mode changes are skipped: they do not change the
    configuration. Placeholders are no rollback base either."""
    index = snapshot_index(device) if index is None else index
    best = None
    for info in index.values():
        if not info.applied or (config_only and info.mode == "exec"):
            continue
        p = snapshot_path(device, info.name)
        if not p.is_file() or is_placeholder(p):
            continue
        if best is None or info.applied_seq > best.applied_seq:
            best = info
    return best


def last_applied_snapshot(device: str, config_only: bool = True) -> Path | None:
    """The snapshot of the last applied change: the configuration from before it."""
    info = last_applied(device, config_only)
    return snapshot_path(device, info.name) if info else None


def retention_summary() -> str:
    """The active retention rules, e.g. 'max 20, 90 days, unapplied 7 days'."""
    return ", ".join([
        f"max {SNAPSHOT_KEEP}" if SNAPSHOT_KEEP else "no count limit",
        f"{SNAPSHOT_MAX_AGE_DAYS:g} days" if SNAPSHOT_MAX_AGE_DAYS else "no age limit",
        f"unapplied {SNAPSHOT_UNAPPLIED_DAYS:g} days" if SNAPSHOT_UNAPPLIED_DAYS else "unapplied: no age limit",
    ])


def snapshot_time(path: Path) -> float:
    """When a snapshot was taken, from its name (container local time, like the
    time.strftime that made it); the file's mtime only if the name does not parse."""
    try:
        return time.mktime(time.strptime(path.stem, SNAP_TIME_FORMAT))
    except (ValueError, OverflowError):
        return path.stat().st_mtime


# Set once when a change is staged. What the user approves is what is applied.
_FIXED_WHEN_STAGED = frozenset({"code", "device", "target", "lines", "mode", "reason", "notes", "created"})


@dataclass
class PendingChange:
    """A staged change and its approval. The approval lives and dies with this
    object: it is gone when the change is applied, expires, or wirehand restarts."""
    code: str
    device: str
    lines: tuple[str, ...]
    mode: str = "config"          # config = config-view change | exec = user-view maintenance | rollback
    target: str = ""              # platform and address of the device at staging, see main._target
    reason: str = ""              # from the model
    notes: tuple[str, ...] = ()   # what wirehand did to the lines, or may add while sending them
    created: float = field(default_factory=time.time)
    diff: str = ""
    snapshot_path: str = ""       # set by confirm_change, right before the change is applied
    approved_by: str = ""         # set by ChangeStore.approve only
    approved_at: float | None = None

    def __setattr__(self, name, value):
        if name in _FIXED_WHEN_STAGED and name in self.__dict__:
            raise AttributeError(f"'{name}' of a staged change cannot be changed")
        super().__setattr__(name, value)

    @property
    def approved(self) -> bool:
        return self.approved_at is not None

    @property
    def expires_in(self) -> float:
        return self.created + CHANGE_TTL - time.time()

    @property
    def expired(self) -> bool:
        return self.expires_in < 0


def _new_change_id() -> str:
    return secrets.token_hex(3).upper()      # 6 hex chars: easy to read back in chat


class ChangeStore:
    def __init__(self):
        self._pending: dict[str, PendingChange] = {}
        self._lock = threading.Lock()
        self._files = threading.RLock()     # snapshot files: saving and cleanup must not interleave

    def save_snapshot(self, device: str, content: str, event: str, **fields) -> Path:
        """Save a snapshot, log `event` with its path and `fields`, then clean up.
        In that order: the audit entry is what says which change the file belongs
        to, and the cleanup decides by it."""
        with self._files:
            d = SNAP_DIR / device
            d.mkdir(parents=True, exist_ok=True)
            while True:
                p = d / (time.strftime(SNAP_TIME_FORMAT) + ".txt")
                try:
                    with p.open("x") as fh:
                        fh.write(content)
                    break
                except FileExistsError:      # two in one second: never overwrite a snapshot
                    time.sleep(0.05)
            audit(event, device, snapshot=str(p), **fields)
            self.prune(device, keep=p.stem)
            return p

    def discard_snapshot(self, device: str, path: Path) -> None:
        """Remove a snapshot whose change was not sent after all."""
        with self._files:
            path.unlink(missing_ok=True)
            audit("snapshot_pruned", device, snapshot=str(path), reason="not_sent")
            self._remove_empty_dir(device)

    def list_snapshots(self, device: str) -> list[Path]:
        """Snapshot files of one device, newest first."""
        d = SNAP_DIR / device
        if not d.is_dir():
            return []
        return sorted((p for p in d.glob("*.txt") if SNAP_NAME.match(p.stem)), key=lambda p: p.stem, reverse=True)

    def latest_snapshot(self, device: str) -> Path | None:
        snaps = self.list_snapshots(device)
        return snaps[0] if snaps else None

    def get_snapshot(self, device: str, name: str) -> Path | None:
        """`name` is a snapshot name (YYYYmmdd-HHMMSS) or 'latest'. ValueError for
        anything else; None if there is no such snapshot."""
        name = name.strip()
        if name == "latest":
            return self.latest_snapshot(device)
        if not SNAP_NAME.match(name):
            raise ValueError(f"invalid snapshot name '{name}'")
        d = (SNAP_DIR / device).resolve()
        p = (d / f"{name}.txt").resolve()
        if p.parent != d or d.parent != SNAP_DIR.resolve():
            raise ValueError(f"invalid snapshot name '{name}'")
        return p if p.is_file() else None

    def prune(self, device: str | None = None, keep: str = "") -> list[tuple[str, str, str]]:
        """Apply the retention rules to one device's snapshots, or to every
        device's. Returns (device, name, reason) for each file removed.

        Never removed: the rollback base (snapshot of the last applied config
        change), snapshots whose change has an unknown outcome, and `keep` (the
        one just saved).
        Of the rest, in this order:
          1. unapplied_age  not applied and older than SNAPSHOT_UNAPPLIED_DAYS
          2. max_age        older than SNAPSHOT_MAX_AGE_DAYS
          3. max_count      more than SNAPSHOT_KEEP: oldest first; protected
                            snapshots count, but are skipped
        """
        with self._files:
            if device is not None:
                devices = [device]
            else:
                devices = sorted(p.name for p in SNAP_DIR.iterdir() if p.is_dir()) if SNAP_DIR.is_dir() else []
            removed = []
            for dev in devices:
                removed += self._prune_device(dev, keep)
            return removed

    def _prune_device(self, device: str, just_saved: str = "") -> list[tuple[str, str, str]]:
        files = self.list_snapshots(device)          # newest first
        if not files:
            self._remove_empty_dir(device)
            return []
        index = snapshot_index(device)
        base = last_applied(device, index=index)
        keep = {n for n, i in index.items() if i.protected} | {just_saved} | ({base.name} if base else set())
        now = time.time()
        doomed: dict[str, str] = {}
        for p in files:
            if p.stem in keep:
                continue
            info = index.get(p.stem) or SnapshotInfo(name=p.stem)
            age_days = (now - snapshot_time(p)) / 86400
            if SNAPSHOT_UNAPPLIED_DAYS and info.unapplied and age_days > SNAPSHOT_UNAPPLIED_DAYS:
                doomed[p.stem] = "unapplied_age"
            elif SNAPSHOT_MAX_AGE_DAYS and age_days > SNAPSHOT_MAX_AGE_DAYS:
                doomed[p.stem] = "max_age"
        if SNAPSHOT_KEEP:
            left = [p for p in files if p.stem not in doomed]
            count = len(left)
            for p in reversed(left):                 # oldest first
                if count <= SNAPSHOT_KEEP:
                    break
                if p.stem not in keep:
                    doomed[p.stem] = "max_count"
                    count -= 1
        removed = []
        for p in files:
            reason = doomed.get(p.stem)
            if reason is None:
                continue
            p.unlink(missing_ok=True)
            audit("snapshot_pruned", device, snapshot=str(p), reason=reason)
            removed.append((device, p.stem, reason))
        self._remove_empty_dir(device)
        return removed

    @staticmethod
    def _remove_empty_dir(device: str) -> None:
        try:
            (SNAP_DIR / device).rmdir()      # only succeeds when empty
        except OSError:
            pass

    def create(self, device: str, lines: list[str], diff: str, mode: str = "config", *,
               target: str = "", reason: str = "", notes: list[str] | None = None) -> PendingChange:
        """Stage a change. It is not approved yet, and its content is fixed from here on."""
        with self._lock:
            self._purge()
            code = _new_change_id()
            while code in self._pending:     # never replace a change that may be approved already
                code = _new_change_id()
            pc = PendingChange(code=code, device=device, lines=tuple(lines), diff=diff, mode=mode,
                               target=target, reason=reason, notes=tuple(notes or ()))
            self._pending[code] = pc
        return pc

    def approve(self, change: PendingChange, user: str) -> None:
        """Record the user's approval on this one change. The caller has checked
        the one-time code. KeyError if exactly this change is no longer open."""
        with self._lock:
            self._purge()
            if self._pending.get(change.code) is not change:
                raise KeyError(f"no pending change with change ID '{change.code}'")
            change.approved_by, change.approved_at = user, time.time()

    def open_changes(self) -> list[PendingChange]:
        """All staged changes, oldest first."""
        with self._lock:
            self._purge()
            return sorted(self._pending.values(), key=lambda pc: pc.created)

    def peek(self, code: str) -> PendingChange:
        """Look up a staged change WITHOUT consuming it - confirm_change has to
        check the human approval first, and a missing one must not throw the
        staged change away."""
        with self._lock:
            self._purge()
            pc = self._pending.get(code.strip().upper())
        if pc is None:
            raise KeyError(f"no pending change with change ID '{code}' (expired after {CHANGE_TTL}s, or already applied)")
        return pc

    def pop(self, code: str) -> PendingChange:
        with self._lock:
            self._purge()
            pc = self._pending.pop(code.strip().upper(), None)
        if pc is None:
            raise KeyError(f"no pending change with change ID '{code}' (expired after {CHANGE_TTL}s, or already applied)")
        return pc

    def restore(self, pc: PendingChange) -> None:
        """Put a popped change back, unchanged (same code, same expiry) - for a
        confirm_change that ended before anything was sent to the device.
        An approval stays valid: it was given for exactly these lines, and none
        of them has reached the device."""
        with self._lock:
            self._pending.setdefault(pc.code, pc)

    def _purge(self):
        for k in [k for k, v in self._pending.items() if v.expired]:
            del self._pending[k]

    def list(self) -> list[dict]:
        with self._lock:
            self._purge()
            return [{**asdict(p), "age_s": int(time.time() - p.created)} for p in self._pending.values()]
