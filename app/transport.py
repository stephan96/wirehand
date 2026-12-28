# SPDX-FileCopyrightText: 2026 Stephan Baenisch
# SPDX-License-Identifier: Apache-2.0
"""SSH transport: one persistent Netmiko session per device, serialized with a
lock, reaped after idle timeout. Keeps multi-step analysis from paying a full
handshake on every tool call."""
from __future__ import annotations

import inspect
import logging
import os
import re
import threading
import time

import socket
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager

from netmiko import ConnectHandler, NetmikoAuthenticationException, NetmikoTimeoutException


class AuthError(RuntimeError):
    """Credentials rejected by the device.

    Terminal for the credentials that were used: repeating the same call cannot
    help and may lock the account. NOT terminal for the device - once the stored
    credentials have been corrected, the device is usable again and must be
    retried normally."""


class OutcomeUnknown(RuntimeError):
    """A change command failed after it was sent. Whether the device applied it
    is unknown - the caller must neither report success nor retry blindly."""

    def __init__(self, device: str, what: str, exc: BaseException):
        super().__init__(f"{what} on {device} failed after it was sent: {type(exc).__name__}: {exc}")


class ConfigRejected(RuntimeError):
    """The device rejected a line of a config change (change.config_errors).
    The change was stopped at that line and neither committed nor saved.

    state says what is on the device now:
      discarded   commit platform, the uncommitted lines were thrown away (verified)
      unverified  commit platform, nothing was committed, but throwing the lines away
                  could not be verified - the session was dropped
      nothing     save platform, the very first line was rejected
      partial     save platform: the lines before `index` are ACTIVE (not saved);
                  finish none (FortiOS): the entries completed before `index` are
                  ACTIVE and saved, the unfinished one was thrown away
    """

    def __init__(self, device: str, lines: list[str], index: int, error: str, output: str, state: str):
        self.device, self.lines, self.index = device, lines, index
        self.line, self.error, self.output, self.state = lines[index], error, output, state
        super().__init__(f"{device} rejected line {index + 1} of {len(lines)} ({self.line!r}): {error}")


class DeviceBusy(RuntimeError):
    """Another call held the device's session for longer than WIREHAND_LOCK_WAIT.
    Nothing was sent to the device."""


class DeadlineExceeded(RuntimeError):
    """The tool call's deadline ran out before the next step could start."""

from . import platforms
from .inventory import Device, RESCAN_SECONDS

log = logging.getLogger("wirehand.transport")
IDLE_SECONDS = int(os.environ.get("WIREHAND_IDLE_SECONDS", "300"))
# Per-step limits. Each is also capped at the time left in the tool call's
# deadline (Budget), and should stay below that deadline - see main.lifespan.
CMD_TIMEOUT = int(os.environ.get("WIREHAND_CMD_TIMEOUT", "45"))          # one read command
CHANGE_CMD_TIMEOUT = int(os.environ.get("WIREHAND_CHANGE_CMD_TIMEOUT", "45"))  # one change step
# Seconds a call waits for another call on the same device to finish.
LOCK_WAIT = float(os.environ.get("WIREHAND_LOCK_WAIT", "20"))
# A step is not started with less time than this left in the deadline.
MIN_STEP = 1.0
# How often we answer a follow-up question for a single command before giving up.
MAX_PROMPT_ANSWERS = 3
# How many sub-views a rejected line may leave before it counts as rejected
# (VRP nests 3-4 deep at most: aaa -> authentication-scheme).
MAX_VIEW_DEPTH = 8
# A device that refuses the snapshot command answers with a line or two like
# "% Invalid input detected", "Error: Unrecognized command" or "Command fail.".
SNAPSHOT_ERROR = re.compile(r"^\s*(%|Error\b|Command fail|syntax error|unknown command)", re.I | re.M)
SNAPSHOT_ERROR_MAX_LINES = 5     # longer output is a configuration, whatever its lines look like
pending_prompt = platforms.pending_prompt   # re-exported: callers ask transport


# A device question ("... [confirm]") counts once the device has been quiet this long.
QUESTION_QUIET = 1.0


class _QuestionAsked(Exception):
    """The device waits for an answer instead of finishing the command."""
    def __init__(self, output: str):
        super().__init__("the device asked a question")
        self.output = output


@contextmanager
def _question_watch(conn, device_type: str, cmd: str):
    """Raise _QuestionAsked as soon as the device waits for an answer to `cmd`.

    send_command() only returns at the device's own prompt. A question that does
    not look like one ("[confirm]", "(y/n)") let it wait until ReadTimeout (#63).
    Adding the questions to its expect_string would search the whole output again
    after every read, and end at a description that merely contains "[y/n]". So
    this looks at what send_command() reads: only the end of it, only while the
    device is quiet, and only at an unfinished line that is not our own echo."""
    read = getattr(conn, "read_channel", None)
    seen: list[str] = []
    last_data = time.monotonic()

    def watched() -> str:
        nonlocal last_data
        data = read()
        if data:
            # Netmiko puts back what it read past the echo and reads it again
            if not (seen and seen[-1].endswith(data)):
                seen.append(data)
            last_data = time.monotonic()
        elif seen and time.monotonic() - last_data >= QUESTION_QUIET:
            tail = "".join(seen[-20:])[-400:].rstrip(" ")
            if not tail.endswith(("\n", "\r", cmd.strip())) and pending_prompt(tail, device_type):
                out = "".join(seen)
                raise _QuestionAsked(out.rpartition(cmd.strip())[2] or out)
            last_data = time.monotonic()        # no question: look again after the next pause
        return data

    conn.read_channel = watched
    try:
        yield
    finally:
        del conn.read_channel


def _send_units(lines: list[str]) -> list[tuple[int, list[str]]]:
    """Split a change into what is sent in one go: (index of the first line, lines).
    That is one line each, except for a multi-line banner: the device shows no
    prompt before its closing delimiter, so waiting for one after each line hangs."""
    units: list[tuple[int, list[str]]] = []
    i = 0
    while i < len(lines):
        end = i + 1
        m = re.match(r"\s*banner\s+\S+\s+(\^C|\S)(.*)$", lines[i], re.I)
        if m and m.group(1) not in m.group(2):
            while end < len(lines) and m.group(1) not in lines[end]:
                end += 1
            end = min(end + 1, len(lines))
        units.append((i, lines[i:end]))
        i = end
    return units


class Budget:
    """The time one tool call has left, and the handle to stop it: while the call
    holds a session, the session's owner is this budget, so Pool.abort() closes
    that call's connection and no other."""

    def __init__(self, seconds: float):
        self.seconds = seconds
        self.started = time.monotonic()
        self.until = self.started + seconds
        self.session: _Session | None = None    # the session the call holds right now

    def left(self) -> float:
        return self.until - time.monotonic()

    def elapsed(self) -> float:
        return time.monotonic() - self.started

    def require(self) -> None:
        """DeadlineExceeded unless there is time left to start another step."""
        if self.left() < MIN_STEP:
            raise DeadlineExceeded(f"deadline of {self.seconds:g}s reached")

    @property
    def device(self) -> str:
        return self.session.device.name if self.session else ""


def _step(budget: Budget | None, seconds: float) -> float:
    """Timeout for the next step: its own limit, but never past the deadline."""
    if budget is None:
        return seconds
    budget.require()
    return min(seconds, budget.left())


class _Session:
    def __init__(self, device: Device):
        self.device = device
        self.lock = threading.Lock()
        self.conn = None
        self.owner: Budget | None = None    # set while a call holds the lock
        self.last_used = 0.0

    def open(self):
        if self.conn is not None and self._alive():
            return self.conn
        log.info("connecting to %s (%s)", self.device.name, self.device.device_type)
        self.conn = ConnectHandler(**self.device.netmiko_kwargs())
        plat = self.device.platform
        if self.device.secret and plat.enable:
            self.conn.enable()
        # Do NOT call disable_paging() here: Netmiko's session_preparation already
        # handles paging per platform. A second invocation re-runs config dialogs on
        # some platforms (FortiGate!) and leaves unread data in the channel, which
        # makes the FIRST real command time out. Instead, sync the channel:
        try:
            self.conn.find_prompt()
        except Exception:
            pass
        # Per-platform session setup (session.prep; Huawei: mmi-mode, so maintenance
        # commands stop asking "Continue? [Y/N]"). Never fatal - an image that does
        # not know the command just answers with an error we ignore.
        for cmd in plat.prep:
            try:
                self.conn.send_command(cmd, read_timeout=15)
            except Exception as exc:
                log.warning("%s: session prep '%s' failed (%s) - continuing",
                            self.device.name, cmd, type(exc).__name__)
        return self.conn

    def _alive(self) -> bool:
        """Is the pooled SSH session still open, as far as this side knows?

        Sends nothing. Netmiko's is_alive() writes a NUL byte to the CLI, after
        which FortiOS does not show the prompt the next command waits for (10 s
        until ReadTimeout, #59). A connection that died silently is not noticed -
        is_alive() did not notice it either; run() reconnects for reads."""
        try:
            channel = self.conn.remote_conn
            return not channel.closed and channel.get_transport().is_active()
        except Exception:       # e.g. a channel abort() took away
            return False

    def abort(self):
        """Kill the connection under a call that is still running on it. Does NOT
        take the lock - the hung call holds it. Closing the socket alone is not
        enough: Netmiko polls a closed paramiko channel until its read_timeout
        (recv_ready() just stays False), so the channel is taken away as well and
        the call's next read or write raises. It then releases the lock, and the
        next call reconnects."""
        conn = self.conn
        if conn is None:
            return
        try:
            if getattr(conn, "remote_conn_pre", None) is not None:
                conn.remote_conn_pre.close()
        except Exception:
            pass
        if getattr(conn, "channel", None) is not None:
            conn.channel.remote_conn = None

    def drop(self):
        """close() for a session in an unknown state (a command failed or timed
        out). A graceful disconnect first checks for config mode, which waits for
        a prompt the busy device never sends (~10s seen on Linux after a step
        timeout) - so take the channel away first, then close."""
        self.abort()
        self.close()

    def close(self):
        if self.conn is not None:
            try:
                self.conn.disconnect()
            except Exception:
                pass
            self.conn = None

    def matches(self, device: Device) -> bool:
        """True if `device` would connect exactly like this session does.
        Covers host, port, username, password and secret."""
        return self.device.netmiko_kwargs() == device.netmiko_kwargs()


class Pool:
    def __init__(self):
        self._sessions: dict[str, _Session] = {}
        self._guard = threading.Lock()
        t = threading.Thread(target=self._reaper, daemon=True, name="wirehand-reaper")
        t.start()

    def _get(self, device: Device) -> _Session:
        stale = None
        with self._guard:
            s = self._sessions.get(device.name)
            if s is not None and not s.matches(device):
                # Credentials or connection parameters were corrected in the
                # inventory: retire the pooled session so the next open uses the
                # new ones instead of re-failing with the old ones.
                log.info("%s: connection parameters changed, dropping pooled session", device.name)
                stale, s = s, None
            if s is None:
                s = _Session(device)
                self._sessions[device.name] = s
        if stale is not None:
            self._close_async(stale)
        return s

    @staticmethod
    def _close_async(s: _Session) -> None:
        """Close a retired session without making the caller wait for a command
        that may still be running on it."""
        def _worker():
            with s.lock:
                s.close()
        threading.Thread(target=_worker, daemon=True, name="wirehand-close").start()

    @staticmethod
    @contextmanager
    def _locked(s: _Session, budget: Budget | None):
        """Hold the session's lock, waiting at most LOCK_WAIT for it. A call that
        hangs on a device must not make every later call hang behind it.
        Inside hold() the same call already has the lock and just carries on."""
        if budget is not None and s.owner is budget:
            yield
            return
        wait = _step(budget, LOCK_WAIT)
        if not s.lock.acquire(timeout=wait):
            raise DeviceBusy(
                f"DEVICE BUSY: {s.device.name} is still working on another call (waited "
                f"{wait:.0f}s). Nothing was sent to the device by this call. It can be retried "
                f"in a minute.")
        s.owner = budget
        if budget is not None:
            budget.session = s
        try:
            yield
        finally:
            s.owner = None
            s.lock.release()

    @contextmanager
    def hold(self, device: Device, budget: Budget):
        """Keep the device for several run() / configure() calls with this budget,
        so that no other wirehand call gets in between. Connects first: what fails
        here failed before anything was sent."""
        s = self._get(device)
        with self._locked(s, budget):
            self._open_or_raise(s)
            yield

    def snapshot(self, device: Device, budget: Budget | None = None) -> str:
        """The device's configuration, from the platform's snapshot command.
        RuntimeError if that did not work: an error text must never be saved as
        if it were the configuration."""
        cmd = device.platform.snapshot
        out = self.run(device, [cmd], budget=budget, strict=True)[0][1]
        text = out.strip()
        if not text:
            raise RuntimeError(f"'{cmd}' on {device.name} returned nothing")
        if len(text.splitlines()) <= SNAPSHOT_ERROR_MAX_LINES and SNAPSHOT_ERROR.search(text):
            raise RuntimeError(f"{device.name} did not accept '{cmd}': {text}")
        return out

    @staticmethod
    def abort(budget: Budget) -> None:
        """Force-close the connection the call with this budget is still using."""
        s = budget.session
        if s is not None and s.owner is budget:
            log.warning("%s: call ran past its %gs deadline - closing the connection",
                        s.device.name, budget.seconds)
            s.abort()

    def run(self, device: Device, commands: list[str], timeout: int = CMD_TIMEOUT,
            prompts: str = "no", idempotent: bool = True,
            budget: Budget | None = None, strict: bool = False) -> list[tuple[str, str]]:
        """Run exec-mode commands sequentially. Returns [(cmd, output)].

        `prompts` says what to do when a device answers with a question instead
        of doing the work ("Continue? [Y/N]:"):
          "no"  - answer it away (read paths must not change anything, and the
                  session must not be left hanging at the question)
          "yes" - go ahead; only confirm_change uses this, where a human has
                  already approved the operation.

        `idempotent=False` is for commands that change the device: a failed
        command is NOT retried (it may have run already) and raises
        OutcomeUnknown instead of turning into an error line in the output.

        `strict=True` raises RuntimeError when a command failed twice, instead of
        returning the error as that command's output.

        `budget` caps the lock wait and every step at the time left in the tool
        call's deadline; with none left, DeadlineExceeded is raised before the
        next command is sent.
        """
        s = self._get(device)
        with self._locked(s, budget):
            conn = self._open_or_raise(s)
            results = []
            for cmd in commands:
                step = _step(budget, timeout)
                if conn is None:       # dropped after the previous command failed twice
                    conn = self._open_or_raise(s)
                try:
                    out = self._send(conn, device, cmd, step, prompts, budget)
                except AuthError:
                    raise          # wrong credentials: an immediate retry cannot fix that
                except Exception as first_exc:
                    if isinstance(first_exc, DeadlineExceeded):
                        s.drop()      # it may be sitting at a device question
                        raise
                    if not idempotent:
                        # The command may have run. Running it again could apply it
                        # twice; the session is in an unknown state either way.
                        s.drop()
                        raise OutcomeUnknown(device.name, f"'{cmd}'", first_exc) from first_exc
                    # Pooled sessions can be half-dead (device-side idle timeout kills the
                    # TCP session, _alive() does not notice). Reconnect and retry ONCE -
                    # read commands are idempotent, so this is safe.
                    s.drop()
                    step = _step(budget, timeout)      # no retry once the deadline is (nearly) up
                    log.warning("%s: '%s' failed (%s), reconnecting and retrying once",
                                device.name, cmd, type(first_exc).__name__)
                    conn = self._open_or_raise(s)
                    try:
                        out = self._send(conn, device, cmd, step, prompts, budget)
                    except Exception as exc:
                        s.drop()
                        conn = None
                        if isinstance(exc, DeadlineExceeded):
                            raise
                        if strict:
                            raise RuntimeError(f"'{cmd}' on {device.name} failed (after reconnect+retry): "
                                               f"{type(exc).__name__}: {exc}") from exc
                        out = (f"[error running command (after reconnect+retry): "
                               f"{type(exc).__name__}: {exc}]")
                results.append((cmd, out or ""))
            s.last_used = time.time()
            return results

    def _send(self, conn, device: Device, cmd: str, timeout: float, prompts: str,
              budget: Budget | None = None) -> str:
        try:
            with _question_watch(conn, device.device_type, cmd):
                out = conn.send_command(cmd, read_timeout=timeout, strip_command=True) or ""
        except _QuestionAsked as asked:
            out = asked.output
        return self._settle(conn, device, out, timeout, prompts, budget)

    def _settle(self, conn, device: Device, out: str, timeout: float, prompts: str,
                budget: Budget | None = None) -> str:
        """Answer a question the device asked instead of running the command."""
        if prompts not in ("yes", "no"):
            return out
        for _ in range(MAX_PROMPT_ANSWERS):
            hit = pending_prompt(out, device.device_type)
            if hit is None:
                return out
            question, yes, no = hit
            answer = yes if prompts == "yes" else no
            log.info("%s: device asked %r -> answering %r", device.name, question, answer)
            more = conn.send_command_timing(answer, strip_prompt=False, strip_command=False,
                                            read_timeout=_step(budget, timeout)) or ""
            out = f"{out}\n{more}"
        log.warning("%s: still at a prompt after %d answers", device.name, MAX_PROMPT_ANSWERS)
        return out

    def reset(self, device: Device) -> None:
        """Drop the pooled session, e.g. after it was left at a question we could
        not answer. The next call reconnects."""
        s = self._sessions.get(device.name)
        if s is not None:
            self._close_async(s)

    def configure(self, device: Device, lines: list[str], commit: bool,
                  budget: Budget | None = None) -> str:
        """Apply configuration lines, as the platform's change.apply/finish say:
        - apply shell:  every line is a command of its own, in exec mode
        - apply config_set, then finish
            commit: commit, then leave config mode       (IOS-XR, VRP8, Junos)
            save:   leave config mode, then save_config  (IOS, NX-OS, EOS, VRP5)
            none:   nothing - the lines close their own blocks (FortiOS 'end')
        `commit=False` skips the commit/save step.

        Every step gets CHANGE_CMD_TIMEOUT, capped at what is left of `budget`.
        save_config() takes no timeout in any Netmiko driver; only the deadline
        bounds it.
        """
        s = self._get(device)
        t = CHANGE_CMD_TIMEOUT
        with self._locked(s, budget):
            conn = self._open_or_raise(s)
            plat = device.platform
            views = ""          # note on the sub-views left for rejected lines (close_views)
            try:
                if plat.shell:
                    chunks = []
                    for ln in lines:
                        chunks.append(f"$ {ln}\n" + (conn.send_command(ln, read_timeout=_step(budget, t)) or ""))
                    out = "\n".join(chunks)
                else:
                    if plat.config_command:
                        self._enter_config(conn, device, _step(budget, t))
                    if plat.error_rx:
                        out, views = self._config_checked(conn, s, device, lines, budget, t)
                    else:
                        out = conn.send_config_set(lines, read_timeout=_step(budget, t), exit_config_mode=False)
                    if plat.finish == "commit":
                        out += "\n" + (self._commit(conn, _step(budget, t)) if commit else "")
                        conn.exit_config_mode()
                    elif plat.finish == "save":
                        conn.exit_config_mode()
                        if commit:
                            _step(budget, t)
                            out += "\n" + conn.save_config()
                # A config session can end on a question too ('Save? [Y/N]').
                out = self._settle(conn, device, out, t, "yes", budget)
                if views:
                    out = views + "\n\n" + out
            except (AuthError, ConfigRejected, DeviceBusy):
                raise
            except Exception as exc:
                # Part of the change may be on the device, maybe uncommitted in
                # config mode: never reuse this session.
                s.drop()
                if isinstance(exc, DeadlineExceeded):
                    raise
                raise OutcomeUnknown(device.name, "the configuration change", exc) from exc
            finally:
                s.last_used = time.time()
            return out

    @staticmethod
    def _enter_config(conn, device: Device, timeout: float) -> None:
        """Enter config mode with change.config_command. DeviceBusy if the device
        refuses, e.g. 'configure exclusive' on Junos while another user has
        uncommitted changes: no line of the change was sent then, and the session
        is still at its normal prompt."""
        out = conn.send_command(device.platform.config_command, expect_string=r"[>#]\s*$",
                                read_timeout=timeout) or ""
        if not conn.check_config_mode():
            raise DeviceBusy(
                f"DEVICE BUSY: {device.name} refused configuration mode, probably because another user "
                f"is changing the configuration. Nothing was sent to the device by this call. The "
                f"device said:\n{out.strip()}\n")

    @staticmethod
    def _discarded(conn, device: Device, timeout: float) -> bool:
        """After change.config_errors.discard: does the device show that nothing
        is uncommitted any more (dirty_prompt and/or verify)?"""
        plat = device.platform
        prompt = conn.find_prompt()
        if plat.dirty_prompt is not None and plat.dirty_prompt.search(prompt):
            log.warning("%s: still uncommitted after discard (prompt %r)", device.name, prompt)
            return False
        if plat.clean_rx is not None:
            shown = conn.send_command(plat.verify_cmd, read_timeout=timeout) or ""
            if not plat.clean_rx.search(shown):
                log.warning("%s: still uncommitted after discard (%r shows %r)",
                            device.name, plat.verify_cmd, shown)
                return False
        return True

    def _config_checked(self, conn, s: _Session, device: Device, lines: list[str],
                        budget: Budget | None, t: float) -> tuple[str, str]:
        """send_config_set one line (_send_units) at a time and stop at the first line the
        device rejects (change.config_errors.patterns). Netmiko's own
        error_pattern raises without the output, and a batch would carry on: in
        Huawei's mmi-mode the lines after a rejected 'interface Y' land in the
        view of interface X.

        With change.close_views.retry_on, a line rejected that way inside a
        sub-view is sent again after leaving the view with close_views.command,
        up to system-view - what VRP itself does outside mmi-mode. Only the
        device decides where a line belongs; wirehand needs no list of commands.
        Returns (output, a note on every view left that way, or "").

        Raises ConfigRejected after cleaning up: on a commit platform the
        candidate is discarded (change.config_errors.discard), on a save platform
        nothing is saved, on FortiOS the unfinished entry is discarded. Either way the session is dropped - it may sit in a
        sub-view."""
        plat = device.platform
        out = ""
        notes: list[str] = []
        closes = 0

        def send(unit: list[str], first: bool = False) -> str:
            nonlocal out
            part = conn.send_config_set(unit, read_timeout=_step(budget, t),
                                        enter_config_mode=first, exit_config_mode=False) or ""
            out += part
            return part

        system = None
        if plat.retry_rx:
            conn.config_mode()
            system = plat.view_of(conn.find_prompt())
            if system is None:
                log.warning("%s: system-view prompt not recognised, no fallback to parent views", device.name)
        for i, unit in _send_units(lines):
            ln = lines[i]
            part = send(unit, first=(i == 0 and system is None))
            err = plat.config_error(part)
            left: list[str] = []
            while err is not None and system is not None and plat.retry_in_parent(part) \
                    and len(left) < MAX_VIEW_DEPTH:
                view = plat.view_of(conn.find_prompt())
                if view is None or view == system:
                    break
                if plat.config_error(send([plat.close_cmd])):
                    break
                left.append(view)
                part = send(unit)
                err = plat.config_error(part)
            if left:
                log.info("%s: line %d %r: left %s with %r", device.name, i + 1, ln, left, plat.close_cmd)
                if err is None:
                    closes += len(left)
                    notes.append(f"  line {i + 1} {ln!r}: rejected in {' and '.join(map(repr, left))}, "
                                 f"accepted after {len(left)} {plat.close_cmd!r}")
                else:
                    err += (f" (also after leaving {' and '.join(map(repr, left))} with "
                            f"{plat.close_cmd!r})")
            if err is None:
                continue
            log.warning("%s: line %d of %d rejected (%r): %s", device.name, i + 1, len(lines), ln, err)
            if plat.finish == "save":
                state = "partial" if i else "nothing"
            else:
                state = "unverified"
                try:
                    for cmd in plat.discard:
                        out += "\n" + (conn.send_config_set([cmd], read_timeout=_step(budget, t),
                                                             enter_config_mode=False, exit_config_mode=False) or "")
                    if plat.discard and self._discarded(conn, device, _step(budget, t)):
                        state = "discarded"
                except Exception as exc:
                    log.warning("%s: discarding the rejected change failed: %s: %s",
                                device.name, type(exc).__name__, exc)
                if plat.already_applied(lines[:i]):
                    state = "partial"
            s.drop()
            raise ConfigRejected(device.name, lines, i, err, out, state)
        if not notes:
            return out, ""
        return out, (f"{closes} {plat.close_cmd!r} line(s) sent where the device rejected a line inside a "
                     f"sub-view (mmi-mode does not fall back to the parent view):\n" + "\n".join(notes))

    @staticmethod
    def _commit(conn, timeout: float) -> str:
        """commit() with an explicit read_timeout where the driver takes one
        (IOS-XR, VRPv8, Junos: default 120s, longer than any deadline)."""
        if "read_timeout" in inspect.signature(conn.commit).parameters:
            return conn.commit(read_timeout=timeout)
        return conn.commit()

    def _open_or_raise(self, s: _Session):
        try:
            return s.open()
        except NetmikoAuthenticationException as exc:
            s.close()
            raise AuthError(
                f"AUTHENTICATION FAILED for '{s.device.name}' ({s.device.device_type}, user "
                f"'{s.device.username}'). The device rejected the stored credentials.\n"
                f"Do NOT repeat this call with the same credentials: it will fail again and may "
                f"lock the account. Stop working on '{s.device.name}' for now and continue with "
                f"the other devices if the task involves several.\n"
                f"Tell the user that the credentials for '{s.device.name}' must be corrected "
                f"server-side, in config/inventory.yaml or in the containerlab credential "
                f"override for that kind. Changes to inventory.yaml are picked up automatically "
                f"within ~{RESCAN_SECONDS}s; list_devices(refresh=true) applies them immediately. "
                f"Credentials that come from an environment variable ('env:NAME') need "
                f"`docker compose up -d`.\n"
                f"This failure is NOT permanent: as soon as the user says the credentials have "
                f"been corrected, retry '{s.device.name}' normally - the corrected credentials "
                f"are used automatically, and no restart of this session is needed."
            ) from exc
        except NetmikoTimeoutException as exc:
            s.close()
            raise RuntimeError(f"connection timeout to {s.device.name}") from exc

    def _reaper(self):
        while True:
            time.sleep(30)
            now = time.time()
            with self._guard:
                sessions = list(self._sessions.values())
            for s in sessions:
                if s.conn is not None and now - s.last_used > IDLE_SECONDS and s.lock.acquire(blocking=False):
                    try:
                        log.info("closing idle session to %s", s.device.name)
                        s.close()
                    finally:
                        s.lock.release()

    def close_all(self):
        for s in list(self._sessions.values()):
            with s.lock:
                s.close()


CHECK_TIMEOUT = float(os.environ.get("WIREHAND_CHECK_TIMEOUT", "2"))


def tcp_reachable(host: str, port: int, timeout: float = CHECK_TIMEOUT) -> bool:
    """True if a TCP connection to host:port succeeds within timeout."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def check_devices(devices: list[Device]) -> dict[str, bool]:
    """Concurrent SSH-port reachability check from the wirehand host.
    Verifies network path + listening sshd, NOT credentials."""
    with ThreadPoolExecutor(max_workers=min(32, max(1, len(devices)))) as ex:
        results = ex.map(lambda d: (d.name, tcp_reachable(d.host, d.port)), devices)
        return dict(results)
