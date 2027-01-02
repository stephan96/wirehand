# SPDX-FileCopyrightText: 2026 Stephan Baenisch
# SPDX-License-Identifier: Apache-2.0
"""Devices that ask before they act.

Netmiko's send_command returns as soon as the output looks like a prompt, and
the ']' in '[Y/N]' is enough - so the command has not run, the session waits at
the question, and wirehand used to report success anyway. Observed on Huawei
VRPv8: rollback_change said "ROLLED BACK" while the device was still asking.
"""
import time

import pytest

from app import platforms
from app.platforms import pending_prompt

# Verbatim device output (VRPv8 NE40E V800R023, IOS-XR 24.2.2 from the lab).
VRP_ROLLBACK = ("Warning: This operation will revert configuration changes to the previous status. "
                "During the rollback configuration process, some configurations involving differences "
                "may be temporarily invalid. Continue? [Y/N]:")
XR_ROLLBACK_OK = ("Loading Rollback Changes.\nLoaded Rollback Changes in 1 sec\nCommitting.\n"
                  "3 items committed in 1 sec (2)items/sec\nUpdating.\n"
                  "Configuration successfully rolled back 1 commits.")
IOS_CLEAR = 'Clear "show interface" counters on all interfaces [confirm]'
JUNOS_COMMIT = "Commit? [yes,no] (yes)"


def test_detects_real_device_questions():
    for text, answer in [(VRP_ROLLBACK, "Y"), (IOS_CLEAR, "y"), (JUNOS_COMMIT, "yes"),
                         ("Are you sure? (y/n)[n]:", "y"), ("Do you want to continue? (y/n)", "y")]:
        hit = pending_prompt(text)
        assert hit is not None, text
        assert hit[1] == answer, (text, hit)


def test_output_that_is_not_a_question():
    for text in [XR_ROLLBACK_OK, "", "interface Loopback0\n ipv4 address 1.1.1.1/32",
                 "Configuration rollback succeeded.", "% No such configuration item(s)"]:
        assert pending_prompt(text) is None, text


def test_only_the_tail_counts():
    """A config that merely mentions a question is not a pending prompt."""
    cfg = "interface Gi0/0\n description uplink - continue? [Y/N] see ticket 42\n!\ninterface Gi0/1\n"
    assert pending_prompt(cfg + "x" * 300) is None


def test_vrp_gets_mmi_mode_on_session_open():
    """Huawei's own switch for 'a machine is typing' - it stops the questions."""
    assert platforms.get("huawei_vrpv8").prep == ("mmi-mode enable",) == platforms.get("huawei").prep
    assert platforms.get("cisco_ios").prep == () == platforms.get("cisco_xr").prep


# The rest needs netmiko (app.transport imports it). Skipped where it is absent,
# so the dependency-free part of the suite still runs.
try:
    from app import transport
    from app.transport import MAX_PROMPT_ANSWERS, Pool
    HAVE_NETMIKO = True
except ImportError:                      # pragma: no cover
    HAVE_NETMIKO = False


class FakeConn:
    """Answers with a question until it has been answered `asks` times."""
    def __init__(self, asks=1, question=VRP_ROLLBACK):
        self.asks, self.question, self.sent = asks, question, []

    def send_command(self, cmd, **kw):
        self.sent.append(cmd)
        return self.question if self.asks else "done"

    def send_command_timing(self, cmd, **kw):
        self.sent.append(cmd)
        self.asks -= 1
        return self.question if self.asks else "Configuration rollback succeeded."


class _Dev:
    name, device_type = "vrp1", "huawei_vrpv8"


def test_settle_answers_yes_for_an_approved_change():
    if not HAVE_NETMIKO:
        return
    conn = FakeConn(asks=1)
    out = Pool.__new__(Pool)._settle(conn, _Dev(), VRP_ROLLBACK, 60, "yes")
    assert conn.sent == ["Y"], conn.sent
    assert "rollback succeeded" in out and pending_prompt(out) is None


def test_settle_backs_out_on_the_read_path():
    """A read must never answer 'yes' to a question it did not expect."""
    if not HAVE_NETMIKO:
        return
    conn = FakeConn(asks=1)
    Pool.__new__(Pool)._settle(conn, _Dev(), VRP_ROLLBACK, 60, "no")
    assert conn.sent == ["N"], conn.sent


def test_settle_gives_up_instead_of_looping():
    if not HAVE_NETMIKO:
        return
    conn = FakeConn(asks=99)
    out = Pool.__new__(Pool)._settle(conn, _Dev(), VRP_ROLLBACK, 60, "yes")
    assert len(conn.sent) == MAX_PROMPT_ANSWERS
    assert pending_prompt(out) is not None     # still stuck -> caller must not claim success


def test_settle_does_nothing_when_there_is_no_question():
    if not HAVE_NETMIKO:
        return
    conn = FakeConn(asks=0)
    assert Pool.__new__(Pool)._settle(conn, _Dev(), XR_ROLLBACK_OK, 60, "yes") == XR_ROLLBACK_OK
    assert conn.sent == []


# --- questions that do not look like a device prompt (#63) ----------------------
class ReadingConn:
    """send_command() that reads until the device prompt, like Netmiko's: the
    device sends `chunks`, then stays quiet."""
    def __init__(self, chunks):
        self.chunks, self.answers = list(chunks), []

    def read_channel(self):
        return self.chunks.pop(0) if self.chunks else ""

    def send_command(self, cmd, **kw):
        out = ""
        for _ in range(400):
            out += self.read_channel()
            if "r1#" in out:
                return out
            time.sleep(0.001)
        raise TimeoutError("Pattern not detected: 'r1#' in output.")

    def send_command_timing(self, cmd, **kw):
        self.answers.append(cmd)
        return "r1#"


class _Ios:
    name, device_type = "r1", "cisco_xe"


def _send(monkeypatch, chunks, prompts, cmd="clear counters"):
    if not HAVE_NETMIKO:
        pytest.skip("needs netmiko")
    # Patch the module Pool came from: other test files reload app.*, so importing
    # app.transport here could return a second copy that Pool does not use.
    monkeypatch.setattr(transport, "QUESTION_QUIET", 0.02)
    conn = ReadingConn(chunks)
    out = Pool.__new__(Pool)._send(conn, _Ios(), cmd, 5, prompts)
    assert "read_channel" not in vars(conn), "the watch must be removed again"
    return conn, out


@pytest.mark.parametrize("prompts, answer", [("yes", "y"), ("no", "n")])
def test_confirm_question_is_answered(monkeypatch, prompts, answer):
    """An approved change goes ahead, the read path declines."""
    # the question twice: Netmiko puts back what it read past the echo
    conn, out = _send(monkeypatch, ["clear counters\n" + IOS_CLEAR, IOS_CLEAR], prompts)
    assert out.count("[confirm]") == 1
    assert conn.answers == [answer] and out.startswith("\nClear") and pending_prompt(out) is None


@pytest.mark.parametrize("chunks, cmd", [
    # a pause in the middle of the output, right after a line that looks like a question
    (["show run\n", " description reload [confirm]\n"] + [""] * 60 + ["end\nr1#"], "show run"),
    # a pause after the echo of a command that looks like one
    (["show log | include [confirm]"] + [""] * 60 + ["\nr1#"], "show log | include [confirm]"),
])
def test_output_that_only_mentions_a_question_is_read_to_the_end(monkeypatch, chunks, cmd):
    conn, out = _send(monkeypatch, chunks, "no", cmd)
    assert conn.answers == [] and out.endswith("r1#")
