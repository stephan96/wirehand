# SPDX-FileCopyrightText: 2026 Stephan Baenisch
# SPDX-License-Identifier: Apache-2.0
"""install.sh, driven through a pseudo-terminal like a user would. docker, curl and
sudo are stubs, so nothing is installed or started; the inventory the installer
writes is loaded with wirehand's own code."""
import os
import pty
import re
import select
import shutil
import signal
import stat
import subprocess
import sys
import termios
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent

DOCKER_STUB = r'''#!{python}
import os, re, subprocess, sys
args = sys.argv[1:]
line = " ".join(args)
with open(os.environ["STUB_LOG"], "a") as f:
    f.write("docker " + line.replace("\n", " ") + "\n")
if args[0] == "inspect":
    print("true" if "State.Running" in line else os.environ["STUB_CONTAINER_DIR"])
elif args[:2] == ["compose", "version"]:
    print("2.35.0")
elif args[0] == "--version":
    print("Docker version 28.1.0")
elif args[0] == "version":
    print("28.1.0")
elif args[:2] == ["compose", "run"]:
    env = dict(os.environ, PYTHONPATH=os.getcwd(), WIREHAND_CLAB_DIR="")
    for l in open(".env"):
        if re.match(r"[A-Z]\w*=", l) and not l.startswith("WIREHAND_"):
            k, v = l.rstrip("\n").split("=", 1)
            env[k] = v
    for a in args:
        if a.startswith("WIREHAND_INVENTORY="):
            env["WIREHAND_INVENTORY"] = a.split("=", 1)[1].replace("/app/", os.getcwd() + "/")
    cmd = args[args.index("python") + 1:]
    sys.exit(subprocess.run([sys.executable, *cmd], env=env).returncode)
'''

CURL_STUB = r'''#!{python}
import os, sys
url = sys.argv[-1]
header = sys.stdin.read().strip() if "@-" in sys.argv else ""
with open(os.environ["STUB_LOG"], "a") as f:
    f.write("curl " + " ".join(sys.argv[1:]) + " <<< " + header + "\n")
print('{"status":"ok"}' if url.endswith("/health") else "NAME PLATFORM")
'''


def wait_for_echo_off(fd, end):
    """Waits until the terminal behind the pty master fd no longer echoes input.
    Returns False if that has not happened by the time end."""
    while termios.tcgetattr(fd)[3] & termios.ECHO:     # [3]: local modes
        if time.time() > end:
            return False
        time.sleep(0.001)
    return True


@pytest.fixture
def wh(tmp_path):
    return Setup(tmp_path)


class Setup:
    def __init__(self, tmp: Path):
        self.home = tmp / "home"
        self.dir = tmp / "wirehand"
        self.log = tmp / "log"
        self.bin = tmp / "bin"
        for d in (self.home, self.dir, self.bin):
            d.mkdir()
        self.log.touch()
        for item in ("install.sh", ".env.example", "docker-compose.yml"):
            shutil.copy(REPO / item, self.dir)
        shutil.copytree(REPO / "app", self.dir / "app", ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copytree(REPO / "config", self.dir / "config",
                        ignore=shutil.ignore_patterns("inventory.yaml", "inventory.yaml.bak*", "local"))
        self.stub("docker", DOCKER_STUB.replace("{python}", sys.executable))
        self.stub("curl", CURL_STUB.replace("{python}", sys.executable))
        self.stub("sudo", '#!/bin/sh\necho "sudo $*" >> "$STUB_LOG"\nexit 1\n')
        self.stub("containerlab", "#!/bin/sh\n")
        self.stub("qrencode", "#!/bin/sh\ncat >/dev/null\necho QR\n")
        self.env = {"PATH": f"{self.bin}:{os.environ['PATH']}", "HOME": str(self.home),
                    "STUB_LOG": str(self.log), "STUB_CONTAINER_DIR": str(self.dir), "TERM": "dumb"}
        self.inventory = self.dir / "config/inventory.yaml"
        self.dotenv = self.dir / ".env"

    def stub(self, name, text):
        path = self.bin / name
        path.write_text(text)
        path.chmod(0o755)

    def hide(self, *names):
        """The host may have these tools: link everything else into a PATH of our own."""
        for name in names:
            (self.bin / name).unlink(missing_ok=True)
        for folder in ("/bin", "/usr/bin"):
            for tool in Path(folder).iterdir():
                link = self.bin / tool.name
                if tool.name not in names and not link.is_symlink() and not link.exists():
                    link.symlink_to(tool)
        self.env["PATH"] = str(self.bin)

    def stub_new(self, name, text):
        """Like stub(), but replaces a symlink instead of writing through it."""
        (self.bin / name).unlink(missing_ok=True)
        self.stub(name, text)

    def run(self, step, dialog=(), piped=False, timeout=30):
        """dialog: (text to wait for, answer). Returns (exit code, output)."""
        script = str(self.dir / "install.sh")
        pid, fd = pty.fork()
        if pid == 0:
            os.chdir(self.home)
            if piped:                                  # curl ... | bash -s <step>
                os.dup2(os.open(script, os.O_RDONLY), 0)
                os.execvpe("bash", ["bash", "-s", *step], self.env)
            os.execvpe("bash", ["bash", script, *step], self.env)
        out, seen, dialog, end = "", 0, list(dialog), time.time() + timeout
        try:
            while True:
                if not select.select([fd], [], [], max(0, end - time.time()))[0]:
                    os.kill(pid, signal.SIGKILL)
                    pytest.fail(f"timeout, waiting for {dialog[:1]}:\n{out}")
                try:
                    data = os.read(fd, 65536)
                except OSError:                        # Linux: EIO when the child is gone
                    break
                if not data:
                    break
                out += data.decode(errors="replace")
                while dialog and (pos := out.find(dialog[0][0], seen)) >= 0:
                    seen = pos + len(dialog[0][0])
                    # The installer prints the question before 'read -s' turns the echo
                    # off. An answer typed in between would show up in the output.
                    if "(hidden)" in out[pos:].split("\n")[0] and not wait_for_echo_off(fd, end):
                        os.kill(pid, signal.SIGKILL)
                        pytest.fail(f"input is not hidden at {dialog[0][0]!r}:\n{out}")
                    os.write(fd, dialog.pop(0)[1].encode() + b"\n")
        finally:
            code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
            os.close(fd)
        assert not dialog, f"never asked: {dialog}\n{out}"
        return code, out

    def values(self):
        return dict(l.split("=", 1) for l in self.dotenv.read_text().splitlines()
                    if re.match(r"[A-Z]\w*=", l))

    def configure(self, mode="totp"):
        dialog = [("Folder with", "none"), ("Approval mode", mode)]
        if mode == "off":
            dialog.append(("Really switch", "y"))
        code, out = self.run(["configure"], dialog)
        assert code == 0, out

    def devices(self):
        """Loads the inventory in a fresh interpreter with the values from .env."""
        code = ("from app.inventory import Inventory\n"
                "for d in Inventory().all(): print(d.name, d.host, d.port, d.device_type,"
                " d.username, d.password, d.secret, d.access, d.description, sep='|')")
        env = {**os.environ, **self.values(), "WIREHAND_INVENTORY": str(self.inventory),
               "WIREHAND_CLAB_DIR": "", "PYTHONPATH": str(self.dir)}
        res = subprocess.run([sys.executable, "-c", code], env=env, cwd=self.dir,
                             capture_output=True, text=True)
        assert res.returncode == 0, res.stderr
        return res.stdout.splitlines()


PAGE_DIALOG = [("User name for the approval page", "stephan"), ("Password, at least", "correct horse"),
               ("Repeat the password", "correct horse"), ("Address", "https://192.0.2.10:8110")]


def device_dialog(name="core-sw1", password="s3cret!%&", kind="cisco_ios", enable=None, access="rw"):
    dialog = [("Add a device now?", "y"), ("Device name", name), ("IP address", "192.0.2.20"),
              ("SSH port", "2222"), ("Device type (", kind), ("Username", "netops"),
              ("Password (hidden)", password)]
    if kind == "cisco_ios":
        dialog.append(("enable password?", "y" if enable else "n"))
        if enable:
            dialog.append(("Enable password (hidden)", enable))
    return dialog + [("Access, ro or rw", access), ("Description", "Core: switch #1"),
                     ("Add this device?", "y")]


def test_configure_creates_private_files_without_example_device(wh):
    wh.configure()
    values = wh.values()
    assert re.fullmatch(r"[0-9a-f]{64}", values["WIREHAND_API_KEY"])
    assert values["WIREHAND_CLAB_DIR"] == "" and values["WIREHAND_CONFIRM_MODE"] == "totp"
    assert "FGT_PASS" in values                     # the example inventory refers to it
    assert not any(k.startswith("LAB_SRV1") for k in values)
    for f in (wh.dotenv, wh.inventory):
        assert stat.S_IMODE(f.stat().st_mode) == 0o600
    assert wh.devices() == []


def test_configure_again_keeps_values_and_makes_a_backup(wh):
    wh.configure(mode="off")
    before = wh.dotenv.read_text()
    wh.inventory.write_text(wh.inventory.read_text() + "# mine\n")
    code, out = wh.run(["configure"], [("Folder with", ""), ("Approval mode", "")])
    assert code == 0, out
    assert wh.dotenv.read_text() == before
    assert wh.inventory.read_text().endswith("# mine\n")
    assert [b.read_text() for b in wh.dir.glob(".env.bak-*")] == [before]


def test_clab_folder_is_checked_and_created(wh):
    code, out = wh.run(["configure"], [
        ("Folder with", "relative/path"), ("Folder with", "/tmp/a$b"),
        ("Folder with", "~/labs"), ("Create it?", "y"), ("Approval mode", "")])
    assert code == 0, out
    assert (wh.home / "labs").is_dir()
    assert wh.values()["WIREHAND_CLAB_DIR"] == str(wh.home / "labs")


def test_approval_off_needs_a_second_yes(wh):
    code, out = wh.run(["configure"], [("Folder with", ""), ("Approval mode", "off"),
                                       ("Really switch", ""), ("Approval mode", "")])
    assert code == 0, out
    assert wh.values()["WIREHAND_CONFIRM_MODE"] == "totp"


def test_up_builds_with_own_uid_and_stores_the_approval_secret(wh):
    wh.configure()
    code, out = wh.run(["up"], [("Press Enter", ""), *PAGE_DIALOG])
    assert code == 0, out
    secret = wh.values()["WIREHAND_TOTP_SECRET"]
    assert re.fullmatch(r"[A-Z2-7]{16,}", secret) and secret in out and "QR" in out
    log = wh.log.read_text()
    assert f"--build-arg APP_UID={os.getuid()} --build-arg APP_GID={os.getgid()}" in log
    assert log.index("compose build") < log.index("compose up -d")
    # the API key is sent, but never as an argument other users could see in 'ps'
    key = wh.values()["WIREHAND_API_KEY"]
    assert f"<<< Authorization: Bearer {key}" in log
    assert all(key not in l.split(" <<< ")[0] for l in log.splitlines())
    assert key not in out
    # a second run keeps the secret
    code, out = wh.run(["up"])
    assert code == 0 and wh.values()["WIREHAND_TOTP_SECRET"] == secret


def test_up_creates_the_login_of_the_approval_page(wh):
    """Also for an installation from before 0.8.0, which has a secret but no login."""
    wh.configure()
    wh.dotenv.write_text(wh.dotenv.read_text().replace("WIREHAND_TOTP_SECRET=", "WIREHAND_TOTP_SECRET=JBSWY3DPEHPK3PXP"))
    name, password, repeat, url = PAGE_DIALOG
    code, out = wh.run(["up"], [
        name, password, (repeat[0], "something else"),                                  # differ
        name, (password[0], "short"), (repeat[0], "short"),                             # refused by app.login
        name, password, repeat, (url[0], "http://192.0.2.10:8110"), url])
    assert code == 0, out
    values = wh.values()
    assert values["WIREHAND_APPROVAL_USER"] == "stephan" and values["WIREHAND_URL"] == url[1]
    assert values["WIREHAND_APPROVAL_PASSWORD_HASH"].startswith("scrypt:")
    for text in (wh.log.read_text(), wh.dotenv.read_text()):       # neither an argument nor stored
        assert password[1] not in text


def test_broken_inventory_is_not_started(wh):
    wh.configure(mode="off")
    wh.inventory.write_text("devices:\n  x: {host: 192.0.2.1}\n")
    code, out = wh.run(["up"], [PAGE_DIALOG[-1]])         # the address matters without approval, too
    assert code == 1 and "missing required key" in out
    assert "compose up" not in wh.log.read_text()


def test_add_devices(wh):
    wh.configure(mode="off")
    comments = [l for l in wh.inventory.read_text().splitlines() if l.lstrip().startswith("#")]
    dialog = (device_dialog(enable="en4ble") +
              [("Add another device?", "y")] + device_dialog("core_sw1", kind="10", access="")[1:] +
              [("Add another device?", "n")])
    code, out = wh.run(["add-device"], dialog)
    assert code == 0, out
    assert sorted(wh.devices()) == [
        "core-sw1|192.0.2.20|2222|cisco_ios|netops|s3cret!%&|en4ble|rw|Core: switch #1",
        "core_sw1|192.0.2.20|2222|linux|netops|s3cret!%&|None|ro|Core: switch #1"]
    assert wh.values()["CORE_SW1_2_PASS"] == "s3cret!%&"      # both names map to CORE_SW1
    assert "s3cret" not in out and "en4ble" not in out
    assert "s3cret" not in wh.inventory.read_text()
    after = wh.inventory.read_text().splitlines()
    assert [l for l in after if l.lstrip().startswith("#")] == comments
    assert stat.S_IMODE(wh.inventory.stat().st_mode) == 0o600


def test_add_device_asks_again_for_unusable_input(wh):
    wh.configure(mode="off")
    dialog = device_dialog(kind="linux")
    dialog[1:1] = [("Device name", "bad name")]
    at = next(i for i, d in enumerate(dialog) if d[0].startswith("Password"))
    dialog[at:at] = [("Password (hidden)", p) for p in ("", "a$b", "a#b", "a'b", 'a"b', "a\\b", "a`b", "a ")]
    code, out = wh.run(["add-device"], dialog + [("Add another", "n")])
    assert code == 0, out
    assert wh.devices()[0].split("|")[5] == "s3cret!%&"


def test_refused_device_leaves_both_files_alone(wh):
    wh.configure(mode="off")
    # another entry is broken, so wirehand refuses the file as a whole
    wh.inventory.write_text("devices:\n  x: {host: 192.0.2.1}\n")
    before = wh.inventory.read_text(), wh.dotenv.read_text()
    code, out = wh.run(["add-device"], device_dialog(kind="linux") + [("Add another", "n")])
    assert "was not added" in out
    assert (wh.inventory.read_text(), wh.dotenv.read_text()) == before
    assert not list(wh.dir.glob("config/*.new"))
    assert "compose up" not in wh.log.read_text()


def test_full_run_piped_into_bash(wh):
    """'curl | bash': stdin is the script, the answers come from the terminal."""
    code, out = wh.run([], [
        ("Install folder", str(wh.dir)), ("Folder with", ""), ("Approval mode", ""),
        ("Press Enter", ""), *PAGE_DIALOG, ("Add a device now?", "")], piped=True)
    assert code == 0, out
    assert "== Done" in out
    assert "sudo" not in wh.log.read_text()


def test_clone_and_update(wh):
    """The GitHub URL is redirected to a local repository."""
    def git(where, *args):
        subprocess.run(["git", "-C", str(where), "-c", "user.name=t", "-c", "user.email=t@example.org",
                        *args], check=True, capture_output=True, env=wh.env)
    git(wh.dir, "init", "-b", "main")
    git(wh.dir, "add", "-A")
    git(wh.dir, "commit", "-m", "one")
    (wh.home / ".gitconfig").write_text(
        f'[url "file://{wh.dir}"]\n\tinsteadOf = https://github.com/stephan96/wirehand.git\n')
    target = wh.home / "docker/wirehand"
    wh.env["STUB_CONTAINER_DIR"] = str(target)
    rest = [("Folder with", ""), ("Approval mode", ""), ("Press Enter", ""), *PAGE_DIALOG, ("Add a device now?", "")]
    code, out = wh.run([], [("Install folder", "~/docker/wirehand")] + rest, piped=True)
    assert code == 0 and (target / ".env").exists(), out

    (wh.dir / "NEW").write_text("x")
    git(wh.dir, "add", "NEW")
    git(wh.dir, "commit", "-m", "two")
    update = [("Install folder", ""), ("Update the existing clone", "y")]
    compose = target / "docker-compose.yml"
    original = compose.read_text()
    compose.write_text(original + "# mine\n")
    code, out = wh.run([], update, piped=True)
    assert code == 1 and "has local changes" in out and not (target / "NEW").exists()

    compose.write_text(original)
    code, out = wh.run([], update + [r for r in rest if r not in [("Press Enter", ""), *PAGE_DIALOG]], piped=True)
    assert code == 0 and (target / "NEW").exists(), out


@pytest.mark.parametrize("answer, works", [("", True), ("", False), ("n", True)])
def test_missing_qrencode_is_offered_but_optional(wh, answer, works):
    wh.hide("qrencode")
    wh.stub_new("apt-get", "#!/bin/sh\n")
    install = f'printf "#!/bin/sh\\n" > {wh.bin}/qrencode; chmod +x {wh.bin}/qrencode' if works else "exit 1"
    wh.stub("sudo", f'#!/bin/sh\necho "sudo $*" >> "$STUB_LOG"\n'
                    f'case "$*" in *"install -y qrencode") {install} ;; esac\n')
    code, out = wh.run(["check"], [("Install qrencode now?", answer)])
    assert code == 0 and "Docker Compose 2.35.0" in out, out      # never fatal
    assert ("install -y qrencode" in wh.log.read_text()) == (answer != "n")
    assert ("could not install qrencode" in out) == (not works)


@pytest.mark.parametrize("podman", [False, True])
def test_docker_install_warns_about_removed_packages(wh, podman):
    wh.hide("docker", "podman", "containerd", "runc")
    if podman:
        wh.stub("podman", "#!/bin/sh\n")
    # Enter means no as soon as something would be lost
    code, out = wh.run(["check"], [("Install Docker now? (y/N)", "") if podman
                                   else ("Install Docker now? (Y/n)", "n")])
    assert code == 1 and "please install Docker" in out
    assert "WARNING: Installing Docker REMOVES" in out
    assert ("Found on this machine: podman" in out) == podman
    assert "sudo" not in wh.log.read_text()


def test_second_installation_is_refused(wh):
    wh.configure(mode="off")
    wh.env["STUB_CONTAINER_DIR"] = "/somewhere/else"
    code, out = wh.run(["up"])
    assert code == 1 and "/somewhere/else already exists" in out
    assert "docker compose" not in wh.log.read_text()


def test_unknown_step_and_missing_terminal(wh):
    assert wh.run(["nonsense"])[0] == 2
    res = subprocess.run(["bash", str(wh.dir / "install.sh")], env=wh.env, stdin=subprocess.DEVNULL,
                         capture_output=True, text=True, start_new_session=True)
    assert res.returncode == 1 and "needs a terminal" in res.stderr
