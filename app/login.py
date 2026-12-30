# SPDX-FileCopyrightText: 2026 Stephan Baenisch
# SPDX-License-Identifier: Apache-2.0
"""Login for the approval page: who the user is, and their browser session.

The only place that decides whether somebody is a valid user is
LocalLogin.check(). To replace the one local user later (OIDC, several users),
write a class with the same `configured`, `setup_hint()` and `check()`.

The login only opens the page. Every approval still needs its own one-time code
(app/approval.py). The API key is not accepted here: the front-end - and with it
the model's side of the setup - knows that key.

Settings (.env): WIREHAND_APPROVAL_USER and WIREHAND_APPROVAL_PASSWORD_HASH,
created with `python -m app.login --new`.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import os
import re
import secrets
import threading
import time
from dataclasses import dataclass, field

USER = (os.environ.get("WIREHAND_APPROVAL_USER") or "").strip()
PASSWORD_HASH = (os.environ.get("WIREHAND_APPROVAL_PASSWORD_HASH") or "").strip()
SESSION_MINUTES = int(os.environ.get("WIREHAND_APPROVAL_SESSION_MINUTES", "480"))

USER_NAME = re.compile(r"[A-Za-z0-9._@-]{1,64}")
MIN_PASSWORD_LENGTH = 10
# scrypt cost: 32 MB and roughly a tenth of a second per round, three rounds.
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2 ** 15, 8, 3
SCRYPT_MAX_MEMORY = 256 * 1024 * 1024

MAX_FAILURES_PER_CLIENT = 5
MAX_FAILURES_TOTAL = 50         # for guesses spread over many addresses
FAILURE_WINDOW_SECONDS = 300
MAX_SESSIONS = 100


# --------------------------------------------------------- password hash ---

def _scrypt(password: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(password.encode(), salt=salt, n=n, r=r, p=p, dklen=32, maxmem=SCRYPT_MAX_MEMORY)


def hash_password(password: str) -> str:
    """'scrypt:n:r:p:salt:hash'. Not the usual '$' as separator, because Docker
    Compose would expand it in .env."""
    salt = secrets.token_bytes(16)
    digest = _scrypt(password, salt, SCRYPT_N, SCRYPT_R, SCRYPT_P)
    encoded = (base64.urlsafe_b64encode(b).decode().rstrip("=") for b in (salt, digest))
    return ":".join(["scrypt", str(SCRYPT_N), str(SCRYPT_R), str(SCRYPT_P), *encoded])


@dataclass(frozen=True)
class PasswordHash:
    """A parsed WIREHAND_APPROVAL_PASSWORD_HASH."""
    n: int
    r: int
    p: int
    salt: bytes
    digest: bytes

    @classmethod
    def parse(cls, text: str) -> "PasswordHash":
        """ValueError if the text is not a hash from hash_password()."""
        try:
            kind, n, r, p, salt, digest = text.split(":")
            parsed = cls(int(n), int(r), int(p), _unbase64(salt), _unbase64(digest))
        except (ValueError, binascii.Error):
            raise ValueError("it is not a hash from 'python -m app.login --new'") from None
        # The bounds keep a mistyped cost from being trivial or from eating all memory.
        cost_ok = 2 ** 14 <= parsed.n <= 2 ** 17 and parsed.n & (parsed.n - 1) == 0 \
            and parsed.r == 8 and 1 <= parsed.p <= 8
        if kind != "scrypt" or not cost_ok or len(parsed.salt) < 16 or len(parsed.digest) != 32:
            raise ValueError("it is not a hash from 'python -m app.login --new'")
        return parsed

    def matches(self, password: str) -> bool:
        return hmac.compare_digest(_scrypt(password, self.salt, self.n, self.r, self.p), self.digest)


def _unbase64(text: str) -> bytes:
    return base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)


# ------------------------------------------------------------ user check ---

@dataclass(frozen=True)
class LoginResult:
    ok: bool
    user: str = ""
    reason: str = ""
    retry_after: int = 0        # seconds; > 0 = locked, the password was not even checked


class LocalLogin:
    """The one local user from .env, with a limit on failed attempts."""

    def __init__(self, user: str = USER, password_hash: str = PASSWORD_HASH):
        self._user = user
        self._hash: PasswordHash | None = None
        self._problem = ""
        self._failures: dict[str, list[float]] = {}     # client address -> times
        self._lock = threading.Lock()
        if not user or not password_hash:
            self._problem = "WIREHAND_APPROVAL_USER or WIREHAND_APPROVAL_PASSWORD_HASH is not set"
        elif not USER_NAME.fullmatch(user):
            self._problem = "WIREHAND_APPROVAL_USER may only contain letters, digits and . _ @ -"
        else:
            try:
                self._hash = PasswordHash.parse(password_hash)
            except ValueError as exc:
                self._problem = f"WIREHAND_APPROVAL_PASSWORD_HASH is not usable: {exc}"

    @property
    def configured(self) -> bool:
        return self._hash is not None

    def setup_hint(self) -> str:
        return (f"The approval page has no usable login: {self._problem}. An operator has to fix this on the "
                f"wirehand host: run `docker exec -it wirehand python -m app.login --new`, put the two lines "
                f"it prints into .env and run `docker compose up -d`.")

    def check(self, user: str, password: str, client: str, now: float | None = None) -> LoginResult:
        """Is this user name and password valid? `client` is the address the
        failures are counted for."""
        now = time.time() if now is None else now
        if self._hash is None:
            return LoginResult(False, reason="no login configured")
        # One check at a time: parallel guesses cannot slip past the limit, and
        # scrypt never needs its memory more than once.
        with self._lock:
            locked = self._locked_for(client, now)
            if locked:
                return LoginResult(False, reason="too many failed logins", retry_after=locked)
            # Always hash, so that the answer takes equally long for an unknown user.
            password_ok = self._hash.matches(password)
            user_ok = hmac.compare_digest(user.encode(), self._user.encode())
            if password_ok and user_ok:
                self._failures.pop(client, None)
                return LoginResult(True, user=self._user)
            self._failures.setdefault(client, []).append(now)
            return LoginResult(False, reason="wrong user name or password")

    def _locked_for(self, client: str, now: float) -> int:
        """Seconds until `client` may try again; 0 = now."""
        recent = {c: [t for t in times if now - t < FAILURE_WINDOW_SECONDS] for c, times in self._failures.items()}
        self._failures = {c: times for c, times in recent.items() if times}
        own = self._failures.get(client, [])
        everyone = sorted(t for times in self._failures.values() for t in times)
        waits = [times[-limit] + FAILURE_WINDOW_SECONDS - now
                 for times, limit in ((own, MAX_FAILURES_PER_CLIENT), (everyone, MAX_FAILURES_TOTAL))
                 if len(times) >= limit]
        return int(max(waits)) + 1 if waits else 0


# -------------------------------------------------------------- sessions ---

@dataclass(frozen=True)
class Session:
    user: str
    expires: float
    csrf: str = field(default_factory=lambda: secrets.token_urlsafe(32))


class SessionStore:
    """Browser sessions, in memory: a restart logs everybody out, like it drops
    the staged changes. The expiry is fixed and not extended by use."""

    def __init__(self, minutes: int = SESSION_MINUTES):
        self.seconds = max(minutes, 1) * 60
        self._sessions: dict[str, Session] = {}
        self._lock = threading.Lock()

    def create(self, user: str) -> str:
        """Start a session and return the token for the cookie."""
        token = secrets.token_urlsafe(32)
        with self._lock:
            self._drop_expired()
            while len(self._sessions) >= MAX_SESSIONS:
                del self._sessions[next(iter(self._sessions))]      # the oldest
            self._sessions[token] = Session(user=user, expires=time.time() + self.seconds)
        return token

    def get(self, token: str) -> Session | None:
        with self._lock:
            self._drop_expired()
            return self._sessions.get(token)

    def end(self, token: str) -> None:
        with self._lock:
            self._sessions.pop(token, None)

    def _drop_expired(self) -> None:
        now = time.time()
        self._sessions = {t: s for t, s in self._sessions.items() if s.expires > now}


# ------------------------------------------------------- operator helper ---

def _read_new_password() -> str:
    """Ask twice on the terminal, without echo."""
    import getpass
    password = getpass.getpass("Password: ")
    if password != getpass.getpass("Repeat the password: "):
        raise SystemExit("the passwords differ")
    return password


def _main() -> None:
    """Print the two .env lines for a new login. Never reachable from the API."""
    import argparse
    import sys
    parser = argparse.ArgumentParser(prog="python -m app.login", description="Login for wirehand's approval page")
    parser.add_argument("--new", action="store_true", help="create the .env lines for a user and password")
    parser.add_argument("--user", help="user name (asked for if missing)")
    parser.add_argument("--password-stdin", action="store_true", help="read the password from standard input")
    args = parser.parse_args()
    if not args.new:
        login = LocalLogin()
        print(f"configured={login.configured}")
        print("\nUse --new to create a login." if login.configured else login.setup_hint())
        return
    user = (args.user or input("User name: ")).strip()
    if not USER_NAME.fullmatch(user):
        raise SystemExit("the user name may only contain letters, digits and . _ @ -")
    password = sys.stdin.readline().rstrip("\r\n") if args.password_stdin else _read_new_password()
    if len(password) < MIN_PASSWORD_LENGTH:
        raise SystemExit(f"the password needs at least {MIN_PASSWORD_LENGTH} characters")
    print(f"WIREHAND_APPROVAL_USER={user}")
    print(f"WIREHAND_APPROVAL_PASSWORD_HASH={hash_password(password)}")
    if not args.password_stdin:         # a script, such as install.sh, stores them itself
        print("\nPut these lines in .env (chmod 600), then `docker compose up -d`.", file=sys.stderr)


if __name__ == "__main__":
    _main()
