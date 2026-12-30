# SPDX-FileCopyrightText: 2026 Stephan Baenisch
# SPDX-License-Identifier: Apache-2.0
"""The approval page: where a human approves one staged change, outside the chat.

Everything in the chat passes through the model, so neither the preview shown
there nor a code typed there says which change the user meant. This page shows
the staged change straight from the server, and the one-time code entered next to
it is bound to that change (ChangeStore.approve). The page never applies
anything; that stays with confirm_change.

The HTML is built here without a template engine: it is one small page, and every
value goes through _text(), which escapes it.
"""
from __future__ import annotations

import hmac
import html
import logging
import os
import secrets
from dataclasses import dataclass
from typing import Callable
from urllib.parse import parse_qs, urlsplit

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from .approval import Approver, ConfigError
from .login import LocalLogin, Session, SessionStore
from .state import ChangeStore, PendingChange, audit

log = logging.getLogger("wirehand.approval_page")

PATH = "/approval"
COOKIE = "wirehand_approval"
MAX_FORM_BYTES = 8192


# ------------------------------------------------------------- page link ---

def page_base_url(value: str) -> str:
    """WIREHAND_APPROVAL_URL as 'scheme://host[:port]', or '' if it is unset or
    unusable. A trailing '/approval' is tolerated; any other path is not, because
    the session cookie is limited to /approval."""
    value = value.strip().rstrip("/").removesuffix(PATH).rstrip("/")
    if not value:
        return ""
    try:
        url = urlsplit(value)
        usable = (url.scheme in ("http", "https") and url.hostname and url.port != 0
                  and value == f"{url.scheme}://{url.netloc}" and "@" not in url.netloc
                  and value.isascii() and value.isprintable() and " " not in value)
    except ValueError:
        usable = False
    if not usable:
        log.warning("WIREHAND_APPROVAL_URL is ignored: it must look like http://<wirehand-host>:8110")
        return ""
    return value


BASE_URL = page_base_url(os.environ.get("WIREHAND_APPROVAL_URL") or "")


def link(change_id: str) -> str:
    """How a tool answer names the page. The address is never guessed from the
    request: the front-end often reaches wirehand under a name that does not work
    in the user's browser."""
    if BASE_URL:
        return f"{BASE_URL}{PATH}#{change_id}"
    return (f"the page {PATH} on the wirehand host, usually http://<wirehand-host>:8110{PATH} "
            f"(WIREHAND_APPROVAL_URL is not set, so wirehand does not know the exact address - do not guess it)")


class ApiOnlyCORSMiddleware(CORSMiddleware):
    """CORS for the tool API only. The approval page is used from its own origin,
    so no other site gets permission to read it, whatever the setting is."""

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and _is_page_path(scope["path"]):
            await self.app(scope, receive, send)
        else:
            await super().__call__(scope, receive, send)


def _is_page_path(path: str) -> bool:
    return path == PATH or path.startswith(PATH + "/")


# ------------------------------------------------------------------ HTML ---

STYLE = """
:root { color-scheme: light dark; --line: #8886; --soft: #8881; --warn: #b45309; --good: #15803d; }
@media (prefers-color-scheme: dark) { :root { --warn: #fbbf24; --good: #4ade80; } }
body { font: 16px/1.5 system-ui, sans-serif; max-width: 60rem; margin: 0 auto; padding: 1rem; }
header { display: flex; justify-content: space-between; align-items: center; gap: 1rem; flex-wrap: wrap; }
h1 { font-size: 1.4rem; } h2 { font-size: 1.15rem; margin: 0 0 .5rem; }
article { border: 1px solid var(--line); border-radius: .5rem; padding: 1rem; margin: 1rem 0; }
article:target { outline: 3px solid var(--warn); }
dl { display: grid; grid-template-columns: max-content 1fr; gap: .2rem 1rem; margin: 0; }
dt { font-weight: 600; } dd { margin: 0; overflow-wrap: anywhere; }
ol { font-family: ui-monospace, monospace; font-size: .9rem; background: var(--soft); padding: .5rem .5rem .5rem 3.5rem; }
li { white-space: pre-wrap; overflow-wrap: anywhere; border-bottom: 1px solid var(--line); }
form { margin: .5rem 0 0; } label { display: block; margin: .5rem 0; }
input, button { font: inherit; padding: .4rem .7rem; }
mark { background: var(--warn); color: Canvas; padding: 0 .2rem; }
.warn { color: var(--warn); font-weight: 600; } .good { color: var(--good); font-weight: 600; }
.note { font-size: .9rem; white-space: pre-line; }
"""


def _text(value: object) -> str:
    """Escape a value for HTML and make invisible characters visible.

    Without the second part a line could look different from what is sent, e.g.
    with a control character or a right-to-left override in it."""
    return "".join(html.escape(ch) if ch.isprintable() else f"<mark>U+{ord(ch):04X}</mark>" for ch in str(value))


def _page(body: str, status: int = 200) -> HTMLResponse:
    nonce = secrets.token_urlsafe(16)
    document = (f'<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">'
                f'<meta name="viewport" content="width=device-width, initial-scale=1">'
                f'<title>wirehand - approve changes</title><style nonce="{nonce}">{STYLE}</style></head>'
                f"<body>{body}</body></html>")
    response = HTMLResponse(document, status_code=status)
    return _harden(response, style=f"'nonce-{nonce}'")


def _harden(response: Response, style: str = "'none'") -> Response:
    """Headers for everything the page sends: no scripts, no framing, no caching.
    The referrer policy must not be 'no-referrer': browsers then send 'Origin:
    null' with a form, and _require_own_origin() would refuse it."""
    response.headers["Content-Security-Policy"] = (
        f"default-src 'none'; style-src {style}; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Cache-Control"] = "no-store"
    return response


def _login_page(message: str = "", status: int = 401) -> HTMLResponse:
    return _page(f"""<h1>wirehand - approve changes</h1>
{f'<p class="warn">{_text(message)}</p>' if message else ''}
<form method="post" action="{PATH}/login">
<label>User name<br><input name="user" autocomplete="username" required autofocus></label>
<label>Password<br><input name="password" type="password" autocomplete="current-password" required></label>
<button>Log in</button></form>""", status)


def _remaining(change: PendingChange) -> str:
    minutes, seconds = divmod(max(int(change.expires_in), 0), 60)
    return f"{minutes} min {seconds:02d} s"


def _csrf_field(session: Session) -> str:
    return f'<input type="hidden" name="csrf" value="{session.csrf}">'


def _change_card(change: PendingChange, needs_code: bool, session: Session) -> str:
    """One staged change, and below it either its state or its own code field."""
    lines = "".join(f"<li>{_text(line)}</li>" for line in change.lines)
    reason = _text(change.reason) if change.reason else "-"
    if change.approved:
        action = ('<p class="good">Approved. Reply in the chat (for example "approved"), '
                  'then the model applies it.</p>')
    elif not needs_code:
        action = "<p>This device needs no approval (confirm: off): the model can apply this change.</p>"
    else:
        action = f"""<form method="post" action="{PATH}/approve" autocomplete="off">{_csrf_field(session)}
<input type="hidden" name="change" value="{_text(change.code)}">
<label>Code from your authenticator app, for change {_text(change.code)} on {_text(change.device)} only<br>
<input name="otp" inputmode="numeric" maxlength="10" autocomplete="one-time-code" required></label>
<button>Approve change {_text(change.code)}</button></form>"""
    note = f'<p class="note">{"<br>".join(_text(n) for n in change.notes)}</p>' if change.notes else ""
    return f"""<article id="{_text(change.code)}"><h2>{_text(change.device)} - change {_text(change.code)}</h2>
<dl><dt>Device</dt><dd>{_text(change.device)} ({_text(change.target)})</dd>
<dt>Mode</dt><dd>{_text(change.mode)}</dd>
<dt>Expires in</dt><dd>{_remaining(change)}</dd>
<dt>Reason</dt><dd>{reason}<br><small class="warn">Written by the model, not checked by wirehand.</small></dd></dl>
<p>Exactly these {len(change.lines)} line(s) are sent:</p><ol>{lines}</ol>{note}{action}</article>"""


# ---------------------------------------------------------------- routes ---

@dataclass
class Services:
    """What the page needs from the running application."""
    changes: ChangeStore
    approver: Approver
    login: LocalLogin
    sessions: SessionStore
    needs_code: Callable[[PendingChange], bool]     # does this change's device need an approval?


async def _form(request: Request) -> dict[str, str]:
    """The fields of an URL-encoded form. Read by hand, because Starlette's form
    parser needs another dependency and has no size limit for this."""
    body = b""
    async for chunk in request.stream():
        body += chunk
        if len(body) > MAX_FORM_BYTES:
            raise HTTPException(413, "form too large")
    try:
        fields = parse_qs(body.decode("ascii"), keep_blank_values=True, errors="strict", max_num_fields=10)
    except ValueError:
        raise HTTPException(400, "not a valid form")
    return {name: values[0] for name, values in fields.items()}


def _require_own_origin(request: Request) -> None:
    """Refuse a form that another site sent. SameSite=Strict is not enough: other
    ports of this host (Open WebUI, for example) count as the same site."""
    origin = request.headers.get("origin")
    if origin is None:          # not a browser; the CSRF token still applies
        return
    own = {f"{request.url.scheme}://{request.headers.get('host', '')}"}
    if BASE_URL:
        own.add(BASE_URL)       # behind a TLS proxy the two differ
    if origin.lower() not in {o.lower() for o in own}:
        raise HTTPException(403, "this form was not sent from the approval page")


def build_router(services: Callable[[], Services]) -> APIRouter:
    """The page's routes. `services` is called per request, so that the page
    always works on the objects the tools use. None of the routes is in the
    OpenAPI schema: they must never be offered to a model as tools."""
    router = APIRouter(prefix=PATH, include_in_schema=False)

    def current_session(request: Request) -> Session | None:
        return services().sessions.get(request.cookies.get(COOKIE, ""))

    def overview(session: Session, message: str = "", status: int = 200) -> HTMLResponse:
        svc = services()
        cards = [_change_card(c, svc.needs_code(c), session) for c in svc.changes.open_changes()]
        body = "".join(cards) or "<p>No open changes.</p>"
        return _page(f"""<header><h1>wirehand - approve changes</h1>
<form method="post" action="{PATH}/logout">{_csrf_field(session)}{_text(session.user)} <button>Log out</button></form></header>
<p>Compare device and lines with what you want to happen. What the chat shows is no proof.
<a href="{PATH}">Reload</a></p>
{f'<p class="warn">{_text(message)}</p>' if message else ''}{body}""", status)

    @router.get("")
    def show(request: Request):
        login = services().login
        if not login.configured:
            return _page(f'<h1>wirehand - approve changes</h1><p class="warn">{_text(login.setup_hint())}</p>', 503)
        session = current_session(request)
        return overview(session) if session else _login_page()

    @router.post("/login", dependencies=[Depends(_require_own_origin)])
    def log_in(request: Request, form: dict = Depends(_form)):
        svc = services()
        if not svc.login.configured:
            return show(request)
        client = request.client.host if request.client else "unknown"
        result = svc.login.check(form.get("user", ""), form.get("password", ""), client)
        if not result.ok:
            # Without the typed user name: people type passwords into that field,
            # and the model can read the audit log.
            audit("approval_login_failed", client=client, reason=result.reason)
            if result.retry_after:
                return _login_page(f"Too many failed logins. Try again in {result.retry_after} s.", 429)
            return _login_page("Wrong user name or password.")
        audit("approval_login", client=client, user=result.user)
        response = _harden(RedirectResponse(PATH, status_code=303))
        response.set_cookie(COOKIE, svc.sessions.create(result.user), max_age=svc.sessions.seconds, path=PATH,
                            httponly=True, samesite="strict",
                            secure=request.url.scheme == "https" or request.headers.get("origin", "").startswith("https:"))
        return response

    def checked_session(request: Request, form: dict) -> Session | None:
        """The session of a form post; None = not logged in. 403 without the
        session's CSRF token."""
        session = current_session(request)
        if session and not hmac.compare_digest(form.get("csrf", "").encode(), session.csrf.encode()):
            raise HTTPException(403, "invalid form token - reload the approval page")
        return session

    @router.post("/logout", dependencies=[Depends(_require_own_origin)])
    def log_out(request: Request, form: dict = Depends(_form)):
        if checked_session(request, form):
            services().sessions.end(request.cookies.get(COOKIE, ""))
        response = _harden(RedirectResponse(PATH, status_code=303))
        response.delete_cookie(COOKIE, path=PATH, httponly=True, samesite="strict")
        return response

    @router.post("/approve", dependencies=[Depends(_require_own_origin)])
    def approve(request: Request, form: dict = Depends(_form)):
        session = checked_session(request, form)
        if session is None:
            return _login_page("Please log in again. Nothing was approved.")
        svc = services()
        gone = "This change is no longer open (applied or expired). Nothing was approved."
        try:
            change = svc.changes.peek(form.get("change", ""))
        except KeyError:
            return overview(session, gone, 404)
        if change.approved or not svc.needs_code(change):
            return overview(session)                    # nothing to do: do not use up a code
        try:
            verdict = svc.approver.verify(form.get("otp", ""))
        except ConfigError as exc:
            return overview(session, str(exc), 503)
        if not verdict.ok:
            audit("approval_denied", change.device, code=change.code, user=session.user, reason=verdict.reason)
            return overview(session, f"Change {change.code} was NOT approved: {verdict.reason}.",
                            429 if verdict.retry_after else 403)
        try:
            svc.changes.approve(change, session.user)
        except KeyError:                                # expired while the code was checked
            return overview(session, gone, 404)
        audit("change_approved", change.device, code=change.code, mode=change.mode, lines=list(change.lines),
              user=session.user)
        return _harden(RedirectResponse(f"{PATH}#{change.code}", status_code=303))

    return router
