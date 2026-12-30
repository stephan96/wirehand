# SPDX-FileCopyrightText: 2026 Stephan Baenisch
# SPDX-License-Identifier: Apache-2.0
"""Stand-ins and helpers shared by the tests."""
import re

USER, PASSWORD = "stephan", "correct horse battery"


def log_in(client, user=USER, password=PASSWORD):
    """Log in on the approval page; the client keeps the session cookie."""
    return client.post("/approval/login", data={"user": user, "password": password}, follow_redirects=False)


def csrf_token(client):
    """The form token of the client's session, taken from the page."""
    return re.search(r'name="csrf" value="([^"]+)"', client.get("/approval").text).group(1)


def approve(client, change_id, otp):
    """Enter a one-time code next to one change, like the user does in the browser."""
    return client.post("/approval/approve", follow_redirects=False,
                       data={"csrf": csrf_token(client), "change": change_id, "otp": otp})


class LiveChannel:
    """The SSH channel of a fake Netmiko connection (its remote_conn): open, and
    without a way to send, so a session check that writes to the device fails."""
    closed = False

    def __init__(self, active: bool = True):
        self.active = active

    def get_transport(self):
        return self

    def is_active(self) -> bool:
        return self.active
