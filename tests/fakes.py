# SPDX-FileCopyrightText: 2026 Stephan Baenisch
# SPDX-License-Identifier: Apache-2.0
"""Stand-ins shared by the tests."""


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
