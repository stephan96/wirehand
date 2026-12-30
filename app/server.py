# SPDX-FileCopyrightText: 2026 Stephan Baenisch
# SPDX-License-Identifier: Apache-2.0
"""Start wirehand over HTTPS: `python -m app.server`.

A module of its own, because the certificate must exist before uvicorn starts."""
from __future__ import annotations

import sys

import uvicorn

from . import tls
from .main import app, log

PORT = 8110


def main() -> None:
    try:
        files = tls.prepare()
    except (tls.TlsError, OSError) as exc:
        sys.exit(f"wirehand does not start: {exc}")
    log.info("HTTPS with %s certificate, SHA-256 fingerprint %s",
             "a self-signed" if files.generated else "your own", tls.fingerprint(files.load()))
    # One process only: staged changes, sessions and SSH connections live in its memory.
    uvicorn.run(app, host="0.0.0.0", port=PORT, workers=1, ssl_certfile=files.cert, ssl_keyfile=files.key)


if __name__ == "__main__":
    main()
