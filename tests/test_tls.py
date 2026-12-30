# SPDX-FileCopyrightText: 2026 Stephan Baenisch
# SPDX-License-Identifier: Apache-2.0
"""HTTPS: which certificate is served, when it is replaced, and that clients
which trust it can verify it."""
import os
import socket
import ssl
import stat
import threading

import pytest

pytest.importorskip("cryptography")
from app import tls  # noqa: E402


@pytest.fixture(autouse=True)
def folders(tmp_path, monkeypatch):
    monkeypatch.setattr(tls, "OWN_DIR", tmp_path / "own")
    monkeypatch.setattr(tls, "GENERATED_DIR", tmp_path / "data" / "tls")
    monkeypatch.setenv("WIREHAND_URL", "https://192.0.2.10:8110")
    monkeypatch.setenv("WIREHAND_TLS_NAMES", "clab.example, bad_name!")
    (tmp_path / "own").mkdir()


def own_certificate(names=("mine.example",)):
    files = tls.CertificateFiles(tls.OWN_DIR / "cert.pem", tls.OWN_DIR / "key.pem", generated=False)
    tls._create_self_signed(files, list(names))
    return files


def handshake(files, host):
    """Connect with a client that trusts exactly this certificate."""
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(files.cert, files.key)
    ours, theirs = socket.socketpair()

    def serve():
        try:
            server_context.wrap_socket(theirs, server_side=True).close()
        except OSError:
            theirs.close()          # the client refused the certificate
    thread = threading.Thread(target=serve)
    thread.start()
    try:
        with ssl.create_default_context(cafile=files.cert).wrap_socket(ours, server_hostname=host) as conn:
            return conn.version()
    finally:
        ours.close()
        thread.join()


def test_self_signed_certificate_is_created_once_and_private():
    first = tls.prepare()
    assert first.generated
    assert stat.S_IMODE(first.key.stat().st_mode) == 0o600
    before = first.cert.read_bytes()
    assert tls.prepare().cert.read_bytes() == before, "clients trust this one, so it must stay"


@pytest.mark.parametrize("host", ["localhost", "127.0.0.1", "192.0.2.10", "clab.example", "host.docker.internal"])
def test_clients_can_verify_it(host):
    assert handshake(tls.prepare(), host) in ("TLSv1.2", "TLSv1.3")


def test_other_names_are_refused():
    with pytest.raises(ssl.SSLCertVerificationError):
        handshake(tls.prepare(), "other.example")


def test_renewed_for_a_new_name_before_expiry_and_when_damaged(monkeypatch):
    files = tls.prepare()
    seen = {files.cert.read_bytes()}
    monkeypatch.setenv("WIREHAND_URL", "https://new.example:8110")
    seen.add(tls.prepare().cert.read_bytes())
    monkeypatch.setattr(tls, "RENEW_BEFORE_DAYS", tls.VALID_DAYS + 1)
    seen.add(tls.prepare().cert.read_bytes())
    monkeypatch.setattr(tls, "RENEW_BEFORE_DAYS", 30)
    files.key.write_text("broken")
    seen.add(tls.prepare().cert.read_bytes())
    assert len(seen) == 4


def test_own_certificate_wins_and_is_never_replaced():
    own = own_certificate()
    before = own.cert.read_bytes()
    assert tls.prepare() == own and own.cert.read_bytes() == before
    assert not tls.GENERATED_DIR.exists()


@pytest.mark.parametrize("damage", ["no key", "no cert", "wrong key", "garbage"])
def test_broken_own_certificate_stops_the_start(damage):
    own = own_certificate()
    if damage == "no key":
        own.key.unlink()
    elif damage == "no cert":
        own.cert.unlink()
    elif damage == "wrong key":
        cert = own.cert.read_bytes()
        own_certificate()
        own.cert.write_bytes(cert)
    else:
        own.cert.write_text("garbage")
    with pytest.raises(tls.TlsError, match="belong together"):
        tls.prepare()
    assert not tls.GENERATED_DIR.exists(), "no silent fallback"
    assert os.listdir(tls.OWN_DIR)
