# SPDX-FileCopyrightText: 2026 Stephan Baenisch
# SPDX-License-Identifier: Apache-2.0
"""The TLS certificate of the wirehand server.

wirehand speaks HTTPS only: the API key, the page login and device output travel
over this port. Two sources, in this order:

  1. your own certificate: cert.pem (with intermediates) and key.pem in
     WIREHAND_TLS_DIR (config/tls/ on the host)
  2. a self-signed one, created on the first start and kept in the data volume,
     so that clients which trust it keep working after an update

There is no fallback to plain HTTP: a broken certificate stops the start.

`python -m app.tls` prints the active certificate, to be trusted by clients.
"""
from __future__ import annotations

import ipaddress
import logging
import os
import re
import socket
import ssl
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

log = logging.getLogger("wirehand.tls")

OWN_DIR = Path(os.environ.get("WIREHAND_TLS_DIR", "/app/config/tls"))
GENERATED_DIR = Path(os.environ.get("WIREHAND_DATA", "/app/data")) / "tls"
VALID_DAYS = 825            # Apple clients accept no longer lifetime
RENEW_BEFORE_DAYS = 30
HOST_NAME = re.compile(r"[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")


class TlsError(RuntimeError):
    """The certificate is not usable - an operator has to fix it."""


@dataclass(frozen=True)
class CertificateFiles:
    cert: Path
    key: Path
    generated: bool

    def load(self) -> x509.Certificate:
        """The server certificate (the first one in the file)."""
        return x509.load_pem_x509_certificate(self.cert.read_bytes())


def fingerprint(cert: x509.Certificate) -> str:
    """SHA-256 like browsers show it, to compare before trusting the certificate."""
    return cert.fingerprint(hashes.SHA256()).hex(":").upper()


def server_names() -> list[str]:
    """Names and addresses the self-signed certificate must be valid for: this
    host, the host of WIREHAND_URL and everything in WIREHAND_TLS_NAMES."""
    configured = (os.environ.get("WIREHAND_TLS_NAMES") or "").replace(",", " ").split()
    try:
        from_url = urlsplit((os.environ.get("WIREHAND_URL") or "").strip()).hostname
    except ValueError:
        from_url = None
    candidates = ["localhost", "127.0.0.1", "::1", "host.docker.internal", socket.gethostname(), from_url, *configured]
    names: list[str] = []
    for name in filter(None, candidates):
        name = name.lower()
        if not (_is_address(name) or HOST_NAME.fullmatch(name)):
            log.warning("%r is no valid host name - not added to the certificate", name)
        elif name not in names:
            names.append(name)
    return names


def _is_address(name: str) -> bool:
    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        return False


def _covered_names(cert: x509.Certificate) -> set[str]:
    try:
        names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return set()
    return {str(n.value).lower() for n in names}


def _days_left(cert: x509.Certificate) -> float:
    return (cert.not_valid_after_utc - datetime.now(timezone.utc)) / timedelta(days=1)


def prepare() -> CertificateFiles:
    """The certificate to serve; creates or renews the self-signed one if needed.
    TlsError if it cannot be used."""
    own = CertificateFiles(OWN_DIR / "cert.pem", OWN_DIR / "key.pem", generated=False)
    if own.cert.exists() or own.key.exists():
        _check(own)
        days = _days_left(own.load())
        if days < RENEW_BEFORE_DAYS:
            log.warning("the certificate %s %s", own.cert,
                        f"expires in {days:.0f} days" if days > 0 else "HAS EXPIRED - clients will refuse it")
        return own

    files = CertificateFiles(GENERATED_DIR / "cert.pem", GENERATED_DIR / "key.pem", generated=True)
    names = server_names()
    outdated = _why_outdated(files, names)
    if outdated:
        _create_self_signed(files, names)
        log.warning("created a new self-signed certificate (%s) for %s - clients must trust it, see "
                    "'HTTPS' in the README", outdated, ", ".join(names))
    _check(files)
    return files


def _why_outdated(files: CertificateFiles, names: list[str]) -> str:
    """Why the self-signed certificate must be created again; '' = it is fine."""
    if not (files.cert.exists() and files.key.exists()):
        return "there was none"
    try:
        _check(files)
        cert = files.load()
    except TlsError:
        return "the old one was damaged"
    if _days_left(cert) < RENEW_BEFORE_DAYS:
        return "the old one expires"
    missing = set(names) - _covered_names(cert)
    return f"new names: {', '.join(sorted(missing))}" if missing else ""


def _check(files: CertificateFiles) -> None:
    """TlsError unless both files are readable and belong together."""
    try:
        # The callback keeps OpenSSL from asking for a password on the terminal.
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(files.cert, files.key, password=lambda: "")
        files.load()
    except (OSError, ValueError) as exc:        # ssl.SSLError is an OSError
        raise TlsError(f"cannot use the certificate {files.cert} with {files.key}: {exc}. Both PEM files must "
                       f"exist, belong together and be readable by uid {os.getuid()}; the key must have no "
                       f"password") from None


def _create_self_signed(files: CertificateFiles, names: list[str]) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "wirehand")])
    now = datetime.now(timezone.utc)
    alternative_names = [x509.IPAddress(ipaddress.ip_address(n)) if _is_address(n) else x509.DNSName(n) for n in names]
    # ca=False: whoever trusts this certificate trusts this server only. With a CA,
    # its key on this host could sign certificates for any site.
    cert = (x509.CertificateBuilder()
            .subject_name(subject).issuer_name(subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(hours=1)).not_valid_after(now + timedelta(days=VALID_DAYS - 1))
            .add_extension(x509.SubjectAlternativeName(alternative_names), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .sign(key, hashes.SHA256()))
    files.cert.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    _replace(files.key, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
    _replace(files.cert, cert.public_bytes(serialization.Encoding.PEM))


def _replace(path: Path, content: bytes) -> None:
    """Write a private file completely or not at all."""
    temporary = path.with_suffix(".tmp")
    temporary.unlink(missing_ok=True)
    with os.fdopen(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as fh:
        fh.write(content)
    temporary.replace(path)


if __name__ == "__main__":      # operator helper, never reachable from the API
    import sys
    try:
        active = prepare()
    except TlsError as exc:
        sys.exit(str(exc))
    print(active.cert.read_text().strip())
    print(f"SHA-256 fingerprint: {fingerprint(active.load())}", file=sys.stderr)
