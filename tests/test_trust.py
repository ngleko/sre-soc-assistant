"""Trust in the Wazuh services' certificates: the named authority only, as Wazuh issues them."""

from __future__ import annotations

import shutil
import socket
import ssl
import subprocess
import threading
from pathlib import Path

import pytest

from soc_assistant.trust import pinned_context


def _openssl(*args: str) -> None:
    subprocess.run(["openssl", *args], check=True, capture_output=True)


def _authority(tmp_path: Path, name: str) -> tuple[Path, Path]:
    """A root CA like the one Wazuh's certificate tool makes: CA:TRUE, no key-usage extension."""
    cert, key = tmp_path / f"{name}-ca.pem", tmp_path / f"{name}-ca.key"
    _openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
             "-keyout", str(key), "-out", str(cert), "-days", "1", "-subj", f"/CN={name}",
             "-addext", "basicConstraints=critical,CA:TRUE")  # fmt: skip
    return cert, key


def _server_certificate(tmp_path: Path, ca: tuple[Path, Path]) -> tuple[Path, Path]:
    cert, key, csr = tmp_path / "srv.pem", tmp_path / "srv.key", tmp_path / "srv.csr"
    ext = tmp_path / "ext"
    ext.write_text("subjectAltName=DNS:wazuh.indexer\n")
    _openssl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
             "-keyout", str(key), "-out", str(csr), "-subj", "/CN=wazuh.indexer")  # fmt: skip
    _openssl("x509", "-req", "-in", str(csr), "-CA", str(ca[0]), "-CAkey", str(ca[1]),
             "-CAcreateserial", "-out", str(cert), "-days", "1", "-extfile", str(ext))  # fmt: skip
    return cert, key


def _handshake(server: tuple[Path, Path], trust: Path, name: str) -> None:
    """One TLS handshake with a local server; raises what the client's verification raises."""
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(*server)
    with socket.create_server(("127.0.0.1", 0)) as listener:

        def serve() -> None:
            conn, _ = listener.accept()
            try:
                tls.wrap_socket(conn, server_side=True).close()
            except (ssl.SSLError, OSError):
                conn.close()

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        raw = socket.create_connection(listener.getsockname(), timeout=10)
        try:
            pinned_context(trust).wrap_socket(raw, server_hostname=name).close()
        finally:
            raw.close()
            thread.join(10)


@pytest.fixture
def pki(tmp_path: Path) -> dict[str, Path | tuple[Path, Path]]:
    if shutil.which("openssl") is None:
        pytest.skip("openssl is not installed")
    wazuh = _authority(tmp_path, "wazuh-root")
    other = _authority(tmp_path, "someone-else")
    return {"server": _server_certificate(tmp_path, wazuh), "wazuh": wazuh[0], "other": other[0]}


def test_a_wazuh_style_authority_is_trusted_on_every_python(pki: dict) -> None:
    _handshake(pki["server"], pki["wazuh"], "wazuh.indexer")


def test_another_authority_or_another_name_is_still_refused(pki: dict) -> None:
    with pytest.raises(ssl.SSLCertVerificationError, match="local issuer"):
        _handshake(pki["server"], pki["other"], "wazuh.indexer")
    with pytest.raises(ssl.SSLCertVerificationError, match=r"[Hh]ostname mismatch"):
        _handshake(pki["server"], pki["wazuh"], "not-the-indexer")


def test_only_the_strict_mode_is_relaxed(pki: dict) -> None:
    context = pinned_context(pki["wazuh"])
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname
    assert not context.verify_flags & ssl.VERIFY_X509_STRICT
    assert context.minimum_version >= ssl.TLSVersion.TLSv1_2
