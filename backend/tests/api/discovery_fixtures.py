"""Disposable loopback repositories for the opt-in discovery integration tests."""

from __future__ import annotations

import gzip
import hashlib
import io
import ipaddress
import json
import shutil
import ssl
import subprocess
import tarfile
import threading
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


@contextmanager
def _serve(handler, tls=None):
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        if tls:
            server.socket = tls.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            thread.join()


def _digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


@contextmanager
def fixture_registry():
    """Serve one image by digest. Its only layer contains an installed package record."""
    buf = io.BytesIO()
    package = b"Package: libssl3\nStatus: install ok installed\nArchitecture: amd64\nVersion: 3.0.0\n\n"
    with tarfile.open(fileobj=buf, mode="w") as archive:
        info = tarfile.TarInfo("var/lib/dpkg/status")
        info.size = len(package)
        archive.addfile(info, io.BytesIO(package))
    layer = gzip.compress(buf.getvalue(), mtime=0)
    config = json.dumps(
        {
            "architecture": "amd64",
            "os": "linux",
            "rootfs": {"type": "layers", "diff_ids": [_digest(buf.getvalue())]},
        }
    ).encode()
    paths = {"/v2/": ("application/json", b"{}")}

    def blob(kind, data):
        paths["/v2/fixture/blobs/" + _digest(data)] = (kind, data)
        return {"mediaType": kind, "digest": _digest(data), "size": len(data)}

    media = "application/vnd.oci.image.manifest.v1+json"
    manifest = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": media,
            "config": blob("application/vnd.oci.image.config.v1+json", config),
            "layers": [blob("application/vnd.oci.image.layer.v1.tar+gzip", layer)],
        }
    ).encode()
    paths["/v2/fixture/manifests/" + _digest(manifest)] = (media, manifest)

    class Registry(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.path not in paths:
                self.send_error(404)
                return
            kind, body = paths[self.path]
            self.send_response(200)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Docker-Content-Digest", _digest(body))
            self.end_headers()
            if self.command == "GET":
                self.wfile.write(body)

        do_HEAD = do_GET

    with _serve(Registry) as host:
        yield host + "/fixture@" + _digest(manifest)


def _tls(tmp_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "loopback.test")])
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    pem = serialization.Encoding.PEM
    trust = tmp_path / "git-ca.pem"
    private = tmp_path / "git.key"
    trust.write_bytes(cert.public_bytes(pem))
    private.write_bytes(
        key.private_bytes(
            pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    )
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(trust, private)
    private.unlink()
    return trust, tls


@contextmanager
def fixture_git(tmp_path, sources, monkeypatch):
    """Only advertise and serve the fixture repository's upload-pack over HTTPS."""
    trust, tls = _tls(tmp_path)
    repo = tmp_path / "fixture-repo"
    shutil.copytree(sources, repo)
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(tmp_path / "empty-gitconfig"))
    monkeypatch.setenv("GIT_SSL_CAINFO", str(trust))
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "http.sslBackend")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", "openssl")

    def git(*args, data=None):
        return subprocess.run(
            ["git", "-C", str(repo), *args],
            check=True,
            input=data,
            capture_output=True,
            timeout=15,
        ).stdout

    git("init", "-q")
    git("add", ".")
    git(
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=fixture@example.invalid",
        "commit",
        "-qm",
        "Labelled sources",
    )
    revision = git("rev-parse", "HEAD").decode().strip()

    class UploadPack(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path != "/fixture.git/info/refs?service=git-upload-pack":
                self.send_error(404)
                return
            payload = b"001e# service=git-upload-pack\n0000" + git(
                "upload-pack", "--stateless-rpc", "--advertise-refs", "."
            )
            self.reply("advertisement", payload)

        def do_POST(self):
            if self.path != "/fixture.git/git-upload-pack":
                self.send_error(404)
                return
            packet = self.rfile.read(int(self.headers["Content-Length"]))
            self.reply("result", git("upload-pack", "--stateless-rpc", ".", data=packet))

        def reply(self, kind, body):
            self.send_response(200)
            self.send_header("Content-Type", "application/x-git-upload-pack-" + kind)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    with _serve(UploadPack, tls) as host:
        yield f"https://{host}/fixture.git", revision
