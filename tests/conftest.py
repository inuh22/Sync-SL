"""Shared pytest fixtures and dynamic X.509 certificate builders for Sync_SL tests."""

import io
import os
import stat
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

TEST_NOW = datetime(2026, 12, 15, 12, 0, 0, tzinfo=timezone.utc)


def _gen_key(kind: str = "ecdsa") -> Any:
    if kind == "rsa":
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)
    if kind == "ed25519":
        return ed25519.Ed25519PrivateKey.generate()
    return ec.generate_private_key(ec.SECP256R1())


def _sign_hash(key: Any) -> hashes.HashAlgorithm | None:
    if isinstance(key, ed25519.Ed25519PrivateKey):
        return None
    return hashes.SHA256()


@dataclass(frozen=True)
class CertFactory:
    """Factory helpers for generating real X.509 certificates and PEM keys in tests."""

    now: datetime = TEST_NOW

    def gen_key(self, kind: str = "ecdsa") -> Any:
        return _gen_key(kind)

    def make_ca(
        self,
        cn: str = "Test Intermediate CA",
        *,
        days_before: int = 30,
        days_after: int = 365,
        key: Any = None,
        now: datetime | None = None,
    ) -> tuple[x509.Certificate, Any]:
        ref = now or self.now
        ca_key = key or _gen_key("ecdsa")
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(ref - timedelta(days=days_before))
            .not_valid_after(ref + timedelta(days=days_after))
            .add_extension(
                x509.BasicConstraints(ca=True, path_length=0),
                critical=True,
            )
            .sign(ca_key, _sign_hash(ca_key))
        )
        return cert, ca_key

    def make_leaf(
        self,
        *,
        cn: str = "example.com",
        san_names: tuple[str, ...] | None = ("example.com",),
        issuer_cert: x509.Certificate | None = None,
        issuer_key: Any = None,
        leaf_key: Any = None,
        days_before: int = 1,
        days_after: int = 90,
        is_ca: bool = False,
        eku_oids: tuple[x509.ObjectIdentifier, ...] | None = (
            ExtendedKeyUsageOID.SERVER_AUTH,
        ),
        now: datetime | None = None,
    ) -> tuple[x509.Certificate, Any]:
        ref = now or self.now
        key = leaf_key or _gen_key("ecdsa")
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
        issuer = issuer_cert.subject if issuer_cert is not None else subject
        signer = issuer_key if issuer_key is not None else key

        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(ref - timedelta(days=days_before))
            .not_valid_after(ref + timedelta(days=days_after))
            .add_extension(
                x509.BasicConstraints(ca=is_ca, path_length=None),
                critical=True,
            )
        )
        if san_names is not None:
            builder = builder.add_extension(
                x509.SubjectAlternativeName([x509.DNSName(n) for n in san_names]),
                critical=False,
            )
        if eku_oids is not None:
            builder = builder.add_extension(
                x509.ExtendedKeyUsage(list(eku_oids)),
                critical=False,
            )
        cert = builder.sign(signer, _sign_hash(signer))
        return cert, key

    def to_pem_certs(self, *certs: x509.Certificate) -> bytes:
        return b"".join(c.public_bytes(serialization.Encoding.PEM) for c in certs)

    def to_pem_key(self, key: Any, *, password: bytes | None = None) -> bytes:
        encryption: serialization.KeySerializationEncryption = (
            serialization.BestAvailableEncryption(password)
            if password is not None
            else serialization.NoEncryption()
        )
        return key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            encryption,
        )

    def make_bundle(
        self,
        domain: str,
        *,
        days_after: int = 60,
        key_kind: str = "ecdsa",
        use_live_clock: bool = True,
    ) -> tuple[bytes, bytes]:
        ref = datetime.now(timezone.utc) if use_live_clock else self.now
        ca_cert, ca_key = self.make_ca(now=ref)
        leaf_key = self.gen_key(key_kind)
        leaf_cert, _ = self.make_leaf(
            cn=domain,
            san_names=(domain,),
            issuer_cert=ca_cert,
            issuer_key=ca_key,
            leaf_key=leaf_key,
            days_after=days_after,
            now=ref,
        )
        return self.to_pem_certs(leaf_cert, ca_cert), self.to_pem_key(leaf_key)


@pytest.fixture
def cert_factory() -> CertFactory:
    return CertFactory()


@pytest.fixture
def ssh_files(tmp_path: Path) -> tuple[Path, Path]:
    key_path = tmp_path / "id_ed25519"
    known_hosts = tmp_path / "known_hosts"
    key_path.write_text("DUMMY-SSH-KEY\n", encoding="utf-8")
    os.chmod(key_path, 0o600)
    known_hosts.write_text("192.0.2.1 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA\n", encoding="utf-8")
    return key_path, known_hosts


@pytest.fixture
def mock_sftp_client_factory() -> Callable[[dict[str, bytes]], Callable[[], MagicMock]]:
    def _build(remote_files: dict[str, bytes]) -> Callable[[], MagicMock]:
        def _factory() -> MagicMock:
            client = MagicMock()
            sftp = MagicMock()
            sftp.get_channel.return_value = MagicMock()

            def _stat(path: str) -> MagicMock:
                if path not in remote_files:
                    raise FileNotFoundError(f"No such file: {path}")
                return MagicMock(
                    st_mode=stat.S_IFREG | 0o644,
                    st_size=len(remote_files[path]),
                )

            def _open(path: str, mode: str) -> io.BytesIO:
                if path not in remote_files:
                    raise FileNotFoundError(f"No such file: {path}")
                return io.BytesIO(remote_files[path])

            sftp.stat.side_effect = _stat
            sftp.open.side_effect = _open
            client.open_sftp.return_value = sftp
            return client

        return _factory

    return _build
