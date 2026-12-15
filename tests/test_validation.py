"""Unit tests for sync_sl.validation."""

import os
from pathlib import Path
from typing import Any

import pytest
from cryptography.x509.oid import ExtendedKeyUsageOID

from sync_sl.validation import (
    CertificateValidationError,
    hostname_matches,
    validate_cert_and_key,
)


@pytest.mark.parametrize(
    ("pattern", "domain", "expected"),
    [
        ("example.com", "EXAMPLE.COM.", True),
        ("*.example.com", "api.example.com", True),
        ("*.example.com", "*.example.com", True),
        ("*.example.com", "example.com", False),
        ("*.example.com", "a.b.example.com", False),
        ("*.com", "example.com", False),
        ("", "example.com", False),
        ("example.com", "", False),
    ],
)
def test_hostname_matches_rfc6125(pattern: str, domain: str, expected: bool) -> None:
    assert hostname_matches(pattern, domain) is expected


@pytest.mark.parametrize("key_kind", ["rsa", "ecdsa", "ed25519"])
def test_valid_fullchain_bundles_across_key_types(
    tmp_path: Path,
    cert_factory: Any,
    key_kind: str,
) -> None:
    ca_cert, ca_key = cert_factory.make_ca()
    leaf_key = cert_factory.gen_key(key_kind)
    leaf_cert, _ = cert_factory.make_leaf(
        cn="example.com",
        san_names=("example.com", "*.example.com"),
        issuer_cert=ca_cert,
        issuer_key=ca_key,
        leaf_key=leaf_key,
        days_after=60,
    )

    cert_path = tmp_path / f"{key_kind}.pem"
    key_path = tmp_path / f"{key_kind}.key"
    cert_path.write_bytes(cert_factory.to_pem_certs(leaf_cert, ca_cert))
    key_path.write_bytes(cert_factory.to_pem_key(leaf_key))

    report = validate_cert_and_key(cert_path, key_path, "example.com", now=cert_factory.now)
    assert report.expires_in_days == 60
    assert report.chain_length == 2
    assert report.warnings == ()

    validate_cert_and_key(cert_path, key_path, "api.example.com", now=cert_factory.now)
    validate_cert_and_key(cert_path, key_path, "*.example.com", now=cert_factory.now)

    with pytest.raises(CertificateValidationError, match="does not match"):
        validate_cert_and_key(cert_path, key_path, "a.b.example.com", now=cert_factory.now)


def test_san_precedence_and_cn_fallback(tmp_path: Path, cert_factory: Any) -> None:
    ca_cert, ca_key = cert_factory.make_ca()

    # Absent SAN -> falls back to CN
    cn_leaf, cn_key = cert_factory.make_leaf(
        cn="legacy.example.com",
        san_names=None,
        issuer_cert=ca_cert,
        issuer_key=ca_key,
    )
    cn_cert_path = tmp_path / "cn.pem"
    cn_key_path = tmp_path / "cn.key"
    cn_cert_path.write_bytes(cert_factory.to_pem_certs(cn_leaf, ca_cert))
    cn_key_path.write_bytes(cert_factory.to_pem_key(cn_key))
    validate_cert_and_key(cn_cert_path, cn_key_path, "legacy.example.com", now=cert_factory.now)

    # Present SAN -> CN ignored
    san_leaf, san_key = cert_factory.make_leaf(
        cn="ignored-cn.example.com",
        san_names=("real-san.example.com",),
        issuer_cert=ca_cert,
        issuer_key=ca_key,
    )
    san_cert_path = tmp_path / "san.pem"
    san_key_path = tmp_path / "san.key"
    san_cert_path.write_bytes(cert_factory.to_pem_certs(san_leaf, ca_cert))
    san_key_path.write_bytes(cert_factory.to_pem_key(san_key))
    with pytest.raises(CertificateValidationError, match="does not match"):
        validate_cert_and_key(
            san_cert_path,
            san_key_path,
            "ignored-cn.example.com",
            now=cert_factory.now,
        )


def test_expiring_soon_warning(tmp_path: Path, cert_factory: Any) -> None:
    ca_cert, ca_key = cert_factory.make_ca()
    leaf, key = cert_factory.make_leaf(
        san_names=("soon.example.com",),
        issuer_cert=ca_cert,
        issuer_key=ca_key,
        days_after=10,
    )
    cert_path = tmp_path / "soon.pem"
    key_path = tmp_path / "soon.key"
    cert_path.write_bytes(cert_factory.to_pem_certs(leaf, ca_cert))
    key_path.write_bytes(cert_factory.to_pem_key(key))

    report = validate_cert_and_key(cert_path, key_path, "soon.example.com", now=cert_factory.now)
    assert report.expires_in_days == 10
    assert any("expires soon" in w for w in report.warnings)


def test_rejects_invalid_pem_encrypted_and_mismatched_keys(
    tmp_path: Path,
    cert_factory: Any,
) -> None:
    ca_cert, ca_key = cert_factory.make_ca()
    leaf, key = cert_factory.make_leaf(
        san_names=("example.com",),
        issuer_cert=ca_cert,
        issuer_key=ca_key,
    )
    cert_path = tmp_path / "cert.pem"
    key_path = tmp_path / "key.pem"
    cert_path.write_bytes(cert_factory.to_pem_certs(leaf, ca_cert))
    key_path.write_bytes(cert_factory.to_pem_key(key))

    # Corrupt PEM cert
    bad_cert = tmp_path / "bad.pem"
    bad_cert.write_text("NOT-A-CERT", encoding="utf-8")
    with pytest.raises(CertificateValidationError, match="Invalid PEM certificate"):
        validate_cert_and_key(bad_cert, key_path, "example.com", now=cert_factory.now)

    # Corrupt PEM key
    bad_key = tmp_path / "bad.key"
    bad_key.write_text("NOT-A-KEY", encoding="utf-8")
    with pytest.raises(CertificateValidationError, match="Invalid PEM private key"):
        validate_cert_and_key(cert_path, bad_key, "example.com", now=cert_factory.now)

    # Passphrase-encrypted key
    enc_key = tmp_path / "enc.key"
    enc_key.write_bytes(cert_factory.to_pem_key(key, password=b"secret123"))
    with pytest.raises(CertificateValidationError, match="passphrase-encrypted"):
        validate_cert_and_key(cert_path, enc_key, "example.com", now=cert_factory.now)

    # Mismatched key
    other_key = tmp_path / "other.key"
    other_key.write_bytes(cert_factory.to_pem_key(cert_factory.gen_key()))
    with pytest.raises(CertificateValidationError, match="does not match the leaf certificate"):
        validate_cert_and_key(cert_path, other_key, "example.com", now=cert_factory.now)


def test_rejects_expired_future_reversed_broken_ca_and_wrong_eku(
    tmp_path: Path,
    cert_factory: Any,
) -> None:
    ca_cert, ca_key = cert_factory.make_ca()

    # Expired leaf
    exp_leaf, exp_key = cert_factory.make_leaf(
        san_names=("exp.example.com",),
        issuer_cert=ca_cert,
        issuer_key=ca_key,
        days_before=10,
        days_after=-1,
    )
    (tmp_path / "exp.pem").write_bytes(cert_factory.to_pem_certs(exp_leaf, ca_cert))
    (tmp_path / "exp.key").write_bytes(cert_factory.to_pem_key(exp_key))
    with pytest.raises(CertificateValidationError, match="Leaf certificate is expired"):
        validate_cert_and_key(
            tmp_path / "exp.pem", tmp_path / "exp.key", "exp.example.com", now=cert_factory.now
        )

    # Not yet valid leaf
    fut_leaf, fut_key = cert_factory.make_leaf(
        san_names=("fut.example.com",),
        issuer_cert=ca_cert,
        issuer_key=ca_key,
        days_before=-2,
        days_after=30,
    )
    (tmp_path / "fut.pem").write_bytes(cert_factory.to_pem_certs(fut_leaf, ca_cert))
    (tmp_path / "fut.key").write_bytes(cert_factory.to_pem_key(fut_key))
    with pytest.raises(CertificateValidationError, match="not yet valid"):
        validate_cert_and_key(
            tmp_path / "fut.pem", tmp_path / "fut.key", "fut.example.com", now=cert_factory.now
        )

    # Expired intermediate
    exp_ca, exp_ca_key = cert_factory.make_ca(days_before=100, days_after=-1)
    ok_leaf, ok_key = cert_factory.make_leaf(
        san_names=("expca.example.com",),
        issuer_cert=exp_ca,
        issuer_key=exp_ca_key,
        days_after=30,
    )
    (tmp_path / "expca.pem").write_bytes(cert_factory.to_pem_certs(ok_leaf, exp_ca))
    (tmp_path / "expca.key").write_bytes(cert_factory.to_pem_key(ok_key))
    with pytest.raises(CertificateValidationError, match="Intermediate certificate #1 is expired"):
        validate_cert_and_key(
            tmp_path / "expca.pem",
            tmp_path / "expca.key",
            "expca.example.com",
            now=cert_factory.now,
        )

    # Reversed chain (CA first) & CA:TRUE leaf
    good_leaf, good_key = cert_factory.make_leaf(
        san_names=("good.example.com",),
        issuer_cert=ca_cert,
        issuer_key=ca_key,
    )
    (tmp_path / "good.key").write_bytes(cert_factory.to_pem_key(good_key))
    (tmp_path / "rev.pem").write_bytes(cert_factory.to_pem_certs(ca_cert, good_leaf))
    with pytest.raises(CertificateValidationError, match="is a CA certificate"):
        validate_cert_and_key(
            tmp_path / "rev.pem", tmp_path / "good.key", "good.example.com", now=cert_factory.now
        )

    ca_leaf, ca_leaf_key = cert_factory.make_leaf(san_names=("ca.example.com",), is_ca=True)
    (tmp_path / "caleaf.pem").write_bytes(cert_factory.to_pem_certs(ca_leaf))
    (tmp_path / "caleaf.key").write_bytes(cert_factory.to_pem_key(ca_leaf_key))
    with pytest.raises(CertificateValidationError, match="is a CA certificate"):
        validate_cert_and_key(
            tmp_path / "caleaf.pem",
            tmp_path / "caleaf.key",
            "ca.example.com",
            now=cert_factory.now,
        )

    # Unrelated intermediate fails verify_directly_issued_by
    other_ca, _ = cert_factory.make_ca(cn="Other Unrelated CA")
    (tmp_path / "badchain.pem").write_bytes(cert_factory.to_pem_certs(good_leaf, other_ca))
    with pytest.raises(CertificateValidationError, match="chain verification failed"):
        validate_cert_and_key(
            tmp_path / "badchain.pem",
            tmp_path / "good.key",
            "good.example.com",
            now=cert_factory.now,
        )

    # Client-only EKU rejected
    client_leaf, client_key = cert_factory.make_leaf(
        san_names=("client.example.com",),
        issuer_cert=ca_cert,
        issuer_key=ca_key,
        eku_oids=(ExtendedKeyUsageOID.CLIENT_AUTH,),
    )
    (tmp_path / "client.pem").write_bytes(cert_factory.to_pem_certs(client_leaf, ca_cert))
    (tmp_path / "client.key").write_bytes(cert_factory.to_pem_key(client_key))
    with pytest.raises(CertificateValidationError, match="serverAuth"):
        validate_cert_and_key(
            tmp_path / "client.pem",
            tmp_path / "client.key",
            "client.example.com",
            now=cert_factory.now,
        )


def test_anti_downgrade_force_and_corrupt_on_disk_recovery(
    tmp_path: Path,
    cert_factory: Any,
) -> None:
    ca_cert, ca_key = cert_factory.make_ca()
    leaf_80, _ = cert_factory.make_leaf(
        san_names=("ad.example.com",), issuer_cert=ca_cert, issuer_key=ca_key, days_after=80
    )
    leaf_60, key_60 = cert_factory.make_leaf(
        san_names=("ad.example.com",), issuer_cert=ca_cert, issuer_key=ca_key, days_after=60
    )
    leaf_90, key_90 = cert_factory.make_leaf(
        san_names=("ad.example.com",), issuer_cert=ca_cert, issuer_key=ca_key, days_after=90
    )

    deployed = tmp_path / "deployed.pem"
    deployed.write_bytes(cert_factory.to_pem_certs(leaf_80, ca_cert))
    (tmp_path / "in60.pem").write_bytes(cert_factory.to_pem_certs(leaf_60, ca_cert))
    (tmp_path / "in60.key").write_bytes(cert_factory.to_pem_key(key_60))
    (tmp_path / "in90.pem").write_bytes(cert_factory.to_pem_certs(leaf_90, ca_cert))
    (tmp_path / "in90.key").write_bytes(cert_factory.to_pem_key(key_90))

    with pytest.raises(CertificateValidationError, match="Anti-downgrade"):
        validate_cert_and_key(
            tmp_path / "in60.pem",
            tmp_path / "in60.key",
            "ad.example.com",
            existing_cert_path=deployed,
            now=cert_factory.now,
        )

    rep_force = validate_cert_and_key(
        tmp_path / "in60.pem",
        tmp_path / "in60.key",
        "ad.example.com",
        existing_cert_path=deployed,
        force=True,
        now=cert_factory.now,
    )
    assert any("--force" in w for w in rep_force.warnings)

    rep_90 = validate_cert_and_key(
        tmp_path / "in90.pem",
        tmp_path / "in90.key",
        "ad.example.com",
        existing_cert_path=deployed,
        now=cert_factory.now,
    )
    assert rep_90.expires_in_days == 90 and rep_90.warnings == ()

    corrupt = tmp_path / "corrupt.pem"
    corrupt.write_text("CORRUPTED", encoding="utf-8")
    rep_corrupt = validate_cert_and_key(
        tmp_path / "in60.pem",
        tmp_path / "in60.key",
        "ad.example.com",
        existing_cert_path=corrupt,
        now=cert_factory.now,
    )
    assert any("could not be parsed" in w for w in rep_corrupt.warnings)


def test_anti_downgrade_handles_permission_denied_existing_dir(
    tmp_path: Path,
    cert_factory: Any,
) -> None:
    if os.geteuid() == 0:
        pytest.skip("Root bypasses directory 0000 permission checks")

    ca_cert, ca_key = cert_factory.make_ca()
    leaf, key = cert_factory.make_leaf(
        san_names=("perm.example.com",),
        issuer_cert=ca_cert,
        issuer_key=ca_key,
        days_after=60,
    )
    cert_path = tmp_path / "cert.pem"
    key_path = tmp_path / "key.pem"
    cert_path.write_bytes(cert_factory.to_pem_certs(leaf, ca_cert))
    key_path.write_bytes(cert_factory.to_pem_key(key))

    locked_proxy = tmp_path / "locked_proxy"
    locked_proxy.mkdir()
    (locked_proxy / "fullchain.pem").write_bytes(cert_factory.to_pem_certs(leaf, ca_cert))
    os.chmod(locked_proxy, 0o000)

    try:
        report = validate_cert_and_key(
            cert_path,
            key_path,
            "perm.example.com",
            existing_cert_path=locked_proxy / "fullchain.pem",
            now=cert_factory.now,
        )
        assert any("permission denied" in w.lower() for w in report.warnings)
    finally:
        os.chmod(locked_proxy, 0o700)
