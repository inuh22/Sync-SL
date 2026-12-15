"""Pure-Python X.509 certificate, chain, and private key validation via cryptography."""

import stat
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.types import PrivateKeyTypes
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

DEFAULT_EXPIRY_WARN_DAYS = 14


class CertificateValidationError(Exception):
    """Raised when a certificate, chain, or private key fails validation."""


@dataclass(frozen=True)
class ValidationReport:
    """Summary of a successful certificate and private key validation."""

    domain: str
    not_valid_before: datetime
    not_valid_after: datetime
    expires_in_days: int
    chain_length: int
    warnings: tuple[str, ...] = ()


def hostname_matches(pattern: str, domain: str) -> bool:
    """Match a certificate DNS pattern against a domain per RFC 6125.

    Supports exact matches (including wildcard-to-wildcard like *.example.com)
    and single-label wildcards (*.example.com -> api.example.com). Rejects
    apex matches (example.com) and multi-level matches (a.b.example.com).
    """
    pat = pattern.strip().lower().rstrip(".")
    host = domain.strip().lower().rstrip(".")
    if not pat or not host:
        return False

    if pat == host:
        return True

    if pat.startswith("*."):
        suffix = pat[2:]
        if "." not in suffix:
            return False
        if host.endswith("." + suffix):
            left_label = host[: -(len(suffix) + 1)]
            return bool(left_label) and "." not in left_label and "*" not in left_label

    return False


def _load_cert_chain(cert_path: Path) -> list[x509.Certificate]:
    try:
        cert_bytes = cert_path.read_bytes()
    except OSError as exc:
        raise CertificateValidationError(
            f"Cannot read certificate file '{cert_path}': {exc}"
        ) from exc

    try:
        certs = x509.load_pem_x509_certificates(cert_bytes)
    except ValueError as exc:
        raise CertificateValidationError(
            f"Invalid PEM certificate bundle '{cert_path.name}': {exc}"
        ) from exc

    if not certs:
        raise CertificateValidationError(
            f"No certificates found in PEM file '{cert_path.name}'."
        )
    return certs


def _load_unencrypted_private_key(key_path: Path) -> PrivateKeyTypes:
    try:
        key_bytes = key_path.read_bytes()
    except OSError as exc:
        raise CertificateValidationError(
            f"Cannot read private key file '{key_path}': {exc}"
        ) from exc

    if b"ENCRYPTED PRIVATE KEY" in key_bytes or b"Proc-Type: 4,ENCRYPTED" in key_bytes:
        raise CertificateValidationError(
            f"Private key '{key_path.name}' is passphrase-encrypted; "
            "unencrypted private keys are required for unattended proxy reloads."
        )

    try:
        return serialization.load_pem_private_key(key_bytes, password=None)
    except TypeError as exc:
        raise CertificateValidationError(
            f"Private key '{key_path.name}' is passphrase-encrypted; "
            "unencrypted private keys are required for unattended proxy reloads."
        ) from exc
    except (ValueError, UnsupportedAlgorithm) as exc:
        raise CertificateValidationError(
            f"Invalid PEM private key '{key_path.name}': {exc}"
        ) from exc


def _check_leaf_and_chain(certs: list[x509.Certificate], now: datetime) -> None:
    leaf = certs[0]

    # 1. Leaf must not be a CA certificate
    try:
        leaf_bc = leaf.extensions.get_extension_for_class(x509.BasicConstraints).value
        if leaf_bc.ca:
            raise CertificateValidationError(
                "Leaf certificate (first certificate in bundle) is a CA certificate; "
                "verify certificate chain order."
            )
    except x509.ExtensionNotFound:
        pass

    # 2. Every certificate in the bundle must be within its validity window
    for idx, cert in enumerate(certs):
        label = "Leaf certificate" if idx == 0 else f"Intermediate certificate #{idx}"
        if now < cert.not_valid_before_utc:
            raise CertificateValidationError(
                f"{label} is not yet valid (valid from {cert.not_valid_before_utc.isoformat()})."
            )
        if now > cert.not_valid_after_utc:
            raise CertificateValidationError(
                f"{label} is expired (expired on {cert.not_valid_after_utc.isoformat()})."
            )

    # 3. Verify ordered cryptographic issuance for multi-cert bundles
    for idx in range(len(certs) - 1):
        child = certs[idx]
        issuer = certs[idx + 1]

        try:
            issuer_bc = issuer.extensions.get_extension_for_class(
                x509.BasicConstraints
            ).value
            if not issuer_bc.ca:
                raise CertificateValidationError(
                    f"Intermediate certificate #{idx + 1} is not marked as a CA."
                )
        except x509.ExtensionNotFound:
            pass

        try:
            child.verify_directly_issued_by(issuer)
        except (ValueError, TypeError, InvalidSignature) as exc:
            raise CertificateValidationError(
                f"Certificate chain verification failed between cert #{idx} and cert #{idx + 1}: {exc}"
            ) from exc


def _check_eku(leaf: x509.Certificate) -> None:
    try:
        eku = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound:
        return

    if ExtendedKeyUsageOID.SERVER_AUTH not in eku:
        raise CertificateValidationError(
            "Leaf certificate Extended Key Usage does not include serverAuth."
        )


def _check_hostname(leaf: x509.Certificate, domain: str) -> None:
    try:
        san = leaf.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value
        names = list(san.get_values_for_type(x509.DNSName))
    except x509.ExtensionNotFound:
        names = [
            str(attr.value)
            for attr in leaf.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        ]

    if not names or not any(hostname_matches(name, domain) for name in names):
        raise CertificateValidationError(
            f"Hostname '{domain}' does not match certificate names: {names}"
        )


def _check_key_matches_cert(
    leaf: x509.Certificate,
    private_key: PrivateKeyTypes,
) -> None:
    cert_pub = leaf.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    key_pub = private_key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    if cert_pub != key_pub:
        raise CertificateValidationError(
            "Private key does not match the leaf certificate's public key."
        )


def _check_anti_downgrade(
    leaf: x509.Certificate,
    existing_cert_path: Path | None,
    *,
    force: bool,
    warnings: list[str],
) -> None:
    if existing_cert_path is None:
        return

    try:
        existing_stat = existing_cert_path.stat()
    except FileNotFoundError:
        return
    except PermissionError:
        warnings.append(
            f"Cannot access existing deployed certificate '{existing_cert_path}' "
            "for anti-downgrade check (permission denied); skipping downgrade check."
        )
        return
    except OSError as exc:
        warnings.append(
            f"Cannot inspect existing deployed certificate '{existing_cert_path}' ({exc}); "
            "skipping downgrade check."
        )
        return

    if not stat.S_ISREG(existing_stat.st_mode):
        return

    try:
        existing_certs = x509.load_pem_x509_certificates(existing_cert_path.read_bytes())
        if not existing_certs:
            raise ValueError("no certificates in file")
        existing_leaf = existing_certs[0]
    except (OSError, ValueError) as exc:
        warnings.append(
            f"Existing deployed certificate '{existing_cert_path}' could not be parsed ({exc}); allowing replacement."
        )
        return

    if leaf.not_valid_after_utc < existing_leaf.not_valid_after_utc:
        if force:
            warnings.append(
                f"Overriding expiry downgrade (--force): incoming expires "
                f"{leaf.not_valid_after_utc.date().isoformat()} < currently deployed "
                f"{existing_leaf.not_valid_after_utc.date().isoformat()}."
            )
            return
        raise CertificateValidationError(
            f"Anti-downgrade check failed: incoming certificate expires "
            f"{leaf.not_valid_after_utc.isoformat()}, earlier than currently deployed "
            f"certificate ({existing_leaf.not_valid_after_utc.isoformat()}). "
            "Use --force to override."
        )


def validate_cert_and_key(
    cert_path: Path,
    key_path: Path,
    domain: str,
    *,
    existing_cert_path: Path | None = None,
    warn_days: int = DEFAULT_EXPIRY_WARN_DAYS,
    force: bool = False,
    now: datetime | None = None,
) -> ValidationReport:
    """Validate a staged certificate bundle and private key before deployment."""
    check_time = now if now is not None else datetime.now(timezone.utc)
    warnings: list[str] = []

    certs = _load_cert_chain(cert_path)
    private_key = _load_unencrypted_private_key(key_path)
    leaf = certs[0]

    _check_leaf_and_chain(certs, check_time)
    _check_eku(leaf)
    _check_hostname(leaf, domain)
    _check_key_matches_cert(leaf, private_key)
    _check_anti_downgrade(
        leaf,
        existing_cert_path,
        force=force,
        warnings=warnings,
    )

    expires_in_days = (leaf.not_valid_after_utc - check_time).days
    if expires_in_days < warn_days:
        warnings.append(
            f"Certificate for '{domain}' expires soon: {expires_in_days} day(s) remaining "
            f"(expires {leaf.not_valid_after_utc.date().isoformat()})."
        )

    return ValidationReport(
        domain=domain,
        not_valid_before=leaf.not_valid_before_utc,
        not_valid_after=leaf.not_valid_after_utc,
        expires_in_days=expires_in_days,
        chain_length=len(certs),
        warnings=tuple(warnings),
    )
