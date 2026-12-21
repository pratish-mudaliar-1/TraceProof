"""ML-DSA-65 (NIST FIPS 204) cryptographic primitives, strict canonical JSON, and key store."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import stat
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from backend.config import SOURCES, settings

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.mldsa import (
        MLDSA65PrivateKey,
        MLDSA65PublicKey,
    )
    _HAS_CRYPTO_IMPORTS = True
except Exception:  # pragma: no cover - surfaced via crypto_status()
    InvalidSignature = Exception  # type: ignore[assignment,misc]
    MLDSA65PrivateKey = None  # type: ignore[assignment,misc]
    MLDSA65PublicKey = None  # type: ignore[assignment,misc]
    serialization = None  # type: ignore[assignment]
    _HAS_CRYPTO_IMPORTS = False


@dataclass
class CryptoHealth:
    available: bool
    algorithm: str
    signature_bytes: int | None
    reload_verified: bool
    error: str | None = None


_CRYPTO_HEALTH: CryptoHealth | None = None


def sha3_256_hex(data: bytes) -> str:
    return hashlib.sha3_256(data).hexdigest()


def key_fingerprint(public_der: bytes) -> str:
    return sha3_256_hex(public_der)[:32]


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize to deterministic compact UTF-8 JSON without NaN/Infinity."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON key: {k}")
        out[k] = v
    return out


def _reject_nan_constant(val: str) -> Any:
    raise ValueError(f"Invalid JSON numeric constant: {val}")


def parse_strict_json_bytes(raw: bytes) -> dict[str, Any]:
    """Decode UTF-8 JSON strictly: reject duplicate keys, NaN/Infinity, and non-object roots."""
    text = raw.decode("utf-8", errors="strict")
    obj = json.loads(
        text,
        object_pairs_hook=_reject_duplicate_keys,
        parse_constant=_reject_nan_constant,
    )
    if not isinstance(obj, dict):
        raise ValueError("Signed payload root must be a JSON object")
    return obj


def decode_strict_base64(value: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise ValueError("Base64 value must be a non-empty string")
    return base64.b64decode(value.encode("ascii"), validate=True)


def encode_base64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def run_mldsa_smoke_test() -> CryptoHealth:
    """Run a real ML-DSA-65 sign/verify + PKCS8/SPKI serialization reload smoke test."""
    if not _HAS_CRYPTO_IMPORTS or MLDSA65PrivateKey is None or serialization is None:
        return CryptoHealth(
            available=False,
            algorithm="ML-DSA-65",
            signature_bytes=None,
            reload_verified=False,
            error="cryptography MLDSA65PrivateKey is not available in this Python environment",
        )
    try:
        priv = MLDSA65PrivateKey.generate()
        msg = b"traceproof-mldsa65-fips204-smoke-test"
        sig = priv.sign(msg)
        priv.public_key().verify(sig, msg)

        # Verify serialization & reload roundtrip
        priv_pem = priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        reloaded_priv = serialization.load_pem_private_key(priv_pem, password=None)
        if not isinstance(reloaded_priv, MLDSA65PrivateKey):
            raise TypeError(f"Unexpected reloaded private key type: {type(reloaded_priv)}")

        pub_der = priv.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        reloaded_pub = serialization.load_der_public_key(pub_der)
        if not isinstance(reloaded_pub, MLDSA65PublicKey):
            raise TypeError(f"Unexpected reloaded public key type: {type(reloaded_pub)}")

        sig2 = reloaded_priv.sign(msg)
        reloaded_pub.verify(sig2, msg)

        # Confirm tampered bytes fail with InvalidSignature
        tamper_failed = False
        try:
            reloaded_pub.verify(sig2, msg + b"x")
        except InvalidSignature:
            tamper_failed = True
        if not tamper_failed:
            raise RuntimeError("Tampered message did not raise InvalidSignature")

        return CryptoHealth(
            available=True,
            algorithm="ML-DSA-65",
            signature_bytes=len(sig),
            reload_verified=True,
            error=None,
        )
    except Exception as exc:  # pragma: no cover
        return CryptoHealth(
            available=False,
            algorithm="ML-DSA-65",
            signature_bytes=None,
            reload_verified=False,
            error=str(exc),
        )


def get_crypto_health(force_refresh: bool = False) -> CryptoHealth:
    global _CRYPTO_HEALTH
    if _CRYPTO_HEALTH is None or force_refresh:
        _CRYPTO_HEALTH = run_mldsa_smoke_test()
    return _CRYPTO_HEALTH


def _ensure_private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, stat.S_IRWXU)
    except OSError:
        pass


def _write_private_key_file(path: Path, data: bytes) -> None:
    path.write_bytes(data)
    try:
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass


def _encryption_algorithm(passphrase: str | None) -> Any:
    if passphrase:
        return serialization.BestAvailableEncryption(passphrase.encode("utf-8"))
    return serialization.NoEncryption()


def _key_purpose_for_source(source_id: str) -> str:
    if source_id == "report-signer":
        return "report"
    if source_id == "checkpoint-signer":
        return "checkpoint"
    return "event"


def key_id_for_source(source_id: str) -> str:
    return f"k-{source_id}-v1"


def provision_source_keys(
    conn: Any,
    keys_dir: Path | None = None,
    passphrase: str | None = None,
    created_at_ms: int | None = None,
) -> dict[str, dict[str, Any]]:
    """Provision persistent ML-DSA-65 keys for all sources if not yet provisioned."""
    health = get_crypto_health()
    if not health.available:
        raise RuntimeError(f"ML-DSA-65 crypto unavailable: {health.error}")

    kdir = keys_dir or settings.keys_dir
    _ensure_private_dir(kdir)
    passphrase_val = passphrase if passphrase is not None else settings.key_passphrase
    now = created_at_ms or int(time.time() * 1000)

    provisioned: dict[str, dict[str, Any]] = {}

    for src in SOURCES:
        source_id = src["id"]
        conn.execute(
            "INSERT OR IGNORE INTO sources(id, kind, label) VALUES (?, ?, ?)",
            (source_id, src["kind"], src["label"]),
        )
        purpose = _key_purpose_for_source(source_id)
        key_id = key_id_for_source(source_id)
        priv_path = kdir / f"{key_id}.pkcs8.pem"

        existing_row = conn.execute(
            "SELECT id, source_id, purpose, public_der, fingerprint, created_at, retired_at FROM signing_keys WHERE id = ?",
            (key_id,),
        ).fetchone()

        if existing_row and priv_path.exists():
            # Verify reload works
            _ = load_private_key(key_id, keys_dir=kdir, passphrase=passphrase_val)
            provisioned[source_id] = {
                "key_id": existing_row["id"],
                "source_id": existing_row["source_id"],
                "purpose": existing_row["purpose"],
                "fingerprint": existing_row["fingerprint"],
                "public_der": bytes(existing_row["public_der"]),
            }
            continue

        if priv_path.exists() and not existing_row:
            priv = load_private_key(key_id, keys_dir=kdir, passphrase=passphrase_val)
        else:
            priv = MLDSA65PrivateKey.generate()
            enc = _encryption_algorithm(passphrase_val)
            pem_bytes = priv.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=enc,
            )
            _write_private_key_file(priv_path, pem_bytes)

        pub_der = priv.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        fp = key_fingerprint(pub_der)
        conn.execute(
            """
            INSERT OR IGNORE INTO signing_keys(id, source_id, purpose, public_der, fingerprint, created_at, retired_at)
            VALUES (?, ?, ?, ?, ?, ?, NULL)
            """,
            (key_id, source_id, purpose, pub_der, fp, now),
        )
        provisioned[source_id] = {
            "key_id": key_id,
            "source_id": source_id,
            "purpose": purpose,
            "fingerprint": fp,
            "public_der": pub_der,
        }

    return provisioned


def load_private_key(
    key_id: str,
    keys_dir: Path | None = None,
    passphrase: str | None = None,
) -> MLDSA65PrivateKey:
    kdir = keys_dir or settings.keys_dir
    priv_path = kdir / f"{key_id}.pkcs8.pem"
    if not priv_path.exists():
        raise FileNotFoundError(f"Private key file missing for {key_id}")
    passphrase_val = passphrase if passphrase is not None else settings.key_passphrase
    pw_bytes = passphrase_val.encode("utf-8") if passphrase_val else None
    key = serialization.load_pem_private_key(priv_path.read_bytes(), password=pw_bytes)
    if not isinstance(key, MLDSA65PrivateKey):
        raise TypeError(f"Key {key_id} is not MLDSA65PrivateKey")
    return key


def sign_with_key(
    key_id: str,
    raw_bytes: bytes,
    keys_dir: Path | None = None,
    passphrase: str | None = None,
) -> bytes:
    health = get_crypto_health()
    if not health.available:
        raise RuntimeError(f"ML-DSA-65 unavailable: {health.error}")
    priv = load_private_key(key_id, keys_dir=keys_dir, passphrase=passphrase)
    return priv.sign(raw_bytes)


def verify_with_public_der(
    public_der: bytes,
    signature: bytes,
    raw_bytes: bytes,
) -> tuple[bool, float, str | None]:
    """Verify ML-DSA-65 signature over raw_bytes using pinned SPKI public DER.

    Returns (valid, elapsed_ms, error_message).
    """
    health = get_crypto_health()
    if not health.available:
        return False, 0.0, f"ML-DSA-65 unavailable: {health.error}"
    start = time.perf_counter()
    try:
        pub = serialization.load_der_public_key(public_der)
        if not isinstance(pub, MLDSA65PublicKey):
            return False, 0.0, "Pinned key is not MLDSA65PublicKey"
        pub.verify(signature, raw_bytes)
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 3)
        return True, elapsed_ms, None
    except InvalidSignature:
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 3)
        return False, elapsed_ms, "Invalid ML-DSA-65 signature"
    except Exception as exc:
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 3)
        return False, elapsed_ms, f"Verification error: {exc}"
