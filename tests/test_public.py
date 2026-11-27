"""Public acceptance tests for backup encryption and key separation."""

from __future__ import annotations

import hashlib

import pytest

from bk import (
    backup_batch,
    check_integrity,
    check_separation,
    derive_key,
    encrypt_backup,
    parse_manifest,
)

MASTER = bytes(range(32))
POLICY = {"master_key": MASTER, "require_separation": True}


def _digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _manifest(**overrides):
    manifest = {
        "generation": 2,
        "digest": _digest(b"payload"),
        "key_ref": "kms://vault/backup/gen-2",
        "key_store": "s3://vault-bucket/keys",
        "data_store": "s3://backup-bucket/archive",
        "previous_generation": 1,
    }
    manifest.update(overrides)
    return manifest


def _contains_bytes(value, needle):
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value) == needle
    if isinstance(value, str):
        return needle.hex() in value.lower()
    if isinstance(value, dict):
        return any(_contains_bytes(item, needle) for item in value.values())
    if isinstance(value, (list, tuple, set)):
        return any(_contains_bytes(item, needle) for item in value)
    return False


def test_public_parse_manifest_normalizes_and_rejects_empty_key_reference():
    parsed = parse_manifest(_manifest())

    assert parsed["generation"] == 2
    assert parsed["digest"] == _digest(b"payload")
    assert parsed["key_ref"] == "kms://vault/backup/gen-2"
    assert parsed["key_store"] == "s3://vault-bucket/keys"
    assert parsed["data_store"] == "s3://backup-bucket/archive"
    assert parsed["previous_generation"] == 1

    with pytest.raises(ValueError):
        parse_manifest(_manifest(key_ref=""))


def test_public_separation_compares_bucket_not_full_location():
    shared = _manifest(
        key_store="s3://shared-bucket/keys",
        data_store="s3://shared-bucket/backups",
    )

    assert check_separation(shared, POLICY) is False
    assert check_separation(_manifest(), POLICY) is True


def test_public_derive_key_is_bound_to_generation():
    first = derive_key(MASTER, 1)
    second = derive_key(MASTER, 2)

    assert len(first) == 32
    assert first != second
    assert first == derive_key(MASTER, 1)


def test_public_encrypt_backup_hides_key_and_detects_tamper():
    key = derive_key(MASTER, 3)
    backup = encrypt_backup(key, b"quarterly report")

    assert _contains_bytes(backup, key) is False
    assert check_integrity(backup, key) is True

    tampered = dict(backup)
    body = bytearray(tampered["ciphertext"])
    body[0] ^= 0x01
    tampered["ciphertext"] = bytes(body)

    assert check_integrity(tampered, key) is False


def test_public_batch_keeps_two_backups_independent():
    first_data = b"alpha"
    second_data = b"beta"
    backups = [
        {
            "id": "first",
            "manifest": _manifest(
                generation=1,
                previous_generation=0,
                digest=_digest(first_data),
            ),
            "data": first_data,
        },
        {
            "id": "second",
            "manifest": _manifest(
                generation=2,
                previous_generation=1,
                digest=_digest(second_data),
            ),
            "data": second_data,
        },
    ]

    result = backup_batch(backups, POLICY)

    assert set(result) == {"first", "second"}
    assert result["first"]["ok"] is True
    assert result["second"]["ok"] is True
    assert result["first"]["key_fingerprint"] != result["second"]["key_fingerprint"]
    assert result["first"]["key_fingerprint"] == hashlib.sha256(
        derive_key(MASTER, 1)
    ).hexdigest()
    assert result["second"]["key_fingerprint"] == hashlib.sha256(
        derive_key(MASTER, 2)
    ).hexdigest()