"""Backup encryption, integrity checks, and per-generation key handling."""

from __future__ import annotations

import hashlib
import hmac
import os
from collections.abc import Mapping, MutableMapping

ALGORITHM = "bk-stream-hmac-sha256-v1"
KEY_SIZE = 32
NONCE_SIZE = 16

DEFAULT_POLICY = {"require_separation": True}

_KEY_DOMAIN = b"bk/v1/key\x00"
_ENC_DOMAIN = b"bk/v1/enc\x00"
_MAC_DOMAIN = b"bk/v1/mac\x00"
_TAG_DOMAIN = b"bk/v1/tag\x00"


def _as_bytes(value, field):
    """Return a bytes copy of a bytes-like value."""
    if isinstance(value, bytes):
        return value
    if isinstance(value, (bytearray, memoryview)):
        return bytes(value)
    raise TypeError(f"{field} must be bytes-like")


def _as_text(value, field):
    """Return a stripped non-empty string."""
    if not isinstance(value, str):
        raise ValueError(f"{field} must be a string")
    text = value.strip()
    if not text:
        raise ValueError(f"{field} must not be empty")
    return text


def _policy_value(policy, name, default):
    """Read one policy field from a mapping or an attribute object."""
    if policy is None:
        return default
    if isinstance(policy, Mapping):
        return policy.get(name, default)
    return getattr(policy, name, default)


def _positive_int(value):
    """Return True for an integer greater than or equal to one."""
    return isinstance(value, int) and not isinstance(value, bool) and value >= 1


def _bucket(location):
    """Return the bucket part of a store location."""
    text = location.strip()
    if text.lower().startswith("s3://"):
        text = text[5:]
    return text.split("/", 1)[0]


def parse_manifest(manifest):
    """Return a normalized view of a backup manifest."""
    if not isinstance(manifest, Mapping):
        raise TypeError("manifest must be a mapping")

    generation = manifest.get("generation")
    if not _positive_int(generation):
        raise ValueError("generation must be a positive integer")

    digest = _as_text(manifest.get("digest"), "digest")

    key_ref = _as_text(manifest.get("key_ref"), "key_ref")

    key_store = _as_text(manifest.get("key_store"), "key_store")
    data_store = _as_text(manifest.get("data_store"), "data_store")

    previous = manifest.get("previous_generation", 0)
    if previous is None:
        previous = 0
    if not isinstance(previous, int) or isinstance(previous, bool) or previous < 0:
        raise ValueError("previous_generation must be a non-negative integer")

    return {
        "generation": generation,
        "digest": digest,
        "key_ref": key_ref,
        "key_store": key_store,
        "data_store": data_store,
        "previous_generation": previous,
    }


def check_separation(manifest, policy):
    """Return True when the key and the backup data live in separate stores."""
    if not isinstance(manifest, Mapping):
        return False

    key_ref = manifest.get("key_ref")
    if not isinstance(key_ref, str) or not key_ref.strip():
        return False

    key_store = manifest.get("key_store")
    data_store = manifest.get("data_store")
    if not isinstance(key_store, str) or not key_store.strip():
        return False
    if not isinstance(data_store, str) or not data_store.strip():
        return False

    if _policy_value(policy, "require_separation", True):
        if _bucket(key_store) == _bucket(data_store):
            return False

    return True


def derive_key(master, generation):
    """Derive the 32 byte backup key for one generation."""
    master_bytes = _as_bytes(master, "master")
    if not _positive_int(generation):
        raise ValueError("generation must be a positive integer")
    message = _KEY_DOMAIN + generation.to_bytes(8, "big")
    return hmac.new(master_bytes, message, hashlib.sha256).digest()


def _keystream(key, nonce, length):
    """Expand a key and nonce into a keystream of the requested length."""
    stream = bytearray()
    counter = 0
    while len(stream) < length:
        block = hmac.new(
            key, nonce + counter.to_bytes(8, "big"), hashlib.sha256
        ).digest()
        stream.extend(block)
        counter += 1
    return bytes(stream[:length])


def encrypt_backup(key, data):
    """Encrypt backup data and return a self-describing envelope."""
    raw_key = _as_bytes(key, "key")
    raw_data = _as_bytes(data, "data")
    nonce = os.urandom(NONCE_SIZE)
    encryption_key = hmac.new(
        raw_key, _ENC_DOMAIN + nonce, hashlib.sha256
    ).digest()
    mac_key = hmac.new(raw_key, _MAC_DOMAIN, hashlib.sha256).digest()
    stream = _keystream(encryption_key, nonce, len(raw_data))
    ciphertext = bytes(left ^ right for left, right in zip(raw_data, stream))
    tag = hmac.new(
        mac_key, _TAG_DOMAIN + nonce + ciphertext, hashlib.sha256
    ).digest()
    return {
        "alg": ALGORITHM,
        "nonce": nonce,
        "ciphertext": ciphertext,
        "tag": tag,
    }


def check_integrity(backup, expected):
    """Return True when the backup envelope is intact for the given key."""
    if not isinstance(backup, Mapping):
        return False
    if backup.get("alg") != ALGORITHM:
        return False

    nonce = backup.get("nonce")
    ciphertext = backup.get("ciphertext")
    tag = backup.get("tag")
    if not isinstance(nonce, (bytes, bytearray, memoryview)):
        return False
    if not isinstance(ciphertext, (bytes, bytearray, memoryview)):
        return False
    if not isinstance(tag, (bytes, bytearray, memoryview)):
        return False

    try:
        raw_key = _as_bytes(expected, "expected")
        nonce = bytes(nonce)
        ciphertext = bytes(ciphertext)
        tag = bytes(tag)
        mac_key = hmac.new(raw_key, _MAC_DOMAIN, hashlib.sha256).digest()
        expected_tag = hmac.new(
            mac_key, _TAG_DOMAIN + nonce + ciphertext, hashlib.sha256
        ).digest()
    except (TypeError, ValueError):
        return False
    return hmac.compare_digest(tag, expected_tag)


def destroy_key(store, generation, now):
    """Destroy the key for one generation and return an audit record."""
    if not isinstance(store, Mapping):
        raise TypeError("store must be a mapping")
    if not _positive_int(generation):
        raise ValueError("generation must be a positive integer")

    generations = store.get("generations")
    if not isinstance(generations, Mapping) or generation not in generations:
        raise KeyError(f"unknown generation: {generation}")

    record = generations[generation]
    if not isinstance(record, MutableMapping):
        raise TypeError("generation record must be a mutable mapping")

    already_destroyed = bool(record.get("destroyed"))
    record["destroyed"] = True
    record["destroyed_at"] = now
    record["key"] = None

    return {
        "generation": generation,
        "destroyed": True,
        "recoverable": False,
        "already_destroyed": already_destroyed,
        "destroyed_at": now,
    }


def validate_manifest(manifest):
    """Return the problems found in a backup manifest."""
    if not isinstance(manifest, Mapping):
        return ["manifest must be a mapping"]

    issues = []

    generation = manifest.get("generation")
    if not _positive_int(generation):
        issues.append("missing generation")

    digest = manifest.get("digest")
    if not isinstance(digest, str) or not digest.strip():
        issues.append("missing digest")

    key_ref = manifest.get("key_ref")
    if not isinstance(key_ref, str) or not key_ref.strip():
        issues.append("missing key_ref")

    key_store = manifest.get("key_store")
    if not isinstance(key_store, str) or not key_store.strip():
        issues.append("missing key_store")

    data_store = manifest.get("data_store")
    if not isinstance(data_store, str) or not data_store.strip():
        issues.append("missing data_store")

    previous = manifest.get("previous_generation", 0)
    if previous is None:
        previous = 0
    if not isinstance(previous, int) or isinstance(previous, bool) or previous < 0:
        issues.append("invalid previous_generation")

    return issues


def backup_batch(backups, policy):
    """Process a batch of backups and return one result per backup."""
    if not isinstance(backups, (list, tuple)):
        raise TypeError("backups must be a sequence")

    master = _policy_value(policy, "master_key", None)
    if master is None:
        raise ValueError("policy requires master_key")
    master_bytes = _as_bytes(master, "master_key")

    results = {}

    for item in backups:
        item_id = None
        try:
            if not isinstance(item, Mapping):
                raise TypeError("each backup must be a mapping")

            item_id = item.get("id")
            if not isinstance(item_id, str) or not item_id:
                raise ValueError("each backup requires a string id")

            manifest = parse_manifest(item.get("manifest"))
            data = _as_bytes(item.get("data"), "data")

            actual_digest = hashlib.sha256(data).hexdigest()
            expected_digest = manifest["digest"].strip().lower()
            if expected_digest.startswith("sha256:"):
                expected_digest = expected_digest[7:]
            if not hmac.compare_digest(expected_digest, actual_digest):
                raise ValueError("digest mismatch")

            if not check_separation(manifest, policy):
                raise ValueError("key and data stores are not separated")

            item_key = derive_key(master_bytes, manifest["generation"])
            item_fingerprint = hashlib.sha256(item_key).hexdigest()

            backup = encrypt_backup(item_key, data)
            results[item_id] = {
                "ok": True,
                "generation": manifest["generation"],
                "backup": backup,
                "key_fingerprint": item_fingerprint,
            }
        except Exception as exc:
            if item_id is None:
                item_id = f"item-{len(results)}"
            results[item_id] = {"ok": False, "error": str(exc)}

    return results