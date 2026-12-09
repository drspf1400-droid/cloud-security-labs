#!/usr/bin/env python3
"""Append-only, hash-chained execution-evidence log.

Each entry commits to the hash of its predecessor, so deleting or
reordering an entry breaks verification. Entries are signed with
Ed25519; the signing key is expected to be held outside the log.
"""

import hashlib
import json
from copy import deepcopy
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

GENESIS_HASH = "0" * 64


def canonical_bytes(value):
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def _unsigned_payload(entry):
    payload = deepcopy(entry)
    payload.pop("signature", None)
    return payload


def build_entry(manifest, sequence, prev_hash):
    return {
        "sequence": sequence,
        "prev_hash": prev_hash,
        "manifest_hash": sha256_hex(canonical_bytes(manifest)),
        "manifest": deepcopy(manifest),
    }


def sign_entry(entry, private_key):
    signed = deepcopy(entry)
    signed["signature"] = ""
    signature = private_key.sign(
        canonical_bytes(_unsigned_payload(signed))
    )
    signed["signature"] = signature.hex()
    return signed


def read_entries(path):
    path = Path(path)
    if not path.exists():
        return []
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def append_entry(path, manifest, private_key):
    entries = read_entries(path)
    if entries:
        sequence = entries[-1]["sequence"] + 1
        prev_hash = entries[-1]["manifest_hash"]
    else:
        sequence = 1
        prev_hash = GENESIS_HASH

    entry = sign_entry(
        build_entry(manifest, sequence, prev_hash),
        private_key,
    )

    path = Path(path)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry, sort_keys=True) + "\n")

    return entry


def verify_chain(path, public_key):
    entries = read_entries(path)
    prev_hash = GENESIS_HASH

    for expected_sequence, entry in enumerate(entries, start=1):
        if entry.get("sequence") != expected_sequence:
            return False, (
                "sequence mismatch at entry "
                f"{expected_sequence}"
            )

        if entry.get("prev_hash") != prev_hash:
            return False, (
                "broken link at entry "
                f"{expected_sequence}"
            )

        manifest = entry.get("manifest")
        actual_manifest_hash = sha256_hex(
            canonical_bytes(manifest)
        )

        if entry.get("manifest_hash") != actual_manifest_hash:
            return False, (
                "manifest hash mismatch at entry "
                f"{expected_sequence}"
            )

        try:
            signature = bytes.fromhex(entry["signature"])
        except (KeyError, ValueError):
            return False, (
                "missing or malformed signature at entry "
                f"{expected_sequence}"
            )

        try:
            public_key.verify(
                signature,
                canonical_bytes(_unsigned_payload(entry)),
            )
        except InvalidSignature:
            return False, (
                "invalid signature at entry "
                f"{expected_sequence}"
            )

        prev_hash = actual_manifest_hash

    return True, f"{len(entries)} entries verified"


def main():
    import sys

    if len(sys.argv) != 2:
        raise SystemExit("Usage: evidence_chain.py CHAIN_FILE")

    entries = read_entries(sys.argv[1])
    print(f"Entries: {len(entries)}")
    for entry in entries:
        print(
            f"  #{entry['sequence']} "
            f"{entry['manifest_hash'][:16]}…"
        )


if __name__ == "__main__":
    main()
