import json

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from modules.evidence_chain import (
    append_entry,
    read_entries,
    verify_chain,
)


def make_manifest(run_id):
    return {
        "manifest_version": "1.0",
        "run_id": run_id,
        "actor": "evaluation",
        "environment": "lab",
        "summary": {"executed": 1},
        "evidence": [],
    }


def test_chain_verifies(tmp_path):
    path = tmp_path / "chain.jsonl"
    key = Ed25519PrivateKey.generate()

    for index in range(3):
        append_entry(path, make_manifest(f"run-{index}"), key)

    ok, message = verify_chain(path, key.public_key())

    assert ok, message
    assert len(read_entries(path)) == 3


def test_tampered_manifest_is_detected(tmp_path):
    path = tmp_path / "chain.jsonl"
    key = Ed25519PrivateKey.generate()

    append_entry(path, make_manifest("run-a"), key)
    append_entry(path, make_manifest("run-b"), key)

    entries = read_entries(path)
    entries[0]["manifest"]["actor"] = "attacker"
    path.write_text(
        "\n".join(json.dumps(e) for e in entries) + "\n",
        encoding="utf-8",
    )

    ok, message = verify_chain(path, key.public_key())

    assert not ok
    assert "mismatch" in message


def test_deleted_entry_is_detected(tmp_path):
    path = tmp_path / "chain.jsonl"
    key = Ed25519PrivateKey.generate()

    for index in range(3):
        append_entry(path, make_manifest(f"run-{index}"), key)

    entries = read_entries(path)
    entries.pop(1)
    path.write_text(
        "\n".join(json.dumps(e) for e in entries) + "\n",
        encoding="utf-8",
    )

    ok, message = verify_chain(path, key.public_key())

    assert not ok
    assert "sequence mismatch" in message


def test_wrong_key_is_rejected(tmp_path):
    path = tmp_path / "chain.jsonl"
    key = Ed25519PrivateKey.generate()
    other = Ed25519PrivateKey.generate()

    append_entry(path, make_manifest("run-a"), key)

    ok, message = verify_chain(path, other.public_key())

    assert not ok
    assert "invalid signature" in message
