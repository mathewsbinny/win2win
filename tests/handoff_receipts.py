"""Verify that transported Win32 fixture reports match a pinned receipt."""

import argparse
from hashlib import file_digest, sha256
import json
from pathlib import Path
import re


PORTABLE_REPORTS = ("index-accounting.json", "index-entries.jsonl")
NATIVE_REPORTS = ("matching/behavior.json", "matching/function-comparison.json",
                  "matching/function-relocation-control.json", "matching/pe-comparison.json")
PORTABLE_ANALYZER_SCHEMA = "win2win.reconstruction-fixture-verification.v2"
NATIVE_SCHEMA = "win2win.reconstruction-native-handoff.v1"
REPORTS = {
    "win2win.reconstruction-fixture-verification.v1": ("fixture-verification.json", PORTABLE_REPORTS),
    PORTABLE_ANALYZER_SCHEMA: ("fixture-verification.json", PORTABLE_REPORTS),
    NATIVE_SCHEMA: ("native-handoff.json", NATIVE_REPORTS),
}


def artifact_file(directory, name):
    path = (directory / name).resolve(strict=True)
    if not path.is_relative_to(directory) or not path.is_file():
        raise ValueError(f"expected an artifact file inside {directory}: {name}")
    return path


def receipt_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate fields in fixture receipt")
    return result


def digest_file(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def evidence_digests(directory, names):
    directory = directory.resolve(strict=True)
    return {name: digest_file(artifact_file(directory, name)) for name in names}


def require_producer_identity(revision, analyzer):
    if not isinstance(revision, str) or not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("producer revision must be a full lowercase Git SHA")
    if not isinstance(analyzer, str) or not re.fullmatch(r"[0-9a-f]{64}", analyzer):
        raise ValueError("producer analyzer digest must be lowercase SHA-256")


def verify_bound_receipt(path, receipt_sha256):
    if not re.fullmatch(r"[0-9a-f]{64}", receipt_sha256):
        raise ValueError("expected receipt digest must be lowercase SHA-256")
    raw = path.read_bytes()
    if sha256(raw).hexdigest() != receipt_sha256:
        raise ValueError("transported receipt does not match the supplied SHA-256")
    receipt = json.loads(raw, object_pairs_hook=receipt_object)
    if not isinstance(receipt, dict) or receipt.get("schema") not in REPORTS:
        raise ValueError("unexpected transported receipt schema")
    if receipt["schema"] == PORTABLE_ANALYZER_SCHEMA:
        require_producer_identity(receipt.get("producer_revision"), receipt.get("analyzer_sha256"))
    name, names = REPORTS[receipt["schema"]]
    if path.name != name:
        raise ValueError(f"expected receipt filename {name}")
    expected = receipt.get("evidence_files_sha256")
    if not isinstance(expected, dict) or expected.keys() != set(names):
        raise ValueError("transported receipt does not bind the complete evidence inventory")
    for name, actual in evidence_digests(path.parent, names).items():
        if expected[name] != actual:
            raise ValueError(f"transported report SHA-256 mismatch: {name}")
    return receipt


def verify_receipt_pair(portable_path, portable_sha256, native_path, native_sha256,
                        producer_revision, analyzer_sha256):
    require_producer_identity(producer_revision, analyzer_sha256)
    portable = verify_bound_receipt(portable_path, portable_sha256)
    native = verify_bound_receipt(native_path, native_sha256)
    if portable["schema"] != PORTABLE_ANALYZER_SCHEMA or native["schema"] != NATIVE_SCHEMA:
        raise ValueError("pairing requires an analyzer-bound portable receipt and a native handoff receipt")
    if portable.get("producer_revision") != producer_revision:
        raise ValueError("portable receipt does not match the pinned producer revision")
    if portable.get("analyzer_sha256") != analyzer_sha256 or native.get("analyzer_sha256") != analyzer_sha256:
        raise ValueError("portable and native receipts do not match the same pinned producer analyzer")
    return {"schema": "win2win.reconstruction-handoff-pair.v1", "producer_revision": producer_revision,
            "analyzer_sha256": analyzer_sha256, "portable_receipt_sha256": portable_sha256,
            "native_receipt_sha256": native_sha256}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--receipt-sha256", required=True)
    parser.add_argument("--native-receipt", type=Path)
    parser.add_argument("--native-receipt-sha256")
    parser.add_argument("--producer-revision")
    parser.add_argument("--analyzer-sha256")
    args = parser.parse_args()
    pairing = (args.native_receipt, args.native_receipt_sha256, args.producer_revision, args.analyzer_sha256)
    if any(value is not None for value in pairing) and not all(value is not None for value in pairing):
        parser.error("pairing requires --native-receipt, --native-receipt-sha256, --producer-revision and --analyzer-sha256")
    try:
        if args.native_receipt is None:
            receipt = verify_bound_receipt(args.receipt, args.receipt_sha256)
        else:
            receipt = verify_receipt_pair(args.receipt, args.receipt_sha256, *pairing)
    except (OSError, ValueError, TypeError) as error:
        parser.exit(2, f"standalone receipt verification failed: {error}\n")
    print(json.dumps(receipt, indent=2))


if __name__ == "__main__":
    main()
