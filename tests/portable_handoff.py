"""Verify a portable graph handoff from an authored Win32 fixture."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
from struct import unpack
from shutil import copytree
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from fixtures import make_pe
from handoff_receipts import (NATIVE_REPORTS, NATIVE_SCHEMA, PORTABLE_ANALYZER_SCHEMA, PORTABLE_REPORTS,
                              artifact_file, digest_file, evidence_digests, receipt_object,
                              verify_bound_receipt, verify_receipt_pair)


ROOT = Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "tests/fixtures/portable-handoff.json"
AUDIT = ROOT / "tools/source-reconstruction/audit_graph_index.py"
ARTIFACT_SCHEMA = "win2win.reconstruction-fixture.v1"
ARTIFACT_ANALYZER_SCHEMA = "win2win.reconstruction-fixture.v2"
ARTIFACT_FIELDS = {
    "schema", "producer_revision", "image_sha256", "bundle_manifest_sha256",
    "instruction_boundaries", "indexed_entries",
}
ARTIFACT_BOUNDARIES = (0x401000, 0x401005, 0x401010, 0x401012)
ARTIFACT_ENTRIES = (0x401000, 0x401010)


def run_accounting(image, bundle, output):
    return subprocess.run(
        [sys.executable, "-B", str(AUDIT), "--image", str(image), "--handoff",
         str(bundle), "--out", str(output), "--require-reviewed"],
        cwd=output.parent, capture_output=True, text=True, timeout=30,
    )


def verify_portable_artifact(artifact, producer_revision, receipt_sha256, output):
    if not re.fullmatch(r"[0-9a-f]{40}", producer_revision):
        raise ValueError("producer revision must be a full lowercase Git SHA")
    if not re.fullmatch(r"[0-9a-f]{64}", receipt_sha256):
        raise ValueError("expected fixture receipt digest must be lowercase SHA-256")
    artifact = artifact.resolve(strict=True)
    output = output.absolute()
    if output.exists() or output.is_symlink():
        raise ValueError("artifact verification requires a new output directory")

    raw_receipt = artifact_file(artifact, "receipt.json").read_bytes()
    if sha256(raw_receipt).hexdigest() != receipt_sha256:
        raise ValueError("fixture receipt SHA-256 does not match the supplied pin")
    receipt = json.loads(raw_receipt, object_pairs_hook=receipt_object)
    version = receipt.get("schema") if isinstance(receipt, dict) else None
    if version == ARTIFACT_ANALYZER_SCHEMA:
        if receipt.keys() != ARTIFACT_FIELDS | {"analyzer_sha256"}:
            raise ValueError("unexpected fixture receipt schema or fields")
        analyzer = receipt["analyzer_sha256"]
        if not isinstance(analyzer, str) or not re.fullmatch(r"[0-9a-f]{64}", analyzer):
            raise ValueError("fixture receipt requires a lowercase analyzer SHA-256")
    elif version != ARTIFACT_SCHEMA or receipt.keys() != ARTIFACT_FIELDS:
        raise ValueError("unexpected fixture receipt schema or fields")
    if receipt["producer_revision"] != producer_revision:
        raise ValueError("fixture receipt producer revision does not match the supplied revision")
    for name, expected in (("instruction_boundaries", ARTIFACT_BOUNDARIES), ("indexed_entries", ARTIFACT_ENTRIES)):
        addresses = receipt[name]
        if addresses != list(expected) or any(type(address) is not int for address in addresses):
            raise ValueError("fixture receipt addresses do not match the authored fixture")

    image = artifact_file(artifact, "fixture.exe")
    handoff = artifact_file(artifact, "bundle/handoff-manifest.json")
    bundle = (artifact / "bundle").resolve(strict=True)
    if not handoff.is_relative_to(bundle):
        raise ValueError("handoff manifest points outside the bundle")
    for name, path in (("image_sha256", image), ("bundle_manifest_sha256", handoff)):
        if digest_file(path) != receipt[name]:
            raise ValueError(f"fixture artifact does not match its receipt: {name}")

    output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".portable-fixture-", dir=output.parent) as temporary:
        staged = Path(temporary) / "verified"
        result = run_accounting(image, bundle, staged)
        if result.returncode != 0:
            raise ValueError(f"fixture graph audit failed: {result.stderr.strip() or result.stdout.strip()}")

        pcs = artifact_file(bundle, "graph/pcs.u32le").read_bytes()
        if len(pcs) != 4 * len(ARTIFACT_BOUNDARIES) or unpack("<4I", pcs) != ARTIFACT_BOUNDARIES:
            raise ValueError("audited instruction boundaries do not match the authored fixture")
        report = json.loads((staged / "index-accounting.json").read_text(encoding="utf-8"))
        ledger = (staged / "index-entries.jsonl").read_text(encoding="utf-8")
        rows = [json.loads(row) for row in ledger.splitlines()]
        entries = [row["entry"] for row in rows]
        if (entries != list(ARTIFACT_ENTRIES) or any(row["disposition"] != "graph_admitted" for row in rows)
                or report["indexed_entries"] != len(entries) or report["graph_unadmitted"] != 0
                or report["image_sha256"] != receipt["image_sha256"]):
            raise ValueError("audited function entries do not match the authored fixture")
        if digest_file(handoff) != receipt["bundle_manifest_sha256"]:
            raise ValueError("fixture handoff manifest changed during verification")

        files = evidence_digests(staged, PORTABLE_REPORTS)
        verified = {"schema": "win2win.reconstruction-fixture-verification.v1",
                    "producer_revision": producer_revision, "receipt_sha256": receipt_sha256,
                    "image_sha256": receipt["image_sha256"], "bundle_manifest_sha256": receipt["bundle_manifest_sha256"],
                    "instruction_boundaries": list(ARTIFACT_BOUNDARIES), "indexed_entries": entries,
                    "index_accounting_sha256": files["index-accounting.json"],
                    "index_entries_sha256": files["index-entries.jsonl"],
                    "evidence_files_sha256": files}
        if version == ARTIFACT_ANALYZER_SCHEMA:
            verified.update(schema=PORTABLE_ANALYZER_SCHEMA, analyzer_sha256=receipt["analyzer_sha256"])
        (staged / "fixture-verification.json").write_text(json.dumps(verified, indent=2) + "\n", encoding="utf-8")
        if output.exists() or output.is_symlink():
            raise ValueError("output directory appeared during artifact verification")
        staged.rename(output)
    return verified


def artifact_main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact", required=True, type=Path)
    parser.add_argument("--producer-revision", required=True)
    parser.add_argument("--receipt-sha256", required=True)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    try:
        result = verify_portable_artifact(args.artifact, args.producer_revision, args.receipt_sha256, args.out)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        parser.exit(2, f"portable fixture verification failed: {error}\n")
    print(f"fixture-verification.json SHA-256: {digest_file(args.out / 'fixture-verification.json')}",
          file=sys.stderr)
    print(json.dumps(result, indent=2))


class PortableHandoffTest(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
        self.entries = fixture["indexed_entries"]
        self.image = self.directory / "fixture.exe"
        self.image.write_bytes(make_pe(bytes.fromhex(fixture["image_text_hex"])))
        self.bundle = self.directory / "bundle"
        for name, contents in fixture["files"].items():
            path = self.bundle / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(bytes.fromhex(contents) if name.endswith(".u32le") else contents.encode("utf-8"))
        self.output = self.directory / "accounting"

    def audit(self):
        return run_accounting(self.image, self.bundle, self.output)

    def update_outer_receipt(self, name):
        path = self.bundle / "handoff-manifest.json"
        receipt = json.loads(path.read_text(encoding="utf-8"))
        receipt["files"][name] = sha256((self.bundle / name).read_bytes()).hexdigest()
        path.write_text(json.dumps(receipt), encoding="utf-8")

    def assert_rejected(self, diagnostic):
        result = self.audit()
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn(diagnostic, result.stderr)
        self.assertFalse(self.output.exists())

    def test_explicit_full_graph_pins_bind_provenance_and_manifest(self):
        reference = self.bundle / "graph"
        candidate = self.directory / "fresh-graph"
        copytree(reference, candidate)
        pins = self.directory / "full-graph-pins.json"
        pins.write_text(json.dumps({
            "directory": str(reference),
            "sha256": {path.name: digest_file(path) for path in reference.iterdir()},
        }), encoding="utf-8")
        tool = ROOT / "tools/source-reconstruction/verify_graph_export.py"
        command = [sys.executable, "-B", str(tool), str(pins), str(candidate)]
        result = subprocess.run(command, capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(json.loads(result.stdout)["full_graph_pins"])

        manifest = candidate / "graph-manifest.json"
        original = manifest.read_bytes()
        manifest.write_bytes(original + b" ")
        result = subprocess.run(command, capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 3, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["manifest_mismatches"], [])
        self.assertFalse(report["manifest_file"]["matches"])
        manifest.write_bytes(original)

        provenance = candidate / "ingress-provenance.u32le"
        provenance.write_bytes(provenance.read_bytes()[:-12])
        result = subprocess.run(command, capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("ingress-provenance.u32le", result.stderr)

    def test_producer_bundle_accounts_for_every_indexed_entry(self):
        result = self.audit()
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["indexed_entries"], len(self.entries))
        self.assertEqual(report["graph_unadmitted"], 0)
        self.assertTrue(report["all_unadmitted_reviewed"])
        ledger = (self.output / "index-entries.jsonl").read_text(encoding="utf-8")
        rows = [json.loads(row) for row in ledger.splitlines()]
        self.assertEqual([(row["entry"], row["disposition"]) for row in rows],
                         [(entry, "graph_admitted") for entry in self.entries])

    def test_portable_bundle_requires_full_pins_to_match_the_outer_receipt(self):
        path = self.bundle / "graph-pins.json"
        pins = json.loads(path.read_bytes())
        handoff = json.loads((self.bundle / "handoff-manifest.json").read_bytes())
        pins["sha256"] = {file.name: digest_file(file) for file in (self.bundle / "graph").iterdir()}
        self.assertEqual(pins["sha256"], {
            name.removeprefix("graph/"): value for name, value in handoff["files"].items()
            if name.startswith("graph/")})
        path.write_text(json.dumps(pins), encoding="utf-8")
        self.update_outer_receipt("graph-pins.json")
        result = self.audit()
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertTrue(report["full_graph_pins"])
        self.assertEqual(report["graph_pins"], pins["sha256"])

        legacy_files = ("pcs.u32le", "edges.u32le", "switches.u32le")
        review = {
            "schema": "win2win.graph-index-review.v1",
            "image_sha256": report["image_sha256"],
            "index_sha256": report["index_sha256"],
            "graph_pins": {name: pins["sha256"][name] for name in legacy_files},
            "entries": [],
        }
        review_path = self.directory / "existing-review.json"
        review_path.write_text(json.dumps(review), encoding="utf-8")
        reviewed = subprocess.run(
            [sys.executable, "-B", str(AUDIT), "--image", str(self.image), "--handoff", str(self.bundle),
             "--reviews", str(review_path), "--out", str(self.directory / "reviewed")],
            capture_output=True, text=True, timeout=20)
        self.assertEqual(reviewed.returncode, 0, reviewed.stderr)
        reviewed_report = json.loads(reviewed.stdout)
        self.assertTrue(reviewed_report["full_graph_pins"])
        self.assertEqual(reviewed_report["review_graph_pins"], review["graph_pins"])

        self.output = self.directory / "wrong-pins"
        pins["sha256"]["ingress-provenance.u32le"] = "0" * 64
        path.write_text(json.dumps(pins), encoding="utf-8")
        self.update_outer_receipt("graph-pins.json")
        self.assert_rejected("graph pins disagree with the handoff manifest")

    def test_rejects_a_different_pe32_image(self):
        self.image.write_bytes(make_pe(b"\xc3"))
        self.assert_rejected("handoff belongs to a different PE32 image")

    def test_rejects_an_artifact_that_fails_the_outer_digest(self):
        path = self.bundle / "graph/ingress-provenance.u32le"
        path.write_bytes(path.read_bytes() + b"\x00")
        self.assert_rejected("handoff artifact changed or points outside the bundle")

    def test_rejects_ingress_provenance_modified_with_an_updated_outer_receipt(self):
        name = "graph/ingress-provenance.u32le"
        path = self.bundle / name
        data = bytearray(path.read_bytes())
        data[0] ^= 1
        path.write_bytes(data)
        self.update_outer_receipt(name)
        self.assert_rejected("graph stream does not match the handoff graph manifest: ingress-provenance.u32le")

    def test_rejects_ingress_count_inconsistent_with_stream_length(self):
        name = "graph/graph-manifest.json"
        path = self.bundle / name
        manifest = json.loads(path.read_text(encoding="utf-8"))
        manifest["ingress"]["records"] += 1
        path.write_text(json.dumps(manifest), encoding="utf-8")
        self.update_outer_receipt(name)
        self.assert_rejected("graph stream does not match the handoff graph manifest: ingress.u32le")

    def test_rejects_export_with_diagnostics(self):
        name = "graph/graph-manifest.json"
        path = self.bundle / name
        manifest = json.loads(path.read_text(encoding="utf-8"))
        manifest["diagnostics"] = ["fixture diagnostic"]
        path.write_text(json.dumps(manifest), encoding="utf-8")
        self.update_outer_receipt(name)
        self.assert_rejected("handoff graph manifest contains diagnostics")


    def write_fixture_receipt(self, **overrides):
        revision = "a" * 40
        receipt = {"schema": ARTIFACT_SCHEMA, "producer_revision": revision,
                   "image_sha256": digest_file(self.image),
                   "bundle_manifest_sha256": digest_file(self.bundle / "handoff-manifest.json"),
                   "instruction_boundaries": list(ARTIFACT_BOUNDARIES), "indexed_entries": list(ARTIFACT_ENTRIES)}
        receipt.update(overrides)
        raw = json.dumps(receipt).encode("utf-8")
        (self.directory / "receipt.json").write_bytes(raw)
        return revision, sha256(raw).hexdigest()

    def test_transported_portable_receipt_binds_the_actual_entry_ledger(self):
        # A completed accounting run supplies real evidence for the archive copy.
        result = self.audit()
        self.assertEqual(result.returncode, 0, result.stderr)
        receipt = self.output / "fixture-verification.json"
        files = evidence_digests(self.output, PORTABLE_REPORTS)
        receipt.write_text(json.dumps({
            "schema": "win2win.reconstruction-fixture-verification.v1", "evidence_files_sha256": files,
        }), encoding="utf-8")
        pin = digest_file(receipt)
        copied = self.directory / "copied-accounting"
        copytree(self.output, copied)
        transported = copied / receipt.name
        verify_bound_receipt(transported, pin)

        ledger = copied / "index-entries.jsonl"
        rows = ledger.read_bytes().splitlines(keepends=True)
        ledger.write_bytes(b"".join(reversed(rows)))
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch: index-entries.jsonl"):
            verify_bound_receipt(transported, pin)
        transported.write_text(json.dumps({
            "schema": "win2win.reconstruction-fixture-verification.v1",
            "evidence_files_sha256": evidence_digests(copied, PORTABLE_REPORTS),
        }), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "does not match the supplied SHA-256"):
            verify_bound_receipt(transported, pin)

    def test_transported_native_receipt_checks_each_matching_report(self):
        original = self.directory / "native"
        (original / "matching").mkdir(parents=True)
        for name in NATIVE_REPORTS:
            (original / name).write_text(json.dumps({"fixture_report": name}), encoding="utf-8")
        receipt = original / "native-handoff.json"
        receipt.write_text(json.dumps({
            "schema": "win2win.reconstruction-native-handoff.v1",
            "evidence_files_sha256": evidence_digests(original, NATIVE_REPORTS),
        }), encoding="utf-8")
        pin = digest_file(receipt)
        copied = self.directory / "copied-native"
        copytree(original, copied)
        transported = copied / receipt.name
        verify_bound_receipt(transported, pin)

        for name in NATIVE_REPORTS:
            with self.subTest(report=name):
                report = copied / name
                report.write_bytes(report.read_bytes() + b" ")
                with self.assertRaisesRegex(ValueError, f"SHA-256 mismatch: {name}"):
                    verify_bound_receipt(transported, pin)
                report.write_bytes((original / name).read_bytes())

    def test_analyzer_bound_receipt_rejects_invalid_hash(self):
        revision, pin = self.write_fixture_receipt(schema=ARTIFACT_ANALYZER_SCHEMA, analyzer_sha256="bad")
        with self.assertRaisesRegex(ValueError, "lowercase analyzer SHA-256"):
            verify_portable_artifact(self.directory, revision, pin, self.output)
        self.assertFalse(self.output.exists())

    def test_bound_v2_receipt_requires_both_producer_identity_fields(self):
        for name in PORTABLE_REPORTS:
            (self.directory / name).write_text("authored report", encoding="utf-8")
        path = self.directory / "fixture-verification.json"
        receipt = {"schema": PORTABLE_ANALYZER_SCHEMA, "producer_revision": "1" * 40, "analyzer_sha256": "2" * 64,
                   "evidence_files_sha256": evidence_digests(self.directory, PORTABLE_REPORTS)}
        path.write_text(json.dumps(receipt), encoding="utf-8")
        verify_bound_receipt(path, digest_file(path))
        for field, diagnosis in (("producer_revision", "producer revision"), ("analyzer_sha256", "producer analyzer")):
            for malformed in (None, "invalid", 123):
                with self.subTest(field=field, malformed=malformed):
                    wrong = receipt.copy()
                    if malformed is None:
                        del wrong[field]
                    else:
                        wrong[field] = malformed
                    path.write_text(json.dumps(wrong), encoding="utf-8")
                    with self.assertRaisesRegex(ValueError, diagnosis):
                        verify_bound_receipt(path, digest_file(path))

    def test_transport_pair_checks_independently_pinned_producer(self):
        portable = self.directory / "portable-report"
        native = self.directory / "native-report"
        portable.mkdir()
        native.mkdir()
        for directory, names in ((portable, PORTABLE_REPORTS), (native, NATIVE_REPORTS)):
            for name in names:
                path = directory / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(f"authored fixture evidence: {name}", encoding="utf-8")
        portable_receipt = portable / "fixture-verification.json"
        native_receipt = native / "native-handoff.json"
        revision, analyzer = "1" * 40, "2" * 64
        portable_report = {"schema": PORTABLE_ANALYZER_SCHEMA, "producer_revision": revision,
                           "analyzer_sha256": analyzer, "evidence_files_sha256": evidence_digests(portable, PORTABLE_REPORTS)}
        native_report = {"schema": NATIVE_SCHEMA, "analyzer_sha256": analyzer,
                         "evidence_files_sha256": evidence_digests(native, NATIVE_REPORTS)}
        portable_receipt.write_text(json.dumps(portable_report), encoding="utf-8")
        native_receipt.write_text(json.dumps(native_report), encoding="utf-8")
        portable_sha, native_sha = digest_file(portable_receipt), digest_file(native_receipt)
        report = verify_receipt_pair(portable_receipt, portable_sha, native_receipt, native_sha, revision, analyzer)
        self.assertEqual(report["analyzer_sha256"], analyzer)
        self.assertEqual(report["portable_receipt_sha256"], portable_sha)
        self.assertEqual(report["native_receipt_sha256"], native_sha)
        with self.assertRaisesRegex(ValueError, "pinned producer revision"):
            verify_receipt_pair(portable_receipt, portable_sha, native_receipt, native_sha, "3" * 40, analyzer)
        with self.assertRaisesRegex(ValueError, "supplied SHA-256"):
            verify_receipt_pair(portable_receipt, portable_sha, native_receipt, portable_sha, revision, analyzer)

        replacement = native_report | {"analyzer_sha256": "4" * 64}
        native_receipt.write_text(json.dumps(replacement), encoding="utf-8")
        wrong_build_sha = digest_file(native_receipt)
        verify_bound_receipt(native_receipt, wrong_build_sha)
        with self.assertRaisesRegex(ValueError, "same pinned producer analyzer"):
            verify_receipt_pair(portable_receipt, portable_sha, native_receipt, wrong_build_sha, revision, analyzer)

        legacy = portable_report | {"schema": "win2win.reconstruction-fixture-verification.v1"}
        del legacy["analyzer_sha256"]
        portable_receipt.write_text(json.dumps(legacy), encoding="utf-8")
        legacy_sha = digest_file(portable_receipt)
        verify_bound_receipt(portable_receipt, legacy_sha)
        with self.assertRaisesRegex(ValueError, "analyzer-bound portable receipt"):
            verify_receipt_pair(portable_receipt, legacy_sha, native_receipt, wrong_build_sha, revision, analyzer)

    def test_paired_handoff_leaves_no_output_on_analyzer_or_native_failure(self):
        from unittest.mock import patch
        from native_handoff import verify_paired_handoff

        analyzer = "b" * 64
        revision, pin = "c" * 40, "d" * 64
        receipt = {"schema": PORTABLE_ANALYZER_SCHEMA, "analyzer_sha256": analyzer}
        with (
            patch("native_handoff.verify_portable_artifact", return_value=receipt),
            patch("native_handoff.verify_native_handoff", side_effect=ValueError("native fixture failed")) as native,
        ):
            with self.assertRaisesRegex(ValueError, "bound to the pinned analyzer"):
                verify_paired_handoff(self.directory, revision, pin, self.image, "a" * 64, self.output)
            self.assertFalse(self.output.exists())
            native.assert_not_called()
            with self.assertRaisesRegex(ValueError, "native fixture failed"):
                verify_paired_handoff(self.directory, revision, pin, self.image, analyzer, self.output)
            self.assertFalse(self.output.exists())
            native.assert_called_once()

    def test_artifact_requires_the_external_receipt_pin(self):
        revision, pin = self.write_fixture_receipt()
        receipt = self.directory / "receipt.json"
        receipt.write_bytes(receipt.read_bytes() + b" ")
        with self.assertRaisesRegex(ValueError, "receipt SHA-256"):
            verify_portable_artifact(self.directory, revision, pin, self.output)
        self.assertFalse(self.output.exists())

    def test_artifact_pins_producer_revision(self):
        _, pin = self.write_fixture_receipt()
        with self.assertRaisesRegex(ValueError, "producer revision does not match"):
            verify_portable_artifact(self.directory, "b" * 40, pin, self.output)
        self.assertFalse(self.output.exists())

    def test_artifact_rejects_an_incorrect_declared_index(self):
        revision, pin = self.write_fixture_receipt(indexed_entries=self.entries)
        with self.assertRaisesRegex(ValueError, "receipt addresses do not match"):
            verify_portable_artifact(self.directory, revision, pin, self.output)
        self.assertFalse(self.output.exists())

    def test_artifact_rejects_noninteger_addresses(self):
        revision, pin = self.write_fixture_receipt(indexed_entries=list(map(float, ARTIFACT_ENTRIES)))
        with self.assertRaisesRegex(ValueError, "receipt addresses do not match"):
            verify_portable_artifact(self.directory, revision, pin, self.output)
        self.assertFalse(self.output.exists())

    def test_artifact_pins_the_bundle_manifest_separately(self):
        revision, pin = self.write_fixture_receipt()
        manifest = self.bundle / "handoff-manifest.json"
        manifest.write_bytes(manifest.read_bytes() + b" ")
        with self.assertRaisesRegex(ValueError, "does not match its receipt: bundle_manifest_sha256"):
            verify_portable_artifact(self.directory, revision, pin, self.output)
        self.assertFalse(self.output.exists())

    def test_artifact_checks_observed_boundaries_after_real_audit(self):
        revision, pin = self.write_fixture_receipt()
        with self.assertRaisesRegex(ValueError, "audited instruction boundaries do not match"):
            verify_portable_artifact(self.directory, revision, pin, self.output)
        self.assertFalse(self.output.exists())


if __name__ == "__main__":
    artifact_options = {"--artifact", "--producer-revision", "--receipt-sha256", "--out"}
    if any(option.split("=", 1)[0] in artifact_options for option in sys.argv[1:]):
        artifact_main()
    else:
        unittest.main()
