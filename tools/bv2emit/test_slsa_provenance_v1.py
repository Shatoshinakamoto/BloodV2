#!/usr/bin/env python3
"""Unit tests for NXH-W5-09 (`tools/bv2emit/slsa_provenance_v1.py`)."""
from __future__ import annotations

import copy
import hashlib
import hmac
import json
import os
import stat
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import slsa_provenance_v1 as gate  # noqa: E402


def _fake_stat(
    *,
    mode: int = stat.S_IFREG | 0o644,
    size: int = 16,
    reparse_tag: int = 0,
    file_attributes: int = 0,
) -> types.SimpleNamespace:
    return types.SimpleNamespace(
        st_mode=mode,
        st_size=size,
        st_ino=100,
        st_dev=1,
        st_reparse_tag=reparse_tag,
        st_file_attributes=file_attributes,
    )


def _flip_hex_char(digest: str) -> str:
    replacement = "0" if digest[0] != "0" else "1"
    return replacement + digest[1:]


class SlsaProvenanceV1Tests(unittest.TestCase):
    def test_valid_round_trip_memory_and_disk(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bv2_slsa_") as tmp:
            root = Path(tmp)
            a1 = root / "bin" / "app.py"
            a2 = root / "bin" / "lib.c"
            a1.parent.mkdir(parents=True)
            a1.write_bytes(b"print('ok')\n")
            a2.write_bytes(b"int add(int a, int b) { return a + b; }\n")
            out_file = root / "attestation.json"

            bundle = gate.generate_attestation_bundle(
                [a1, a2],
                product_name="nexus-blood",
                product_version="0.2.0",
                base_dir=root,
                extra_components=[
                    {
                        "name": "blood-core",
                        "version": "0.2.0",
                        "license": "MIT",
                        "purl": "pkg:github/anomalyco/blood@0.2.0",
                        "sha256": "a" * 64,
                        "linkage": "linked",
                    }
                ],
                external_parameters={"target": "python", "reproducible": True},
                source_date_epoch=1767225600,
            )

            self.assertEqual(bundle["statement"]["_type"], "https://in-toto.io/Statement/v1")
            self.assertEqual(bundle["statement"]["predicateType"], "https://slsa.dev/provenance/v1")
            self.assertEqual(bundle["sbom"]["bomFormat"], "CycloneDX")
            self.assertEqual(bundle["sbom"]["specVersion"], "1.5")
            self.assertFalse(bundle["signed_sigstore"])
            self.assertEqual(bundle["slsa_level_claimed"], "unsigned_local_spec")
            self.assertEqual(len(bundle["statement_sha256"]), 64)
            self.assertEqual(len(bundle["sbom_sha256"]), 64)

            gate.write_attestation_bundle(bundle, out_file, base_dir=root)
            with mock.patch("hmac.compare_digest", wraps=hmac.compare_digest) as spy:
                res = gate.load_and_verify_bundle(
                    out_file,
                    artifact_paths=[a1, a2],
                    base_dir=root,
                    expected_statement_sha256=bundle["statement_sha256"],
                    expected_sbom_sha256=bundle["sbom_sha256"],
                )
            self.assertTrue(res["ok"], res["errors"])
            self.assertEqual(res["subject_count"], 2)
            self.assertEqual(res["component_count"], 3)
            self.assertGreaterEqual(spy.call_count, 5)

    def test_one_byte_tamper_rejected_everywhere(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bv2_tamper_") as tmp:
            root = Path(tmp)
            art = root / "artifact.bin"
            art.write_bytes(b"hello-world-artifact")
            bundle = gate.generate_attestation_bundle(
                [art],
                product_name="nexus-blood",
                product_version="0.2.0",
                base_dir=root,
                external_parameters={"opt": "O2"},
                source_date_epoch=1767225600,
            )

            # 1. Tamper 1 hex byte in subject digest.
            t_subj = copy.deepcopy(bundle)
            t_subj["statement"]["subject"][0]["digest"]["sha256"] = _flip_hex_char(
                t_subj["statement"]["subject"][0]["digest"]["sha256"]
            )
            r_subj = gate.verify_attestation_bundle(t_subj)
            self.assertFalse(r_subj["ok"])
            self.assertTrue(any("sha256 mismatch" in e or "tamper" in e for e in r_subj["errors"]))

            # 2. Tamper 1 byte in predicate.
            t_pred = copy.deepcopy(bundle)
            t_pred["statement"]["predicate"]["buildDefinition"]["externalParameters"]["opt"] = "O3"
            r_pred = gate.verify_attestation_bundle(t_pred)
            self.assertFalse(r_pred["ok"])
            self.assertTrue(any("statement canonical sha256 mismatch" in e for e in r_pred["errors"]))

            # 3. Tamper 1 byte in SBOM component hash.
            t_sbom = copy.deepcopy(bundle)
            t_sbom["sbom"]["components"][0]["hashes"][0]["content"] = _flip_hex_char(
                t_sbom["sbom"]["components"][0]["hashes"][0]["content"]
            )
            r_sbom = gate.verify_attestation_bundle(t_sbom)
            self.assertFalse(r_sbom["ok"])
            self.assertTrue(any("sbom" in e and ("mismatch" in e or "tamper" in e) for e in r_sbom["errors"]))

            # 4. Recompute sbom_sha256 after tampering SBOM hash without updating statement binding.
            t_sbom_rehashed = copy.deepcopy(t_sbom)
            t_sbom_rehashed["sbom_sha256"] = gate.canonical_sha256(t_sbom_rehashed["sbom"])
            r_rehash = gate.verify_attestation_bundle(t_sbom_rehashed)
            self.assertFalse(r_rehash["ok"])
            self.assertTrue(any("component hash mismatch" in e or "resolvedDependencies" in e for e in r_rehash["errors"]))

            # 5. Tamper 1 byte in statement_sha256 / sbom_sha256.
            t_sha = copy.deepcopy(bundle)
            t_sha["statement_sha256"] = _flip_hex_char(t_sha["statement_sha256"])
            self.assertFalse(gate.verify_attestation_bundle(t_sha)["ok"])

            t_bsha = copy.deepcopy(bundle)
            t_bsha["sbom_sha256"] = _flip_hex_char(t_bsha["sbom_sha256"])
            self.assertFalse(gate.verify_attestation_bundle(t_bsha)["ok"])

            # 6. Tamper 1 byte in artifact file bytes on disk.
            art.write_bytes(b"hello-world-artifacT")
            r_file = gate.verify_attestation_bundle(bundle, artifact_paths=[art], base_dir=root)
            self.assertFalse(r_file["ok"])
            self.assertTrue(any("subject digest mismatch" in e for e in r_file["errors"]))

    def test_missing_digest_and_wrong_schema_rejected(self) -> None:
        digest = hashlib.sha256(b"x").hexdigest()
        stmt = gate.build_slsa_statement_v1(
            [{"name": "app.bin", "sha256": digest}],
            external_parameters={"env": "local"},
            source_date_epoch=0,
        )
        sbom = gate.build_cyclonedx_1_5(
            "nexus-blood",
            "0.2.0",
            [
                {
                    "name": "app.bin",
                    "version": "0.2.0",
                    "license": "MIT",
                    "purl": "pkg:generic/nexus-blood/app.bin@0.2.0",
                    "sha256": digest,
                }
            ],
            source_date_epoch=0,
        )

        # Wrong _type and predicateType.
        bad_type = copy.deepcopy(stmt)
        bad_type["_type"] = "https://in-toto.io/Statement/v0.1"
        self.assertTrue(gate.verify_slsa_statement_v1(bad_type))

        bad_pred_type = copy.deepcopy(stmt)
        bad_pred_type["predicateType"] = "https://slsa.dev/provenance/v0.2"
        self.assertTrue(gate.verify_slsa_statement_v1(bad_pred_type))

        # Missing / invalid subject digest.
        bad_missing_dig = copy.deepcopy(stmt)
        del bad_missing_dig["subject"][0]["digest"]["sha256"]
        self.assertTrue(gate.verify_slsa_statement_v1(bad_missing_dig))

        bad_upper_dig = copy.deepcopy(stmt)
        bad_upper_dig["subject"][0]["digest"]["sha256"] = digest.upper()
        self.assertTrue(gate.verify_slsa_statement_v1(bad_upper_dig))

        # Forged sigstore / SLSA level claim.
        bad_claim = copy.deepcopy(stmt)
        bad_claim["predicate"]["runDetails"]["metadata"]["signed_sigstore"] = True
        self.assertTrue(gate.verify_slsa_statement_v1(bad_claim))

        # Wrong CycloneDX bomFormat / specVersion / missing hash / wrong alg.
        bad_bom = copy.deepcopy(sbom)
        bad_bom["bomFormat"] = "SPDX"
        self.assertTrue(gate.verify_cyclonedx_1_5(bad_bom))

        bad_ver = copy.deepcopy(sbom)
        bad_ver["specVersion"] = "1.4"
        self.assertTrue(gate.verify_cyclonedx_1_5(bad_ver))

        bad_alg = copy.deepcopy(sbom)
        bad_alg["components"][0]["hashes"][0]["alg"] = "SHA-1"
        self.assertTrue(gate.verify_cyclonedx_1_5(bad_alg))

        bad_no_hash = copy.deepcopy(sbom)
        bad_no_hash["components"][0]["hashes"] = []
        self.assertTrue(gate.verify_cyclonedx_1_5(bad_no_hash))

        # Wrong bundle schema / traversal / bounds / invalid epoch.
        self.assertFalse(gate.verify_attestation_bundle({"schema": "wrong"})["ok"])
        with self.assertRaises(ValueError):
            gate.build_slsa_statement_v1([{"name": "../escape", "sha256": digest}])
        with self.assertRaises(ValueError):
            gate.build_slsa_statement_v1([{"name": "ok.bin", "sha256": digest}], source_date_epoch=True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            gate.build_slsa_statement_v1(
                [{"name": f"f{i}.bin", "sha256": digest} for i in range(gate.MAX_SUBJECTS + 1)]
            )
        deep: object = "leaf"
        for _ in range(gate.MAX_JSON_DEPTH + 2):
            deep = {"k": deep}
        with self.assertRaises(ValueError):
            gate.canonical_json_bytes(deep)

    def test_symlink_and_windows_reparse_refused_via_lstat(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bv2_sym_") as tmp:
            root = Path(tmp)
            target = root / "artifact.bin"
            target.write_bytes(b"payload")
            out_path = root / "bundle.json"

            # POSIX symlink
            with mock.patch("os.lstat", return_value=_fake_stat(mode=stat.S_IFLNK | 0o777)):
                with self.assertRaisesRegex(ValueError, "CWE-59"):
                    gate.read_file_bounded_sha256(target)
                with self.assertRaisesRegex(ValueError, "CWE-59"):
                    gate.write_json_safe(out_path, {"a": 1})

            # Windows IO_REPARSE_TAG_SYMLINK
            with mock.patch("os.lstat", return_value=_fake_stat(reparse_tag=0xA000000C)):
                with self.assertRaisesRegex(ValueError, "CWE-59"):
                    gate.generate_attestation_bundle(
                        [target], product_name="nexus-blood", product_version="0.2.0"
                    )

            # Windows IO_REPARSE_TAG_MOUNT_POINT (junction)
            with mock.patch("os.lstat", return_value=_fake_stat(reparse_tag=0xA0000003)):
                with self.assertRaisesRegex(ValueError, "CWE-59"):
                    gate.read_json_safe(target)

            # Windows FILE_ATTRIBUTE_REPARSE_POINT (0x0400)
            with mock.patch("os.lstat", return_value=_fake_stat(file_attributes=0x0400)):
                with self.assertRaisesRegex(ValueError, "CWE-59"):
                    gate.read_file_bounded_sha256(target)

            # Non-regular file (directory) and oversized file (CWE-400)
            with mock.patch("os.lstat", return_value=_fake_stat(mode=stat.S_IFDIR | 0o755)):
                with self.assertRaisesRegex(ValueError, "regular file"):
                    gate.read_file_bounded_sha256(target)

            with mock.patch("os.lstat", return_value=_fake_stat(size=gate.MAX_ARTIFACT_BYTES + 1)):
                with self.assertRaisesRegex(ValueError, "CWE-400"):
                    gate.read_file_bounded_sha256(target)

    def test_deterministic_canonical_json_and_cli(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bv2_det_") as tmp:
            root = Path(tmp)
            a1 = root / "alpha.bin"
            a2 = root / "beta.bin"
            a1.write_bytes(b"alpha")
            a2.write_bytes(b"beta")

            b1 = gate.generate_attestation_bundle(
                [a1, a2],
                product_name="nexus-blood",
                product_version="0.2.0",
                base_dir=root,
                external_parameters={"z": 1, "a": 2},
                source_date_epoch=1767225600,
            )
            b2 = gate.generate_attestation_bundle(
                [a2, a1],
                product_name="nexus-blood",
                product_version="0.2.0",
                base_dir=root,
                external_parameters={"a": 2, "z": 1},
                source_date_epoch=1767225600,
            )

            self.assertEqual(gate.canonical_json_bytes(b1), gate.canonical_json_bytes(b2))
            self.assertEqual(b1["statement_sha256"], b2["statement_sha256"])
            self.assertEqual(b1["sbom_sha256"], b2["sbom_sha256"])
            self.assertEqual(b1["sbom"]["serialNumber"], b2["sbom"]["serialNumber"])

            # Reordered top-level keys hash identically.
            reordered = {k: b1["statement"][k] for k in reversed(list(b1["statement"].keys()))}
            self.assertEqual(gate.canonical_sha256(reordered), b1["statement_sha256"])

            # CLI generate + verify + tamper fail.
            out_file = root / "out.json"
            self.assertEqual(
                gate.main(
                    [
                        "generate",
                        "--product-name",
                        "nexus-blood",
                        "--product-version",
                        "0.2.0",
                        "--base-dir",
                        str(root),
                        "--source-date-epoch",
                        "1767225600",
                        "--out",
                        str(out_file),
                        str(a1),
                        str(a2),
                    ]
                ),
                0,
            )
            b_cli = gate.generate_attestation_bundle(
                [a1, a2],
                product_name="nexus-blood",
                product_version="0.2.0",
                base_dir=root,
                source_date_epoch=1767225600,
            )
            self.assertEqual(
                gate.main(
                    [
                        "verify",
                        "--bundle",
                        str(out_file),
                        "--base-dir",
                        str(root),
                        "--artifact",
                        str(a1),
                        "--artifact",
                        str(a2),
                        "--expected-statement-sha256",
                        b_cli["statement_sha256"],
                    ]
                ),
                0,
            )
            tampered = json.loads(out_file.read_text(encoding="utf-8"))
            tampered["statement"]["predicate"]["buildDefinition"]["buildType"] += "X"
            out_file.write_text(json.dumps(tampered), encoding="utf-8")
            self.assertEqual(gate.main(["verify", "--bundle", str(out_file)]), 1)


if __name__ == "__main__":
    unittest.main()
