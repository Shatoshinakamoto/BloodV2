#!/usr/bin/env python3
"""Unit tests for BV2-ENT-14 & BV2-ENT-16 (`sbom_and_fuzz_gate.py`)."""
from __future__ import annotations

import json
import unittest

from sbom_and_fuzz_gate import (
    check_license_policy,
    generate_cyclonedx_1_5,
    generate_slsa_v1_provenance,
    generate_spdx_3_0,
    run_seeded_mutation_fuzz,
)


def _sample_components() -> list[dict]:
    return [
        {
            "name": "blood-core",
            "version": "0.2.0",
            "license": "MIT",
            "sha256": "1" * 64,
            "purl": "pkg:github/anomalyco/blood@0.2.0",
            "linkage": "linked",
        },
        {
            "name": "polycc-runtime",
            "version": "0.6.1",
            "license": "Apache-2.0 WITH LLVM-exception",
            "sha256": "2" * 64,
            "purl": "pkg:github/Shatoshinakamoto/nexus-polycc@0.6.1",
            "linkage": "linked",
        },
        {
            "name": "heretic-cli",
            "version": "1.0.0",
            "license": "AGPL-3.0",
            "sha256": "3" * 64,
            "purl": "pkg:github/p-e-w/heretic@1.0.0",
            "linkage": "external_cli_subprocess",
        },
    ]


class SbomAndFuzzGateTests(unittest.TestCase):
    def test_seeded_fuzzer_deterministic_and_zero_unexpected_errors(self) -> None:
        r1 = run_seeded_mutation_fuzz(seed=20270101, iterations=400)
        r2 = run_seeded_mutation_fuzz(seed=20270101, iterations=400)
        self.assertTrue(r1["ok"], r1["unexpected_errors"])
        self.assertFalse(r1["continuous_10m_gate_met"])
        self.assertEqual(r1["mode"], "seeded_deterministic_smoke")
        self.assertEqual(r1["outcome_sha256"], r2["outcome_sha256"])
        self.assertEqual(r1["accepted_and_emitted"] + r1["rejected_cleanly"], 400)
        self.assertGreater(r1["rejected_cleanly"], 100)

    def test_sbom_cyclonedx_spdx_and_slsa_deterministic(self) -> None:
        comps = _sample_components()
        cdx1 = generate_cyclonedx_1_5("nexus-blood", "0.2.0", comps, source_date_epoch=1767225600)
        cdx2 = generate_cyclonedx_1_5("nexus-blood", "0.2.0", list(reversed(comps)), source_date_epoch=1767225600)
        self.assertEqual(json.dumps(cdx1, sort_keys=True), json.dumps(cdx2, sort_keys=True))
        self.assertEqual(cdx1["bomFormat"], "CycloneDX")
        self.assertEqual(cdx1["specVersion"], "1.5")

        spdx1 = generate_spdx_3_0("nexus-blood", "0.2.0", comps, source_date_epoch=1767225600)
        spdx2 = generate_spdx_3_0("nexus-blood", "0.2.0", list(reversed(comps)), source_date_epoch=1767225600)
        self.assertEqual(json.dumps(spdx1, sort_keys=True), json.dumps(spdx2, sort_keys=True))
        self.assertEqual(spdx1["@graph"][0]["creationInfo"]["specVersion"], "3.0.0")

        prov = generate_slsa_v1_provenance(
            [{"name": "bv2emit.py", "sha256": "a" * 64}],
            builder_id="local://windows-dev",
            build_type="https://nexus-blood.invalid/build/v1",
            external_parameters={"reproducible": True},
            source_date_epoch=1767225600,
        )
        self.assertEqual(prov["_type"], "https://in-toto.io/Statement/v1")
        self.assertEqual(prov["predicateType"], "https://slsa.dev/provenance/v1")
        self.assertFalse(prov["predicate"]["runDetails"]["metadata"]["signed_sigstore"])
        self.assertEqual(prov["predicate"]["runDetails"]["metadata"]["slsa_level_claimed"], "unsigned_local_spec")

    def test_license_policy_enforces_agpl_cli_isolation(self) -> None:
        ok = check_license_policy(_sample_components())
        self.assertTrue(ok["ok"], ok["violations"])

        bad_linked = [
            {
                "name": "copyleft-lib",
                "version": "1.0.0",
                "license": "AGPL-3.0",
                "sha256": "4" * 64,
                "purl": "pkg:generic/copyleft-lib@1.0.0",
                "linkage": "linked",
            }
        ]
        bad = check_license_policy(bad_linked)
        self.assertFalse(bad["ok"])
        self.assertEqual(bad["violations"][0]["reason"], "disallowed_linked_license")

        bad_nc = [
            {
                "name": "noncomm-ref",
                "version": "0.1.0",
                "license": "NON-COMMERCIAL",
                "sha256": "5" * 64,
                "purl": "pkg:generic/noncomm-ref@0.1.0",
                "linkage": "linked",
            }
        ]
        self.assertFalse(check_license_policy(bad_nc)["ok"])


if __name__ == "__main__":
    unittest.main()
