#!/usr/bin/env python3
"""BV2-ENT-14 & BV2-ENT-16: Seeded deterministic mutation fuzzer + CycloneDX 1.5 /
SPDX 3.0 SBOM, SLSA v1.0 provenance statement, and license-policy gate.

Honesty labels:
  - Fuzzer reports `mode: "seeded_deterministic_smoke"` and
    `continuous_10m_gate_met: False` (does not substitute for 10M-exec libFuzzer/atheris CI).
  - Provenance reports `signed_sigstore: False` and
    `slsa_level_claimed: "unsigned_local_spec"` (keyless Sigstore signing requires ephemeral CI).

Pure stdlib, deterministic (`SOURCE_DATE_EPOCH` pinned), zero network/subprocess calls.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import random
import re
from typing import Any

import bv2emit
import bv2ir_v2
import bv2parse

HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")
ALLOWED_LINKED_LICENSES = frozenset(
    {
        "MIT",
        "Apache-2.0",
        "Apache-2.0 WITH LLVM-exception",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "ISC",
        "Unlicense",
        "CC0-1.0",
        "0BSD",
    }
)
COPYLEFT_CLI_ONLY_LICENSES = frozenset({"AGPL-3.0", "AGPL-3.0-only", "GPL-3.0", "GPL-3.0-only", "GPL-2.0"})
FORBIDDEN_LINKED_LICENSES = COPYLEFT_CLI_ONLY_LICENSES | frozenset({"SSPL-1.0", "NON-COMMERCIAL", "PROPRIETARY"})

SEED_CORPUS_BV2 = (
    "module ok_add;\nfn add_one(x: i64) -> i64 needs [] fails [] requires(x >= 0) { x + 1 }\nentry add_one(41);\n",
    "module ok_mul;\n#[no_std]\n#[profile(freestanding_os)]\n#[abi(sysv64)]\nfn scale(a: i64, b: i64) -> i64 needs [] fails [] requires(a <= 100) { a * b + 3 }\nentry scale(4, 5);\n",
)


def _iso_utc(source_date_epoch: int) -> str:
    if isinstance(source_date_epoch, bool) or not isinstance(source_date_epoch, int) or source_date_epoch < 0:
        raise ValueError("source_date_epoch must be a non-negative integer")
    return dt.datetime.fromtimestamp(source_date_epoch, tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def run_seeded_mutation_fuzz(
    *,
    seed: int = 20270101,
    iterations: int = 1000,
) -> dict[str, Any]:
    """BV2-ENT-14: Run deterministic mutation fuzzing over `bv2parse`, `bv2emit`, and `bv2ir_v2`."""
    if isinstance(iterations, bool) or not isinstance(iterations, int) or not (10 <= iterations <= 100_000):
        raise ValueError("iterations must be int in 10..100000")

    rng = random.Random(seed)
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789_;:()[]{}#+-*=<>!,\n\r\t\x00\"'`$\\|"
    rejected = 0
    accepted = 0
    unexpected: list[str] = []
    outcome_hasher = hashlib.sha256()

    for i in range(iterations):
        base = SEED_CORPUS_BV2[i % len(SEED_CORPUS_BV2)]
        mut_kind = rng.randrange(5)
        if mut_kind == 0:
            # Slice truncation
            cut = rng.randint(0, len(base))
            sample = base[:cut]
        elif mut_kind == 1:
            # Random character substitution
            pos = rng.randrange(len(base))
            sample = base[:pos] + rng.choice(alphabet) + base[pos + 1 :]
        elif mut_kind == 2:
            # Nested paren stress (capped to keep fast)
            depth = rng.choice([2, 16, 35, 50])
            sample = f"module m;\nfn f(x: i64) -> i64 needs [] fails [] {{ {'(' * depth}x{')' * depth} }}\nentry f(1);\n"
        elif mut_kind == 3:
            # Injection / capability mutation
            payload = rng.choice(["net.http", "fs.write", "x\n", "1;rm -rf /", "999999999999999999999"])
            sample = base.replace("needs []", f"needs [{payload}]")
        else:
            # Random insertion
            pos = rng.randint(0, len(base))
            sample = base[:pos] + "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 6))) + base[pos:]

        try:
            ir_doc = bv2parse.parse_bv2(sample)
            bv2emit.validate_ir(ir_doc)
            bv2ir_v2.validate_ir_v2(ir_doc)
            out = bv2emit.emit(ir_doc, "python")
            accepted += 1
            outcome_hasher.update(f"A:{i}:{hashlib.sha256(out.encode('utf-8')).hexdigest()[:8]}|".encode("ascii"))
        except (bv2parse.ParseError, ValueError):
            rejected += 1
            outcome_hasher.update(f"R:{i}|".encode("ascii"))
        except Exception as exc:  # pragma: no cover - captured as fuzz failure
            unexpected.append(f"iter={i} {type(exc).__name__}: {exc}")
            if len(unexpected) >= 10:
                break

    return {
        "schema": "bloodv2.fuzz-report.v1",
        "mode": "seeded_deterministic_smoke",
        "continuous_10m_gate_met": False,
        "seed": seed,
        "iterations": iterations,
        "accepted_and_emitted": accepted,
        "rejected_cleanly": rejected,
        "unexpected_errors": unexpected,
        "ok": len(unexpected) == 0,
        "outcome_sha256": outcome_hasher.hexdigest(),
    }


def _validate_components(components: Any) -> list[dict[str, Any]]:
    if not isinstance(components, list) or not components:
        raise ValueError("components must be a non-empty list")
    cleaned: list[dict[str, Any]] = []
    for c in components:
        if not isinstance(c, dict):
            raise ValueError("component entry must be an object")
        name = c.get("name")
        version = c.get("version")
        lic = c.get("license")
        sha256 = c.get("sha256")
        purl = c.get("purl")
        linkage = c.get("linkage", "linked")
        if not all(isinstance(x, str) and x for x in (name, version, lic, purl)):
            raise ValueError(f"component missing required string field: {c!r}")
        if not isinstance(sha256, str) or not HEX64_RE.fullmatch(sha256):
            raise ValueError(f"component sha256 must be 64 lowercase hex chars: {sha256!r}")
        if linkage not in ("linked", "external_cli_subprocess", "reference_only"):
            raise ValueError(f"invalid linkage: {linkage!r}")
        cleaned.append(
            {
                "name": name,
                "version": version,
                "license": lic,
                "sha256": sha256,
                "purl": purl,
                "linkage": linkage,
            }
        )
    return sorted(cleaned, key=lambda x: (x["purl"], x["version"]))


def check_license_policy(components: list[dict[str, Any]]) -> dict[str, Any]:
    """Fail-closed license compatibility gate respecting MIT/Apache core + AGPL CLI isolation."""
    items = _validate_components(components)
    violations: list[dict[str, str]] = []
    for c in items:
        lic = c["license"]
        linkage = c["linkage"]
        if linkage == "linked":
            if lic in FORBIDDEN_LINKED_LICENSES or lic not in ALLOWED_LINKED_LICENSES:
                violations.append(
                    {
                        "name": c["name"],
                        "license": lic,
                        "linkage": linkage,
                        "reason": "disallowed_linked_license",
                    }
                )
        elif linkage == "external_cli_subprocess":
            if lic not in ALLOWED_LINKED_LICENSES and lic not in COPYLEFT_CLI_ONLY_LICENSES:
                violations.append(
                    {
                        "name": c["name"],
                        "license": lic,
                        "linkage": linkage,
                        "reason": "unrecognized_cli_license",
                    }
                )
    return {"ok": len(violations) == 0, "violations": violations, "checked": len(items)}


def generate_cyclonedx_1_5(
    product_name: str,
    product_version: str,
    components: list[dict[str, Any]],
    *,
    source_date_epoch: int = 0,
) -> dict[str, Any]:
    """Generate a deterministic CycloneDX 1.5 JSON SBOM."""
    items = _validate_components(components)
    ts = _iso_utc(source_date_epoch)
    comp_list = [
        {
            "type": "library",
            "name": c["name"],
            "version": c["version"],
            "purl": c["purl"],
            "hashes": [{"alg": "SHA-256", "content": c["sha256"]}],
            "licenses": [{"license": {"id": c["license"]}}],
            "properties": [{"name": "nexus:linkage", "value": c["linkage"]}],
        }
        for c in items
    ]
    body_hash = hashlib.sha256(json.dumps(comp_list, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    # Deterministic UUIDv5-shaped serial derived from content hash.
    serial = f"urn:uuid:{body_hash[:8]}-{body_hash[8:12]}-5{body_hash[13:16]}-8{body_hash[17:20]}-{body_hash[20:32]}"
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "timestamp": ts,
            "component": {"type": "application", "name": product_name, "version": product_version},
        },
        "components": comp_list,
    }


def generate_spdx_3_0(
    product_name: str,
    product_version: str,
    components: list[dict[str, Any]],
    *,
    source_date_epoch: int = 0,
) -> dict[str, Any]:
    """Generate a deterministic SPDX 3.0 JSON-LD SBOM."""
    items = _validate_components(components)
    ts = _iso_utc(source_date_epoch)
    doc_id = f"https://nexus-blood.invalid/spdx/{product_name}/{product_version}"
    graph: list[dict[str, Any]] = [
        {
            "@type": "SpdxDocument",
            "spdxId": f"{doc_id}#document",
            "name": f"{product_name}-{product_version}",
            "creationInfo": {"specVersion": "3.0.0", "created": ts},
            "element": [f"{doc_id}#pkg-{i}" for i in range(len(items))],
        }
    ]
    for i, c in enumerate(items):
        graph.append(
            {
                "@type": "software_Package",
                "spdxId": f"{doc_id}#pkg-{i}",
                "name": c["name"],
                "software_packageVersion": c["version"],
                "software_packageUrl": c["purl"],
                "software_copyrightText": "See THIRD-PARTY-NOTICES.md",
                "declaredLicense": c["license"],
                "verifiedUsing": [
                    {
                        "@type": "Hash",
                        "algorithm": "sha256",
                        "hashValue": c["sha256"],
                    }
                ],
            }
        )
    return {
        "@context": "https://spdx.org/rdf/3.0.0/spdx-context.jsonld",
        "@graph": graph,
    }


def generate_slsa_v1_provenance(
    subjects: list[dict[str, Any]],
    *,
    builder_id: str,
    build_type: str,
    external_parameters: dict[str, Any],
    resolved_dependencies: list[dict[str, Any]] | None = None,
    source_date_epoch: int = 0,
) -> dict[str, Any]:
    """Generate a deterministic unsigned in-toto Statement v1 / SLSA v1.0 provenance payload."""
    if not isinstance(subjects, list) or not subjects:
        raise ValueError("subjects must be a non-empty list")
    norm_subjects: list[dict[str, Any]] = []
    for s in subjects:
        name = s.get("name")
        digest = s.get("sha256")
        if not isinstance(name, str) or not name or not isinstance(digest, str) or not HEX64_RE.fullmatch(digest):
            raise ValueError(f"invalid subject entry: {s!r}")
        norm_subjects.append({"name": name, "digest": {"sha256": digest}})
    ts = _iso_utc(source_date_epoch)
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": sorted(norm_subjects, key=lambda x: x["name"]),
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": build_type,
                "externalParameters": external_parameters,
                "resolvedDependencies": resolved_dependencies or [],
            },
            "runDetails": {
                "builder": {"id": builder_id},
                "metadata": {
                    "startedOn": ts,
                    "finishedOn": ts,
                    "signed_sigstore": False,
                    "slsa_level_claimed": "unsigned_local_spec",
                },
            },
        },
    }
