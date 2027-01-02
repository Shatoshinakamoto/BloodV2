#!/usr/bin/env python3
"""Unit tests for Wave N10 upstream `anomalyco/blood` sync (`a4de24694d83..c60f6ee26e82`).

Covers clean-room port across `tools/install/`:
  - `#15108` (`01aed1fa1dc7`): `tools/install/install.sh` `curl_fetch` enforces
    `-q --proto '=https' --proto-redir '=https' --tlsv1.2 --max-redirs 5 -g`,
    and `tools/install/install_sh_test.sh` parses `--proto-redir` and asserts
    both `--proto-redir =https` and `-g`.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class TestUpstreamC60f6eeSync(unittest.TestCase):
    def test_15108_install_sh_curl_fetch_flags_and_test_assertions(self) -> None:
        install_sh = (ROOT / "tools" / "install" / "install.sh").read_text(encoding="utf-8")
        m = re.search(r"curl_fetch\(\)\s*\{\s*([^}]+)\}", install_sh)
        self.assertIsNotNone(m, "curl_fetch() definition not found in tools/install/install.sh")
        body = " ".join(m.group(1).split())
        self.assertEqual(
            body,
            "curl -q --proto '=https' --proto-redir '=https' --tlsv1.2 --max-redirs 5 -g \"$@\"",
        )

        # Ensure no raw curl command invocation bypasses curl_fetch in install.sh.
        raw_curls = [
            ln.strip()
            for ln in install_sh.splitlines()
            if not ln.strip().startswith("#")
            and re.search(r"(?:^|[;&|]\s*|\$\(\s*)curl\s", ln.strip())
        ]
        self.assertEqual(len(raw_curls), 1, f"unexpected raw curl calls: {raw_curls}")

        # Verify install_sh_test.sh fake curl parses --proto-redir and check #25 verifies flags.
        test_sh = (ROOT / "tools" / "install" / "install_sh_test.sh").read_text(encoding="utf-8")
        self.assertIn("--proto|--proto-redir|--connect-timeout", test_sh)
        self.assertIn('a[i] == "--proto-redir" && a[i + 1] == "=https"', test_sh)
        self.assertIn('a[i] == "-g"', test_sh)


if __name__ == "__main__":
    unittest.main()
