#!/usr/bin/env python3
"""Unit tests for aggregate.py covering channel tracking, rollbacks, stable promotions, and backfills."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

AGG = Path(__file__).resolve().parent / "aggregate.py"


def make_manifest(ver: str, commit: str = "abc123") -> dict:
    return {
        "version": ver,
        "commit": commit,
        "buildDate": "2026-12-24T00:00:00Z",
        "platforms": {
            "linux-x64": {"binary": "claude", "checksum": f"sha-{ver}", "size": 100},
        },
    }


def make_probe(ver: str, plat: str, hashes: list[str]) -> dict:
    return {
        "version": ver,
        "cliVersionOutput": f"{ver} (Claude Code)",
        "platform": plat,
        "goos": "linux",
        "goarch": "amd64",
        "probedAt": "2026-12-24T01:00:00Z",
        "connectHosts": ["api.anthropic.com", "platform.claude.com"],
        "tlsFingerprints": [
            {
                "structuralHash": h,
                "ja3Hash": "ja3-" + h,
                "ja3String": "771,...",
                "ja4": "t13d1713h1_aaa_bbb",
                "legacyVersion": "0x0303",
                "cipherSuites": ["0x1301"],
                "supportedGroups": ["0x11ec"],
                "supportedVersions": ["0x0304"],
                "alpn": ["http/1.1"],
                "signatureAlgorithms": ["0x0905"],
                "staticExtensions": [10, 13],
                "ecPointFormats": [0],
                "pskModes": [1],
                "hosts": ["api.anthropic.com"],
                "endpoints": ["POST /v1/messages"],
                "scenarios": ["inference"],
            }
            for h in hashes
        ],
        "requests": [],
        "summary": {
            "structuralHashes": hashes,
            "ja3Hashes": ["ja3-" + h for h in hashes],
            "ja4Hashes": ["t13d1713h1_aaa_bbb"],
            "userAgents": [f"claude-cli/{ver}"],
            "anthropicVersions": ["2023-06-01"],
            "anthropicBetas": ["claude-code-20250219"],
            "defaultModels": ["claude-opus-5-6"],
            "endpoints": ["POST https://api.anthropic.com/v1/messages"],
        },
    }


def make_bun() -> dict:
    return {
        "latestOfficialBun": "1.5.0",
        "runtimes": [
            {
                "version": "1.5.0",
                "archiveSha256": {"linux/amd64": "deadbeef"},
                "structuralHashes": [
                    "01321105644b5373",
                    "1e8df24aafbd9e7e",
                    "253b15b552213685",
                    "6ff96ff7526d9a2a",
                    "a9476499e7128d5e",
                    "d731d1657410deac",
                ],
                "stacks": {
                    "fetch": {"structuralHash": "d731d1657410deac"},
                    "fetch-p384": {"structuralHash": "6ff96ff7526d9a2a"},
                    "fetch-strict": {"structuralHash": "253b15b552213685"},
                    "node-https-alpn": {"structuralHash": "01321105644b5373"},
                    "node-https-alpn-p384": {"structuralHash": "a9476499e7128d5e"},
                    "node-https": {"structuralHash": "1e8df24aafbd9e7e"},
                },
            }
        ],
    }


class AggregateEdgeCaseTests(unittest.TestCase):
    def run_agg(self, repo: Path, args: list[str]) -> dict[str, str]:
        out_file = repo / "_gh_out.txt"
        out_file.unlink(missing_ok=True)
        subprocess.run(
            [sys.executable, str(AGG), "--repo-root", str(repo), "--github-output", str(out_file), *args],
            check=True,
            capture_output=True,
            text=True,
        )
        kv = {}
        for line in out_file.read_text("utf-8").splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                kv[k] = v
        return kv

    def test_backfill_stable_and_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            work = repo / "_work"
            work.mkdir()
            bun_path = work / "bun.json"
            bun_path.write_text(json.dumps(make_bun()), "utf-8")

            # 1. Track latest=2.1.358 while official stable=2.1.352
            m358 = work / "m358.json"
            m358.write_text(json.dumps(make_manifest("2.1.358")), "utf-8")
            p358 = work / "p358"
            p358.mkdir()
            (p358 / "linux-x64.json").write_text(json.dumps(make_probe("2.1.358", "linux-x64", ["d731d1657410deac", "01321105644b5373"])), "utf-8")

            out1 = self.run_agg(repo, [
                "--manifest", str(m358), "--probes-dir", str(p358), "--bun-runtimes", str(bun_path),
                "--official-latest", "2.1.358", "--official-stable", "2.1.352",
            ])
            self.assertEqual(out1["has_tls_drift"], "false")
            self.assertEqual(json.loads((repo / "data/latest.json").read_text())["version"], "2.1.358")
            # Untracked stable=2.1.352 must stay empty in channels.json until 2.1.352.json actually exists
            self.assertEqual(json.loads((repo / "data/channels.json").read_text())["stable"], "")

            # 2. Backfill older stable=2.1.352 (uses 1e8df24aafbd9e7e, still matched in Bun 1.5.0) -> must NOT overwrite latest.json!
            m352 = work / "m352.json"
            m352.write_text(json.dumps(make_manifest("2.1.352")), "utf-8")
            p352 = work / "p352"
            p352.mkdir()
            (p352 / "linux-x64.json").write_text(json.dumps(make_probe("2.1.352", "linux-x64", ["d731d1657410deac", "1e8df24aafbd9e7e"])), "utf-8")

            out2 = self.run_agg(repo, [
                "--manifest", str(m352), "--probes-dir", str(p352), "--bun-runtimes", str(bun_path),
                "--official-latest", "2.1.358", "--official-stable", "2.1.352",
            ])
            self.assertEqual(out2["has_tls_drift"], "false")
            self.assertEqual(json.loads((repo / "data/latest.json").read_text())["version"], "2.1.358")
            self.assertEqual(json.loads((repo / "data/stable.json").read_text())["version"], "2.1.352")
            self.assertEqual(json.loads((repo / "data/channels.json").read_text())["stable"], "2.1.352")
            readme = (repo / "README.md").read_text("utf-8")
            self.assertIn("`latest`", readme)
            self.assertIn("`stable`", readme)
            self.assertIn("`6ff96ff7526d9a2a`", readme)
            self.assertIn("`253b15b552213685`", readme)
            self.assertIn("`a9476499e7128d5e`", readme)

            # 3. Release 2.1.359, then official rolls back latest from 2.1.359 -> 2.1.358 (sync-channels-only)
            m359 = work / "m359.json"
            m359.write_text(json.dumps(make_manifest("2.1.359")), "utf-8")
            p359 = work / "p359"
            p359.mkdir()
            (p359 / "linux-x64.json").write_text(json.dumps(make_probe("2.1.359", "linux-x64", ["d731d1657410deac", "01321105644b5373"])), "utf-8")
            self.run_agg(repo, [
                "--manifest", str(m359), "--probes-dir", str(p359), "--bun-runtimes", str(bun_path),
                "--official-latest", "2.1.359", "--official-stable", "2.1.352",
            ])
            self.assertEqual(json.loads((repo / "data/latest.json").read_text())["version"], "2.1.359")

            out_rb = self.run_agg(repo, [
                "--sync-channels-only",
                "--official-latest", "2.1.358", "--official-stable", "2.1.358",
            ])
            self.assertEqual(out_rb["latest_rolled_back"], "true")
            self.assertEqual(out_rb["recalled_version"], "2.1.359")
            self.assertEqual(json.loads((repo / "data/latest.json").read_text())["version"], "2.1.358")
            self.assertEqual(json.loads((repo / "data/stable.json").read_text())["version"], "2.1.358")
            channels = json.loads((repo / "data/channels.json").read_text())
            self.assertIn("2.1.359", channels["recalledVersions"])
            readme_rb = (repo / "README.md").read_text("utf-8")
            self.assertIn("`rolled back`", readme_rb)
            self.assertIn("`latest`, `stable`", readme_rb)

    def test_concurrent_rapid_releases_both_completion_orders(self) -> None:
        # Order A: 2.1.359 finishes while official already moved to untracked 2.1.360 -> must NOT prematurely write 2.1.360
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            work = repo / "_work"
            work.mkdir()
            bun_path = work / "bun.json"
            bun_path.write_text(json.dumps(make_bun()), "utf-8")

            for ver, off_l in [("2.1.358", "2.1.358"), ("2.1.359", "2.1.360"), ("2.1.360", "2.1.360")]:
                mf = work / f"m{ver}.json"
                mf.write_text(json.dumps(make_manifest(ver)), "utf-8")
                pd = work / f"p{ver}"
                pd.mkdir()
                (pd / "linux-x64.json").write_text(
                    json.dumps(make_probe(ver, "linux-x64", ["d731d1657410deac", "01321105644b5373"])),
                    "utf-8",
                )
                self.run_agg(repo, [
                    "--manifest", str(mf), "--probes-dir", str(pd), "--bun-runtimes", str(bun_path),
                    "--official-latest", off_l, "--official-stable", "2.1.358",
                ])
                if ver == "2.1.359":
                    self.assertEqual(json.loads((repo / "data/channels.json").read_text())["latest"], "2.1.359")
                    self.assertEqual(json.loads((repo / "data/latest.json").read_text())["version"], "2.1.359")
                elif ver == "2.1.360":
                    self.assertEqual(json.loads((repo / "data/channels.json").read_text())["latest"], "2.1.360")
                    self.assertEqual(json.loads((repo / "data/latest.json").read_text())["version"], "2.1.360")

        # Order B: 2.1.360 finishes FIRST, then 2.1.359 finishes SECOND -> must NOT regress or falsely recall 2.1.360
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            work = repo / "_work"
            work.mkdir()
            bun_path = work / "bun.json"
            bun_path.write_text(json.dumps(make_bun()), "utf-8")

            for ver, off_l in [("2.1.358", "2.1.358"), ("2.1.360", "2.1.360"), ("2.1.359", "2.1.360")]:
                mf = work / f"m{ver}.json"
                mf.write_text(json.dumps(make_manifest(ver)), "utf-8")
                pd = work / f"p{ver}"
                pd.mkdir()
                (pd / "linux-x64.json").write_text(
                    json.dumps(make_probe(ver, "linux-x64", ["d731d1657410deac", "01321105644b5373"])),
                    "utf-8",
                )
                out = self.run_agg(repo, [
                    "--manifest", str(mf), "--probes-dir", str(pd), "--bun-runtimes", str(bun_path),
                    "--official-latest", off_l, "--official-stable", "2.1.358",
                ])
                if ver == "2.1.359":
                    self.assertEqual(out["latest_rolled_back"], "false")
                    channels = json.loads((repo / "data/channels.json").read_text())
                    self.assertEqual(channels["latest"], "2.1.360")
                    self.assertEqual(channels["recalledVersions"], [])
                    self.assertTrue((repo / "data/versions/2.1.359.json").is_file())


if __name__ == "__main__":
    unittest.main()
