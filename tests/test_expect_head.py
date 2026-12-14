"""
--expect-head: the auditor keeps the session head from the original seal and demands it later.

This is the check that still works against A8 (the operator gets a rewrite sealed by the genuine
Archeion), because what it compares against is held by the auditor, not by the operator.
"""

from __future__ import annotations

import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

_ROOT = Path(__file__).parent.parent
for _p in (str(_ROOT), str(_ROOT / "tests")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from rust_bin import require_rust_binary  # noqa: E402
from test_tamper_matrix import _base_session, _rechain  # noqa: E402

from sasana.verifier import (  # noqa: E402
    AUTHORITATIVE_EVIDENCE,
    COMPROMISED,
    INTACT,
    NO_EVIDENCE,
    verify,
)

try:
    from fastapi.testclient import TestClient  # noqa: E402

    from archeion.server import app  # noqa: E402

    _FASTAPI = True
except ImportError:
    _FASTAPI = False


@unittest.skipUnless(_FASTAPI, "fastapi / httpx not installed")
class TestExpectHead(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(app)
        cls.pub = cls.client.get("/pubkey").json()["pubkey"]

    def _seal(self, events):
        body = ("\n".join(json.dumps(e) for e in events) + "\n").encode()
        resp = self.client.post("/seal", content=body)
        self.assertEqual(resp.status_code, 200)
        return [json.loads(ln) for ln in resp.text.splitlines()]

    def setUp(self):
        self.original = self._seal(_base_session())
        self.head = self.original[-1]["payload"]["session_hash"]  # what the auditor keeps
        rewrite = copy.deepcopy(_base_session())
        rewrite[3]["payload"]["classification"] = "IN-BOUNDS"
        self.rewrite = self._seal(_rechain(rewrite))  # A8: genuine seal over a rewrite

    def _verdicts(self, events, head):
        """(status, evidence_class) from both implementations, which must agree."""
        py = verify(events, trusted_seal_pubkey=self.pub, expected_head=head)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "s.jsonl"
            path.write_text("".join(json.dumps(e) + "\n" for e in events))
            cmd = [
                str(require_rust_binary()),
                "verify",
                str(path),
                "--json",
                "--trust-key",
                self.pub,
            ]
            rs = json.loads(
                subprocess.run(cmd + ["--expect-head", head], capture_output=True, text=True).stdout
            )
        self.assertEqual((py.status, py.evidence_class), (rs["status"], rs["evidence_class"]))
        return py.status, py.evidence_class

    def test_original_matches_its_own_head(self):
        self.assertEqual(self._verdicts(self.original, self.head), (INTACT, AUTHORITATIVE_EVIDENCE))
        self.assertEqual(
            self._verdicts(self.original, self.head.upper()), (INTACT, AUTHORITATIVE_EVIDENCE)
        )

    def test_a8_rewrite_is_caught_with_the_saved_head_and_only_then(self):
        without = verify(self.rewrite, trusted_seal_pubkey=self.pub)
        self.assertEqual((without.status, without.evidence_class), (INTACT, AUTHORITATIVE_EVIDENCE))
        self.assertEqual(self._verdicts(self.rewrite, self.head), (COMPROMISED, NO_EVIDENCE))

    def test_saved_head_copied_into_the_seal_payload_does_not_help(self):
        forged = copy.deepcopy(self.rewrite)
        forged[-1]["payload"]["session_hash"] = self.head
        self.assertEqual(self._verdicts(forged, self.head), (COMPROMISED, NO_EVIDENCE))

    def test_empty_expected_head_fails_closed_in_the_library(self):
        result = verify(self.original, expected_head="")
        self.assertEqual(result.status, COMPROMISED)

    def test_cli_refuses_a_malformed_head(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "s.jsonl"
            path.write_text("".join(json.dumps(e) + "\n" for e in self.original))
            for cli in (
                [sys.executable, str(_ROOT / "sasana_cli.py")],
                [str(require_rust_binary())],
            ):
                for bad in ("", "abc", "g" * 64):
                    proc = subprocess.run(
                        cli + ["verify", str(path), "--expect-head", bad],
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(proc.returncode, 3, (cli, bad, proc.stdout, proc.stderr))


if __name__ == "__main__":
    unittest.main()
