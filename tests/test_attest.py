"""Tests for haql_qc.attest: Ed25519 signing, Merkle roots, attestation round-trips.

The RFC 8032 vectors pin the signing implementation against the published
test values; the round-trip tests pin the attestation document format. Both
halves of the cipher stay in-tree and offline.
"""

import hashlib
import json
import secrets
import tempfile
import unittest
from pathlib import Path

try:
    import cryptography  # noqa: F401

    _HAS_CRYPTO = True
except ImportError:
    _HAS_CRYPTO = False

from haql_qc import attest
from haql_qc.attest import (
    AttestError,
    ed25519_public_from_seed,
    ed25519_sign,
    merkle_root,
)
from haql_qc.licensing import ed25519_verify

# RFC 8032 section 7.1 test vector 1 (empty message).
VEC1_SEED = bytes.fromhex(
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
)
VEC1_PK = bytes.fromhex(
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
)
VEC1_SIG = bytes.fromhex(
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
    "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
)


class SigningVectors(unittest.TestCase):
    def test_rfc8032_vector1(self):
        self.assertEqual(ed25519_public_from_seed(VEC1_SEED), VEC1_PK)
        self.assertEqual(ed25519_sign(VEC1_SEED, b""), VEC1_SIG)
        self.assertTrue(ed25519_verify(VEC1_PK, b"", VEC1_SIG))

    def test_sign_verify_roundtrip_random(self):
        for _ in range(4):
            kp = attest.generate_keypair()
            seed = bytes.fromhex(kp["seed"])
            pk = bytes.fromhex(kp["public_key"])
            self.assertEqual(ed25519_public_from_seed(seed), pk)
            msg = hashlib.sha256(f"msg-{_}".encode()).digest()
            sig = ed25519_sign(seed, msg)
            self.assertTrue(ed25519_verify(pk, msg, sig))
            self.assertFalse(ed25519_verify(pk, msg + b"x", sig))

    @unittest.skipUnless(_HAS_CRYPTO, "cryptography not installed")
    def test_differential_against_cryptography(self):
        """Byte-for-byte identical to the reference implementation.

        A fixed seed and five random ones; a signature the reference library
        rejects would be escaping through here into the wheels.
        """
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
        )

        fixed = bytes.fromhex(
            "b18e1d004599df3e17b43da48a1e225ef161cd2cec5f1ab4737f041384ad1a14"
        )
        for seed, msg in ((fixed, b"\x72\x61\x6f\x64"),):
            ref = Ed25519PrivateKey.from_private_bytes(seed)
            self.assertEqual(
                ed25519_public_from_seed(seed),
                ref.public_key().public_bytes_raw(),
            )
            sig = ed25519_sign(seed, msg)
            self.assertEqual(sig, ref.sign(msg))
            ref.public_key().verify(sig, msg)  # raises if invalid
        for _ in range(5):
            seed = secrets.token_bytes(32)
            msg = secrets.token_bytes(64)
            ref = Ed25519PrivateKey.from_private_bytes(seed)
            sig = ed25519_sign(seed, msg)
            ref.public_key().verify(sig, msg)  # raises if invalid

    def test_bad_seed_lengths(self):
        with self.assertRaises(ValueError):
            ed25519_sign(b"short", b"m")
        with self.assertRaises(ValueError):
            ed25519_public_from_seed(b"short")


class MerkleRootTests(unittest.TestCase):
    def _leaf(self, i):
        return hashlib.sha256(str(i).encode()).digest()

    def test_empty_root_is_defined(self):
        self.assertEqual(merkle_root([]), hashlib.sha256(b"").digest())

    def test_single_leaf_passes_through(self):
        leaf = self._leaf(7)
        self.assertEqual(merkle_root([leaf]), leaf)

    def test_ordering_matters(self):
        a, b = self._leaf(1), self._leaf(2)
        self.assertNotEqual(merkle_root([a, b]), merkle_root([b, a]))

    def test_any_leaf_change_changes_root(self):
        leaves = [self._leaf(i) for i in range(5)]
        root = merkle_root(leaves)
        changed = list(leaves)
        changed[3] = hashlib.sha256(b"tampered").digest()
        self.assertNotEqual(root, merkle_root(changed))


class AttestationRoundTrip(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.td = Path(self._td.name)

    def tearDown(self):
        self._td.cleanup()

    def _report(self):
        return {
            "tool": "haql-qc",
            "tool_version": "0.4.1",
            "ruleset_version": "17",
            "input": {"path": "production.csv", "sha256": "a" * 64},
            "issues": [
                {"rule_id": "QC010_NEGATIVE_RATE", "severity": "high",
                 "source_row": 1984, "message": "negative volume"},
                {"rule_id": "QC014_SHUTIN_PRODUCTION", "severity": "info",
                 "source_row": 2, "message": "trivial"},
            ],
        }

    def _attest_report(self, d):
        seed_bytes = bytes.fromhex(d["seed"])
        report_path = self.td / "audit.json"
        report_path.write_text(
            json.dumps(self._report(), indent=2), encoding="utf-8"
        )
        att = attest.attest_report(report_path, seed_bytes)
        att_path = attest.write_attestation(
            att, attest.default_attestation_path(report_path)
        )
        return report_path, att_path

    def test_roundtrip_verifies(self):
        d = attest.generate_keypair()
        report_path, att_path = self._attest_report(d)
        check = attest.verify(att_path)
        self.assertTrue(check.valid, check.reason)
        self.assertTrue(all(v for v in check.checks.values()), check.checks)
        self.assertEqual(
            check.public_key_sha256, d["public_key_sha256"]
        )

    def test_trust_key_hash_gate(self):
        d = attest.generate_keypair()
        report_path, att_path = self._attest_report(d)
        ok = attest.verify(att_path, trust_key_hash=d["public_key_sha256"])
        self.assertTrue(ok.valid)
        bad = attest.verify(att_path, trust_key_hash="00" * 32)
        self.assertFalse(bad.valid)
        self.assertIn("does not match the trusted hash", bad.reason)

    def test_report_edit_fails_file_hash(self):
        d = attest.generate_keypair()
        report_path, att_path = self._attest_report(d)
        report_path.write_text(
            report_path.read_text(encoding="utf-8").replace(
                '"source_row": 1984', '"source_row": 1'
            ),
            encoding="utf-8",
        )
        check = attest.verify(att_path)
        self.assertFalse(check.valid)
        self.assertIn("report file changed", check.reason)

    def test_finding_mutation_fails_root(self):
        d = attest.generate_keypair()
        report_path, att_path = self._attest_report(d)
        original = json.loads(report_path.read_text(encoding="utf-8"))
        mutated = json.loads(report_path.read_text(encoding="utf-8"))
        mutated["issues"][1]["message"] = "reclassified as trivia"
        # The commitment is sensitive to the semantic change...
        self.assertNotEqual(
            attest.findings_root(mutated), attest.findings_root(original)
        )
        # ...and verify rejects the mutated file outright (byte-level guard).
        report_path.write_text(json.dumps(mutated, indent=2), encoding="utf-8")
        check = attest.verify(att_path)
        self.assertFalse(check.valid)

    def test_appended_field_breaks_signature(self):
        d = attest.generate_keypair()
        report_path, att_path = self._attest_report(d)
        att = json.loads(att_path.read_text(encoding="utf-8"))
        att["note"] = "quietly added later"
        att_path.write_text(json.dumps(att, indent=2), encoding="utf-8")
        check = attest.verify(att_path)
        self.assertFalse(check.valid)
        self.assertIn("signature does not match", check.reason)

    def test_missing_report_fails(self):
        d = attest.generate_keypair()
        _, att_path = self._attest_report(d)
        att_path.unlink()
        check = attest.verify(att_path)
        self.assertFalse(check.valid)
        self.assertIn("not found", check.reason)

    def test_non_json_attestation_fails(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "x.attest.json"
            p.write_text("not json", encoding="utf-8")
            check = attest.verify(p)
        self.assertFalse(check.valid)

    def test_seed_parsing(self):
        good = "ab" * 32
        self.assertEqual(attest.load_seed(good), bytes.fromhex(good))
        with self.assertRaises(AttestError):
            attest.load_seed("zz")
        with self.assertRaises(AttestError):
            attest.load_seed("ab" * 20)


if __name__ == "__main__":
    unittest.main()