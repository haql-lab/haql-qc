"""License parsing, signature verification, and enforcement (HAQL2).

The point of these tests is that a tampered license must fail. Everything else
is in service of that: an expiry in the past, an unknown tier, a truncated
token, a flipped byte in the signature. A verifier that only passes on good
input is worthless, so each rejection path is pinned here.

Signatures are produced with the same RFC 8032 arithmetic the module verifies
with. That is deliberate self-consistency, not a proof of interoperability --
the RFC 8032 test vectors below are the external check.

HAQL2 adds the two things HAQL1 lacked: product scope (``prods``) and
per-device seat accounting (``hwids``/self-bind). Both are pinned here too,
because a token that verifies but opens the wrong product, or grants unlimited
seats, is exactly as broken as one with a forged expiry.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import tempfile
import unittest
import unittest.mock
from datetime import date
from pathlib import Path

# --------------------------------------------------------------------------
# A minimal signer, so tests can mint tokens without a private key dependency.
# Mirrors tools/haql_license.py: HAQL2.<b64url(json)>.<b64url(sig)>
# --------------------------------------------------------------------------
from haql_qc import licensing as _L
from haql_qc.licensing import (
    DEFAULT_LICENSE_PATHS,
    DEFAULT_PRODUCT,
    EMBEDDED_PUBLIC_KEY,
    PRODUCT_IDS,
    TIERS,
    License,
    _is_hex,
    check,
    check_revocations,
    clock_rollback_detected,
    ed25519_verify,
    get_device_id,
    parse_token,
    seat_resolution,
    verify_token,
)


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _encode_point(p) -> bytes:
    zi = pow(p[2], _L._Q - 2, _L._Q)
    x = p[0] * zi % _L._Q
    y = p[1] * zi % _L._Q
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _clamp(h: bytes) -> int:
    a = bytearray(h[:32])
    a[0] &= 248
    a[31] &= 127
    a[31] |= 64
    return int.from_bytes(bytes(a), "little")


def public_key(seed: bytes) -> bytes:
    return _encode_point(_L._pt_mul(_L._B, _clamp(hashlib.sha512(seed).digest())))


def sign(seed: bytes, message: bytes) -> bytes:
    h = hashlib.sha512(seed).digest()
    a = _clamp(h)
    prefix = h[32:]
    pub = public_key(seed)
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L._L
    rs = _encode_point(_L._pt_mul(_L._B, r))
    k = int.from_bytes(hashlib.sha512(rs + pub + message).digest(), "little") % _L._L
    s = (r + k * a) % _L._L
    return rs + s.to_bytes(32, "little")


SEED = bytes(range(32))
TEST_PUB = public_key(SEED)

# Fixed ids so seat/clock state is stable across runs of the same test class.
NONCE = "b" * 32
LIC_ID = "c" * 32
DEVICE = "d" * 16


def mint(payload: dict, seed: bytes = SEED) -> str:
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
    sig = sign(seed, raw)
    return f"HAQL2.{_b64url(raw)}.{_b64url(sig)}"


def good_payload(**over) -> dict:
    p = {
        "v": 2,
        "prods": ["qc"],
        "comp": "Test Operator Ltd",
        "tier": "team",
        "seats": 5,
        "exp": "2099-12-31",
        "iss": "haql",
        "nonce": NONCE,
        "lic_id": LIC_ID,
    }
    p.update(over)
    return p


class TestEd25519(unittest.TestCase):
    """RFC 8032 section 7.1 vectors. These are the external correctness check."""

    VECTORS = [
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555f"
            "b8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da08"
            "5ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
        (
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            "af82",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18"
            "ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        ),
    ]

    def test_rfc8032_vectors_verify(self):
        for sk, pk, msg, sig in self.VECTORS:
            with self.subTest(pk=pk[:16]):
                self.assertTrue(
                    ed25519_verify(
                        bytes.fromhex(pk), bytes.fromhex(msg), bytes.fromhex(sig)
                    ),
                    "must verify the published RFC 8032 vector",
                )

    def test_rfc8032_vectors_are_not_wrongly_accepted(self):
        sk, pk, msg, sig = self.VECTORS[0]
        key, message, signature = (
            bytes.fromhex(pk),
            bytes.fromhex(msg),
            bytes.fromhex(sig),
        )
        self.assertFalse(ed25519_verify(key, message + b"x", signature))
        flipped = bytearray(signature)
        flipped[0] ^= 0x01
        self.assertFalse(ed25519_verify(key, message, bytes(flipped)))
        self.assertFalse(ed25519_verify(bytes(32), message, signature))
        self.assertFalse(ed25519_verify(key, message, signature[:-1]))
        self.assertFalse(ed25519_verify(key, message, bytes(64)))

    def test_derived_key_is_stable(self):
        """The test signer must agree with itself, or the fixtures are noise."""
        self.assertEqual(public_key(SEED), public_key(SEED))
        self.assertNotEqual(public_key(SEED), public_key(bytes(32)))


class TestValidLicense(unittest.TestCase):
    def test_a_well_formed_signed_license_verifies(self):
        r = verify_token(mint(good_payload()), public_key=TEST_PUB)
        self.assertTrue(r.valid, r.reason)
        self.assertEqual(r.license.company, "Test Operator Ltd")
        self.assertEqual(r.license.tier, "team")
        self.assertEqual(r.license.seats, 5)
        self.assertEqual(r.license.nonce, NONCE)
        self.assertEqual(r.license.lic_id, LIC_ID)
        self.assertEqual(r.license.products, ("qc",))
        self.assertEqual(r.license.version, 2)

    def test_default_product_scope_is_checked(self):
        r = verify_token(mint(good_payload()), public_key=TEST_PUB, product="qc")
        self.assertTrue(r.valid, r.reason)

    def test_seats_of_zero_means_unlimited(self):
        r = verify_token(
            mint(good_payload(tier="enterprise", seats=0)), public_key=TEST_PUB
        )
        self.assertTrue(r.valid, r.reason)
        self.assertTrue(r.license.unlimited_seats)
        self.assertFalse(r.license.node_locked)

    def test_exact_bytes_are_signed_and_nul_padding_is_rejected(self):
        """The signed message is the exact payload bytes; nothing is stripped."""
        raw_json = json.dumps(good_payload(), separators=(",", ":")).encode()
        raw_padded = raw_json + b"\x00" * (256 - len(raw_json))

        padded_token = (
            f"HAQL2.{_b64url(raw_padded)}.{_b64url(sign(SEED, raw_padded))}"
        )
        r = verify_token(padded_token, public_key=TEST_PUB)
        self.assertFalse(r.valid, "NUL-padded payload must not parse as valid")

        old_style = f"HAQL2.{_b64url(raw_padded)}.{_b64url(sign(SEED, raw_json))}"
        r = verify_token(old_style, public_key=TEST_PUB)
        self.assertFalse(
            r.valid, "signature over stripped JSON must not accept padding"
        )

    def test_days_remaining_and_expiry(self):
        r = verify_token(mint(good_payload(exp="2099-01-01")), public_key=TEST_PUB)
        self.assertTrue(r.valid)
        days = r.license.days_remaining(today=date(2098, 12, 31))
        self.assertEqual(days, 1)
        self.assertFalse(r.license.is_expired(today=date(2098, 12, 31)))
        self.assertTrue(r.license.is_expired(today=date(2099, 1, 2)))

    def test_summary_is_json_serialisable(self):
        r = verify_token(mint(good_payload()), public_key=TEST_PUB)
        blob = json.dumps(r.summary())
        self.assertIn("Test Operator Ltd", blob)
        self.assertIn("valid", blob)


class TestTampering(unittest.TestCase):
    """The core property. Each of these edits the customer could make."""

    def test_extending_the_expiry_breaks_the_signature(self):
        token = mint(good_payload(exp="2027-06-30"))
        payload, _, sig = parse_token(token)
        payload["exp"] = "2099-12-31"
        raw = json.dumps(payload, sort_keys=True).encode()
        forged = f"HAQL2.{_b64url(raw)}.{_b64url(sig)}"
        r = verify_token(forged, public_key=TEST_PUB)
        self.assertNotEqual(forged, token, "the forgery must actually differ")
        self.assertFalse(r.valid, "extending the expiry must invalidate the signature")
        self.assertIn("signature", r.reason)

    def test_upgrading_the_tier_breaks_the_signature(self):
        token = mint(good_payload(tier="desktop"))
        payload, _, sig = parse_token(token)
        payload["tier"] = "enterprise"
        payload["seats"] = 999
        raw = json.dumps(payload, sort_keys=True).encode()
        forged = f"HAQL2.{_b64url(raw)}.{_b64url(sig)}"
        r = verify_token(forged, public_key=TEST_PUB)
        self.assertFalse(r.valid, "a customer must not be able to self-upgrade")

    def test_a_different_key_cannot_mint_a_valid_license(self):
        token = mint(good_payload(), seed=bytes(reversed(SEED)))
        r = verify_token(token, public_key=TEST_PUB)
        self.assertFalse(r.valid)
        self.assertIn("signature", r.reason)

    def test_truncated_signature_is_rejected(self):
        token = mint(good_payload())
        prefix, payload, sig = token.split(".")
        r = verify_token(f"{prefix}.{payload}.{sig[:40]}", public_key=TEST_PUB)
        self.assertFalse(r.valid)

    def test_swapped_payload_is_rejected(self):
        a = mint(good_payload(comp="Alpha")).split(".")
        b = mint(good_payload(comp="Bravo")).split(".")
        spliced = f"{a[0]}.{b[1]}.{a[2]}"
        r = verify_token(spliced, public_key=TEST_PUB)
        self.assertFalse(r.valid)


class TestProductScope(unittest.TestCase):
    """A HAQL2 token opens the products it names, and nothing else."""

    def test_token_for_one_product_does_not_open_another(self):
        token = mint(good_payload(prods=["qc"]))
        self.assertTrue(verify_token(token, product="qc", public_key=TEST_PUB).valid)
        for other in ("closeout", "45q", "rs", "c"):
            with self.subTest(product=other):
                r = verify_token(token, product=other, public_key=TEST_PUB)
                self.assertFalse(r.valid)
                self.assertIn("does not cover", r.reason)

    def test_multi_product_token_opens_every_licensed_product(self):
        token = mint(good_payload(prods=["qc", "c", "45q"]))
        for prod in ("qc", "c", "45q"):
            with self.subTest(product=prod):
                r = verify_token(token, product=prod, public_key=TEST_PUB)
                self.assertTrue(r.valid, r.reason)
        self.assertFalse(
            verify_token(token, product="rs", public_key=TEST_PUB).valid
        )

    def test_cli_default_product_is_a_known_id(self):
        self.assertIn(DEFAULT_PRODUCT, PRODUCT_IDS)

    def test_unknown_product_in_token_is_rejected_even_when_signed(self):
        """A token naming a product this build does not know is refused.

        Silently accepting it would mean a token opens something whose gate
        nobody has shipped, a licence nobody could have paid for.
        """
        r = verify_token(
            mint(good_payload(prods=["mystery"])), public_key=TEST_PUB
        )
        self.assertFalse(r.valid)
        self.assertIn("unknown product", r.reason)

    def test_empty_and_non_string_products_are_rejected(self):
        for prods in ([], ["qc", 3], [""]):
            with self.subTest(prods=prods):
                r = verify_token(mint(good_payload(prods=prods)), public_key=TEST_PUB)
                self.assertFalse(r.valid)


class TestNodeLock(unittest.TestCase):
    """hwids bind a token to specific devices, enforced anywhere."""

    def test_locked_token_verifies_for_a_bound_device(self):
        token = mint(good_payload(hwids=[DEVICE]))
        r = verify_token(token, public_key=TEST_PUB, device_id=DEVICE)
        self.assertTrue(r.valid, r.reason)
        self.assertTrue(r.license.node_locked)

    def test_locked_token_is_denied_to_an_unbound_device(self):
        token = mint(good_payload(hwids=[DEVICE]))
        other = "e" * 16
        r = verify_token(token, public_key=TEST_PUB, device_id=other)
        self.assertFalse(r.valid)
        self.assertIn("node-locked", r.reason)

    def test_locked_token_is_denied_when_no_device_is_supplied_at_all(self):
        """No implicit pass: a device-less call must not unlock node-lock."""
        r = verify_token(mint(good_payload(hwids=[DEVICE])), public_key=TEST_PUB)
        self.assertFalse(r.valid)

    def test_hwids_must_be_sixteen_hex_chars(self):
        for bad in (["z" * 16], ["d" * 8], ["d" * 17]):
            with self.subTest(bad=bad):
                r = verify_token(mint(good_payload(hwids=bad)), public_key=TEST_PUB)
                self.assertFalse(r.valid)
                self.assertIn("hwids", r.reason.lower())

    def test_uppercase_hwids_are_normalised_to_lowercase(self):
        """Hex is case-insensitive, so an uppercase lock must bind a lowercase
        device id and a lowercased token must still verify for that device."""
        upper = "ABCDEF0123456789"
        r = verify_token(
            mint(good_payload(hwids=[upper])),
            public_key=TEST_PUB,
            device_id=upper.lower(),
        )
        self.assertTrue(r.valid, r.reason)
        self.assertEqual(r.license.hwids, (upper.lower(),))

    def test_hwids_count_cannot_exceed_licensed_seats(self):
        seats = 2
        r = verify_token(
            mint(good_payload(seats=seats, hwids=["11" * 8, "22" * 8, "33" * 8])),
            public_key=TEST_PUB,
        )
        self.assertFalse(r.valid)
        self.assertIn("seat", r.reason.lower())

    def test_desktop_license_takes_exactly_one_device(self):
        r = verify_token(
            mint(good_payload(tier="desktop", seats=1, hwids=["11" * 8, "22" * 8])),
            public_key=TEST_PUB,
        )
        self.assertFalse(r.valid)


class TestVersionAndPrefix(unittest.TestCase):
    def test_v1_payload_is_refused_with_a_pointer_to_haql2(self):
        payload = good_payload(v=1)
        r = verify_token(mint(payload), public_key=TEST_PUB)
        self.assertFalse(r.valid)
        self.assertIn("unsupported license version", r.reason)
        self.assertIn("2", r.reason)

    def test_haql1_prefix_is_refused_at_parse_time(self):
        r = verify_token("HAQL1.abc.def", public_key=TEST_PUB)
        self.assertFalse(r.valid)
        self.assertIn("HAQL1", r.reason)
        self.assertIn("no longer accepted", r.reason)

    def test_zone_valve_missing_new_required_fields(self):
        """grows the required-field set; each omission must be caught."""
        for drop in ("v", "prods", "lic_id"):
            with self.subTest(field=drop):
                payload = good_payload()
                del payload[drop]
                r = verify_token(mint(payload), public_key=TEST_PUB)
                self.assertFalse(r.valid)
                self.assertIn(drop, r.reason)

    def test_nonce_and_lic_id_must_be_thirty_two_hex_chars(self):
        for field in ("nonce", "lic_id"):
            for bad in ("short", "z" * 32, "x" * 33):
                with self.subTest(field=field, value=bad):
                    r = verify_token(
                        mint(good_payload(**{field: bad})), public_key=TEST_PUB
                    )
                    self.assertFalse(r.valid)


class TestSeatRules(unittest.TestCase):
    """Field-level seat validation, each signed but each invalid."""

    def test_desktop_requires_exactly_one_seat(self):
        for seats in (0, 2, 10):
            with self.subTest(seats=seats):
                r = verify_token(
                    mint(good_payload(tier="desktop", seats=seats)),
                    public_key=TEST_PUB,
                )
                self.assertFalse(r.valid)

    def test_team_seats_are_between_two_and_ten(self):
        for seats in (-1, 0, 1, 11, 99):
            with self.subTest(seats=seats):
                r = verify_token(
                    mint(good_payload(tier="team", seats=seats)), public_key=TEST_PUB
                )
                self.assertFalse(r.valid)

    def test_enterprise_allows_unlimited_and_positive(self):
        for seats in (0, 5, 1000):
            with self.subTest(seats=seats):
                r = verify_token(
                    mint(good_payload(tier="enterprise", seats=seats)),
                    public_key=TEST_PUB,
                )
                self.assertTrue(r.valid, r.reason)

    def test_negative_enterprise_seats_are_rejected(self):
        r = verify_token(
            mint(good_payload(tier="enterprise", seats=-1)), public_key=TEST_PUB
        )
        self.assertFalse(r.valid)


class TestSeatResolution(unittest.TestCase):
    """The pure seat decision, exercised without touching disk state."""

    def _lic(self, lic_id=LIC_ID, seats=3, hwids=()):
        return License(
            company="X",
            tier="team" if not hwids else "team",
            seats=seats,
            expires="2099-01-01",
            issuer="haql",
            nonce=NONCE,
            lic_id=lic_id,
            hwids=tuple(hwids),
        )

    def test_node_locked_grant_and_deny(self):
        lic = self._lic(hwids=[DEVICE])
        allowed, _ = seat_resolution(lic, DEVICE, {})
        self.assertTrue(allowed)
        allowed, why = seat_resolution(lic, "e" * 16, {})
        self.assertFalse(allowed)
        self.assertIn("not a licensed seat", why)

    def test_unlimited_always_allows(self):
        lic = self._lic(seats=0)
        allowed, why = seat_resolution(lic, DEVICE, {})
        self.assertTrue(allowed)
        self.assertIn("unlimited", why)

    def test_an_already_bound_device_is_allowed(self):
        bindings = {LIC_ID: {DEVICE: "2026-01-01"}}
        allowed, why = seat_resolution(self._lic(), DEVICE, bindings)
        self.assertTrue(allowed)
        self.assertIn("already bound", why)

    def test_a_full_license_denies_a_new_device(self):
        bindings = {
            LIC_ID: {
                "11" * 8: "2026-01-01",
                "22" * 8: "2026-01-01",
                "33" * 8: "2026-01-01",
            }
        }
        allowed, why = seat_resolution(self._lic(seats=3), DEVICE, bindings)
        self.assertFalse(allowed)
        self.assertIn("consumed", why)

    def test_an_available_seat_is_granted(self):
        bindings = {LIC_ID: {"11" * 8: "2026-01-01"}}
        allowed, why = seat_resolution(self._lic(seats=3), DEVICE, bindings)
        self.assertTrue(allowed)
        self.assertIn("2 of 3", why)


class TestClockRollback(unittest.TestCase):
    """A wall clock set back past what this host already saw must not re-grant."""

    def _lic(self, lic_id=LIC_ID):
        return License(
            company="X",
            tier="team",
            seats=3,
            expires="2030-01-01",
            issuer="haql",
            nonce=NONCE,
            lic_id=lic_id,
        )

    def test_no_seen_state_means_no_false_positive(self):
        with unittest.mock.patch(
            "haql_qc.licensing.load_license_state", return_value={}
        ):
            self.assertFalse(
                clock_rollback_detected(self._lic(), today=date(2026, 5, 1))
            )

    def test_clock_sets_back_beyond_grace_are_detected(self):
        state = {"max_exp": {LIC_ID: "2030-01-01"}}
        self.assertTrue(
            clock_rollback_detected(
                self._lic(), today=date(2026, 1, 1), state=state
            )
        )

    def test_a_small_setback_within_grace_is_allowed(self):
        state = {"max_exp": {LIC_ID: "2026-05-10"}}
        self.assertFalse(
            clock_rollback_detected(self._lic(), today=date(2026, 5, 5), state=state)
        )

    def test_clock_just_before_grace_boundary_is_allowed(self):
        state = {"max_exp": {LIC_ID: "2026-05-08"}}
        self.assertFalse(
            clock_rollback_detected(self._lic(), today=date(2026, 5, 1), state=state)
        )
        state = {"max_exp": {LIC_ID: "2026-05-09"}}
        self.assertTrue(
            clock_rollback_detected(self._lic(), today=date(2026, 5, 1), state=state)
        )


class TestDeviceId(unittest.TestCase):
    def test_device_id_is_thirty_two_hex_lowercase(self):
        self.assertTrue(_is_hex(get_device_id(), 32))

    def test_env_override_is_honoured(self):
        os.environ["HAQL_DEVICE_ID"] = "f" * 32
        try:
            self.assertEqual(get_device_id(), "f" * 32)
        finally:
            os.environ.pop("HAQL_DEVICE_ID", None)


class TestMalformed(unittest.TestCase):
    def test_empty_string(self):
        r = verify_token("", public_key=TEST_PUB)
        self.assertFalse(r.valid)

    def test_wrong_prefix(self):
        r = verify_token("XYZ1.abc.def", public_key=TEST_PUB)
        self.assertFalse(r.valid)
        self.assertIn("expected HAQL2", r.reason)

    def test_too_few_segments(self):
        r = verify_token("HAQL2.onlypayload", public_key=TEST_PUB)
        self.assertFalse(r.valid)

    def test_non_base64_segments(self):
        r = verify_token("HAQL2.!!!not-base64!!!.@@@", public_key=TEST_PUB)
        self.assertFalse(r.valid)

    def test_payload_is_not_json(self):
        r = verify_token(
            f"HAQL2.{_b64url(b'not json')}.{_b64url(bytes(64))}", public_key=TEST_PUB
        )
        self.assertFalse(r.valid)
        self.assertIn("JSON", r.reason)

    def test_payload_is_a_json_array_not_an_object(self):
        r = verify_token(
            f"HAQL2.{_b64url(b'[1,2,3]')}.{_b64url(bytes(64))}", public_key=TEST_PUB
        )
        self.assertFalse(r.valid)

    def test_missing_required_field(self):
        payload = good_payload()
        del payload["comp"]
        r = verify_token(mint(payload), public_key=TEST_PUB)
        self.assertFalse(r.valid)
        self.assertIn("comp", r.reason)

    def test_unparseable_expiry(self):
        r = verify_token(mint(good_payload(exp="31/12/2099")), public_key=TEST_PUB)
        self.assertFalse(r.valid)
        self.assertIn("expiry", r.reason.lower())

    def test_non_integer_seats(self):
        r = verify_token(mint(good_payload(seats="five")), public_key=TEST_PUB)
        self.assertFalse(r.valid)

    def test_unknown_tier_is_rejected_even_when_signed(self):
        r = verify_token(mint(good_payload(tier="platinum")), public_key=TEST_PUB)
        self.assertFalse(r.valid)
        self.assertIn("unknown tier", r.reason)


class TestExpiry(unittest.TestCase):
    def test_expired_license_is_invalid_but_still_reported(self):
        r = verify_token(
            mint(good_payload(exp="2020-01-01")),
            public_key=TEST_PUB,
            today=date(2026, 1, 1),
        )
        self.assertFalse(r.valid)
        self.assertIn("expired", r.reason)
        self.assertIsNotNone(r.license, "an expired license should still be readable")
        self.assertEqual(r.license.company, "Test Operator Ltd")

    def test_expiry_is_checked_against_the_supplied_date(self):
        token = mint(good_payload(exp="2030-06-01"))
        self.assertTrue(
            verify_token(token, public_key=TEST_PUB, today=date(2029, 1, 1)).valid
        )
        self.assertFalse(
            verify_token(token, public_key=TEST_PUB, today=date(2031, 1, 1)).valid
        )

    def test_a_license_expiring_today_is_still_valid(self):
        r = verify_token(
            mint(good_payload(exp="2030-06-01")),
            public_key=TEST_PUB,
            today=date(2030, 6, 1),
        )
        self.assertTrue(r.valid, "expiry is end-of-day, not start-of-day")


class TestDiscovery(unittest.TestCase):
    """Where the license comes from matters, and is recorded."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self._saved = {
            k: os.environ.get(k)
            for k in ("HAQL_LICENSE", "HAQL_LICENSE_FILE", "HAQL_DEVICE_ID")
        }
        os.environ["HAQL_DEVICE_ID"] = DEVICE

    def tearDown(self):
        for k, v in self._saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def _mint(self) -> str:
        """A token with per-test ids, so seat/clock state never leaks between
        tests: `check()` records expiry under `lic_id` in the real state file,
        and a later test sharing that id would be read as a clock rollback."""
        import secrets

        return mint(
            good_payload(
                nonce=secrets.token_hex(16), lic_id=secrets.token_hex(16)
            )
        )

    def test_explicit_path_wins(self):
        p = self.tmp / "lic.key"
        p.write_text(self._mint(), encoding="utf-8")
        r = check(p, public_key=TEST_PUB)
        self.assertTrue(r.valid, r.reason)
        self.assertEqual(r.source, str(p))

    def test_missing_explicit_path_is_a_reason_not_a_crash(self):
        r = check(self.tmp / "nope.key", public_key=TEST_PUB)
        self.assertFalse(r.valid)
        self.assertIn("not found", r.reason)

    def test_env_var_carries_the_token_itself(self):
        os.environ["HAQL_LICENSE"] = self._mint()
        r = check(public_key=TEST_PUB)
        self.assertTrue(r.valid, r.reason)
        self.assertIn("HAQL_LICENSE", r.source)

    def test_env_var_file_path(self):
        p = self.tmp / "lic.key"
        p.write_text(self._mint(), encoding="utf-8")
        os.environ["HAQL_LICENSE_FILE"] = str(p)
        r = check(public_key=TEST_PUB)
        self.assertTrue(r.valid, r.reason)
        self.assertEqual(r.source, str(p))

    def test_env_var_file_path_missing_file_is_reported(self):
        os.environ["HAQL_LICENSE_FILE"] = str(self.tmp / "absent")
        r = check(public_key=TEST_PUB)
        self.assertFalse(r.valid)
        self.assertIn("missing file", r.reason)

    def test_no_license_anywhere_is_a_result_not_a_crash(self):
        os.environ.pop("HAQL_LICENSE", None)
        os.environ.pop("HAQL_LICENSE_FILE", None)
        r = check(public_key=TEST_PUB)
        self.assertIsInstance(r.valid, bool)
        if not r.valid:
            self.assertTrue(r.reason, "a failed check must explain itself")

    def test_a_haql1_file_at_an_explicit_path_is_refused(self):
        p = self.tmp / "old.key"
        p.write_text("HAQL1.abc.def", encoding="utf-8")
        r = check(p, public_key=TEST_PUB)
        self.assertFalse(r.valid)
        self.assertIn("HAQL1", r.reason)
        self.assertIn(str(p), r.reason, "a rejected file must name itself")

    def test_the_default_search_path_does_not_claim_a_shared_dot_directory(self):
        searched = [str(p) for p in DEFAULT_LICENSE_PATHS]
        self.assertNotIn(str(Path.home() / ".haql"), searched)
        for p in DEFAULT_LICENSE_PATHS:
            self.assertTrue(str(p).startswith(str(Path.home())))


class TestRevocation(unittest.TestCase):
    """Revocation needs the registry, so it is a separate explicit call."""

    def _lic(self, nonce="nonce-a"):
        return License(
            "X", "team", 1, "2099-01-01", "haql", nonce, lic_id=LIC_ID
        )

    def test_nonce_on_the_list_is_detected(self):
        self.assertTrue(check_revocations(self._lic(), {"nonce-a"}))

    def test_nonce_absent_from_the_list_is_clean(self):
        self.assertFalse(check_revocations(self._lic(), {"nonce-b"}))

    def test_empty_nonce_is_never_revoked(self):
        lic = self._lic(nonce="")
        self.assertFalse(
            check_revocations(lic, {"", "anything"}),
            "no nonce means no claim to revoke",
        )


class TestEmbeddedKey(unittest.TestCase):
    def test_embedded_key_is_32_bytes(self):
        self.assertEqual(len(EMBEDDED_PUBLIC_KEY), 32)

    def test_embedded_key_is_a_valid_curve_point(self):
        _L._decode_point(EMBEDDED_PUBLIC_KEY)

    def test_known_tiers_are_documented(self):
        self.assertEqual(TIERS, ("desktop", "team", "enterprise"))

    def test_known_products_are_documented(self):
        self.assertEqual(PRODUCT_IDS, ("qc", "closeout", "45q", "rs", "c"))


if __name__ == "__main__":
    unittest.main(verbosity=2)