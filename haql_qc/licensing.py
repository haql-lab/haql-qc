"""Signed, product-scoped license verification for commercial builds.

A ``HAQL2`` license is three base64url segments::

    HAQL2.<payload>.<signature>

The payload is compact JSON naming the version, the products it covers, the
customer, tier, seat count, expiry, and a stable license id. The signature is
Ed25519 over the exact payload bytes, checked against the public key compiled
into this package.

Why the signature matters: without it, a license is just a string the customer
edits. With it, editing the expiry or adding a product produces a token that
fails to verify, and the failure is specific enough to act on.

HAQL1 tokens (universal, no product scope) are no longer accepted. A v1 token
is refused at parse time with a pointer to the HAQL2 format.

Product scope
-------------
A token grants access to the product ids in ``prods`` and to nothing else.
haql-qc checks its own id, haql-closeout checks ``closeout``, haql-45q checks
``45q``, and the compiled gate checks ``c``. A token minted for one product
does not open another. Future products (``rs``) need only a new entry in
``PRODUCTS``.

Seats
-----
``desktop``: one seat on one device.
``team``: two to ten seats (``seats``), each a distinct device.
``enterprise``: unlimited seats (``seats`` 0) or a licensed positive count.

Node-locked tokens (non-empty ``hwids``) are bound to exactly those device
ids and are enforced regardless of machine. Unbound tokens self-bind on first
use: the first device that validates the token consumes a seat, recorded in
``~/.config/haql/seat-bindings.json``, up to the licensed count. Seat
accounting is offline; the issuer's registry is the source of truth and a
caller that holds it can also check ``check_revocations``.

What an offline check cannot do
-------------------------------
Revocation is not knowable here. The issuer keeps a registry and can mark a
nonce revoked, but nothing in the token itself records that fact, so a
revoked license verifies correctly until it expires. Revocation therefore
requires online validation against the issuer, and this module does not
pretend otherwise. ``check_revocations`` is provided for callers that do have
a registry available.

Nothing here is secret. The public key ships in the wheel, which is what makes
verification possible without a network call. Enforcement strength comes from
signatures, not from hiding the verifier; obfuscation belongs in the compiled
gate, not here.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import tempfile
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any

LICENSE_PREFIX = "HAQL2"
LICENSE_VERSION = 2

# The ed25519 public key that verifies issued licenses.
#
# This is the public half of the single canonical issuer keypair, shared by
# every haql product and held at ~/.haql-license/ (seller side: private.key +
# registry.json). The private half never enters the repository, the wheel, or
# this process. Every license token carries a nonce; see tools/haql_license.py
# to issue one.
#
# KEY ROTATION: replacing this value invalidates every license already issued
# under the previous key, so rotate deliberately and keep the old public key
# available for re-verification of historical audit reports.
EMBEDDED_PUBLIC_KEY = bytes.fromhex(
    "080f5a7d8d915a7c44d047bc97244deded5f6a8af277ec313652da217350c063"
)

TIERS = ("desktop", "team", "enterprise")

# Product ids a HAQL2 token may scope to. Keys are short ids used inside the
# token and by each product's gate; values are the human/product names.
PRODUCTS = {
    "qc": "haql-qc",
    "closeout": "haql-closeout",
    "45q": "haql-45q",
    "rs": "haql-rs",
    "c": "haql-c",
}
PRODUCT_IDS = tuple(PRODUCTS)
DEFAULT_PRODUCT = "qc"

# Seats are capped per tier. desktop is exactly one seat; team is two to ten.
# enterprise has no cap (0 means unlimited).
MAX_SEATS = {"desktop": 1, "team": 10}

# A token is a paste-able string. Anything bigger is not a license.
MAX_TOKEN_BYTES = 8192

# HWID / device-id shape: 16 lowercase hex chars (FNV-1a 64, as the C++ gate).
HWID_HEX_LEN = 16
# nonce / lic_id: 16 random bytes as 32 lowercase hex chars.
ID_HEX_LEN = 32

# Clock rollback grace: a wall clock set back more than this many days behind
# the longest licence expiry this host has already seen is treated as tampering.
CLOCK_GRACE_DAYS = 7

LICENSE_ENV_VAR = "HAQL_LICENSE"
LICENSE_PATH_ENV_VAR = "HAQL_LICENSE_FILE"

# Deliberately NOT ~/.haql/. That directory is not ours to claim: on developer
# machines it holds the `mem` encrypted-memory store (config.json, memory.json,
# runs.jsonl), and in the field it may well hold something else entirely. A tool
# that drops files into a shared dot-directory will eventually collide with
# another tool that owns the same name, and the symptom will look like a corrupt
# license rather than a namespace clash.
HAQL_CONFIG_DIR = Path.home() / ".config" / "haql"
DEFAULT_LICENSE_PATHS = (
    HAQL_CONFIG_DIR / "license.key",
    Path.home() / ".haql-license" / "license.key",
)
DEVICE_CONFIG_PATH = HAQL_CONFIG_DIR / "device.json"
SEAT_BINDINGS_PATH = HAQL_CONFIG_DIR / "seat-bindings.json"
LICENSE_STATE_PATH = HAQL_CONFIG_DIR / "license-state.json"

# sha256 of this file's bytes, pinned after the module is finalised so a local
# edit to the verifier (raising seats, skipping checks, weakening parsing) is
# detected. Set to "" while the module is under development. Override the check
# for a deployment with HAQL_VERIFY_SELF=0.
SELF_SHA256 = "b95088a063fdc8d86c159843435bb222c00dfefbc15c7507bf6100641b049add"

_HWID_FNV_OFFSET = 1469598103934665603
_HWID_FNV_PRIME = 1099511628211
_MODULE_TAMPERED = False


def get_hwid() -> str:
    """Stable machine ID, byte-for-byte the same FNV-1a 64 algorithm as the
    C++ gate (over /etc/machine-id, hostname fallback)."""
    src = ""
    for candidate in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        try:
            data = Path(candidate).read_text().strip()
            if data:
                src = data
                break
        except OSError:
            continue
    if not src:
        src = os.environ.get("HOSTNAME", "unknown")
    h = _HWID_FNV_OFFSET
    for b in src.encode():
        h ^= b
        h = (h * _HWID_FNV_PRIME) & ((1 << 64) - 1)
    return "%016x" % h


def get_device_id() -> str:
    """Per-device identity for seat binding, generated on first use.

    The id is a hash of the machine HWID plus a per-install random salt,
    persisted at ``~/.config/haql/device.json`` so it is stable across runs of
    every haql product on this machine. Deleting that file re-registers the
    device under a fresh id.
    """
    override = (os.environ.get("HAQL_DEVICE_ID") or "").strip().lower()
    if _is_hex(override, 32):
        return override
    try:
        raw = json.loads(DEVICE_CONFIG_PATH.read_text(encoding="utf-8"))
        device_id = str(raw.get("device_id", ""))
        if len(device_id) == 32 and all(c in "0123456789abcdef" for c in device_id):
            return device_id
    except (OSError, json.JSONDecodeError):
        pass
    salt = secrets.token_hex(16)
    device_id = hashlib.sha256((get_hwid() + ":" + salt).encode()).hexdigest()[:32]
    try:
        DEVICE_CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
        DEVICE_CONFIG_PATH.write_text(
            json.dumps(
                {"device_id": device_id, "hwid": get_hwid(), "salt": salt},
                sort_keys=True,
            )
            + "\n",
            encoding="utf-8",
        )
    except OSError:
        pass
    return device_id


class LicenseError(Exception):
    """A license could not be read or parsed at all."""


# --------------------------------------------------------------------------
# Ed25519 verification (RFC 8032), implemented here so the package keeps its
# zero-runtime-dependency guarantee. Roughly 200 lines of field arithmetic is
# a better trade than taking a crypto dependency for one signature check.
# --------------------------------------------------------------------------

_Q = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _Q - 2, _Q) % _Q
_SQRT_M1 = pow(2, (_Q - 1) // 4, _Q)


def _inv(x: int) -> int:
    return pow(x, _Q - 2, _Q)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * _inv(_D * y * y + 1)
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = (x * _SQRT_M1) % _Q
    if x % 2 != 0:
        x = _Q - x
    return x


_BY = 4 * _inv(5)
_BX = _xrecover(_BY)
_B = [_BX % _Q, _BY % _Q, 1, (_BX * _BY) % _Q]


def _pt_add(p: list[int], q: list[int]) -> list[int]:
    a = (p[1] - p[0]) * (q[1] - q[0]) % _Q
    b = (p[1] + p[0]) * (q[1] + q[0]) % _Q
    c = 2 * p[3] * q[3] * _D % _Q
    dd = 2 * p[2] * q[2] % _Q
    e, f, g, h = b - a, dd - c, dd + c, b + a
    return [e * f % _Q, g * h % _Q, f * g % _Q, e * h % _Q]


def _pt_mul(p: list[int], e: int) -> list[int]:
    r = [0, 1, 1, 0]
    while e > 0:
        if e & 1:
            r = _pt_add(r, p)
        p = _pt_add(p, p)
        e >>= 1
    return r


def _pt_equal(p: list[int], q: list[int]) -> bool:
    """Projective equality: the same point under any valid scaling."""
    if p[0] * q[2] % _Q != q[0] * p[2] % _Q:
        return False
    return p[1] * q[2] % _Q == q[1] * p[2] % _Q


def _decode_point(raw: bytes) -> list[int]:
    y = int.from_bytes(raw, "little") & ((1 << 255) - 1)
    if y >= _Q:
        raise ValueError("non-canonical y coordinate")
    x = _xrecover(y)
    if x & 1 != (raw[31] >> 7):
        x = _Q - x
    point = [x, y, 1, x * y % _Q]
    if (
        -point[0] * point[0]
        + point[1] * point[1]
        - point[2] * point[2]
        - _D * point[3] * point[3]
    ) % _Q != 0:
        raise ValueError("point is not on the curve")
    return point


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """True only when signature is a valid Ed25519 signature over message.

    Fails closed on every malformed input rather than raising, because this
    is called on attacker-supplied bytes.
    """
    if len(public_key) != 32 or len(signature) != 64:
        return False
    try:
        a = _decode_point(public_key)
        r = _decode_point(signature[:32])
    except ValueError:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    digest = hashlib.sha512(signature[:32] + public_key + message).digest()
    k = int.from_bytes(digest, "little") % _L
    return _pt_equal(_pt_mul(_B, s), _pt_add(r, _pt_mul(a, k)))


# --------------------------------------------------------------------------
# Device / seat / clock state
# --------------------------------------------------------------------------


def _is_hex(text: str, length: int) -> bool:
    return len(text) == length and all(c in "0123456789abcdef" for c in text)


def _load_json(path: Path) -> dict[str, Any]:
    try:
        blob = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return blob if isinstance(blob, dict) else {}


def _atomic_write(path: Path, blob: dict[str, Any]) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix="." + path.name + "-")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(blob, indent=2, sort_keys=True) + "\n")
        os.replace(tmp, path)
    except OSError:
        pass


def load_seat_bindings() -> dict[str, dict[str, str]]:
    """Return {lic_id: {device_id: iso-date}} seat bindings for unbound tokens."""
    raw = _load_json(SEAT_BINDINGS_PATH)
    return raw.get("seat_bindings", {}) if isinstance(raw, dict) else {}


def bind_seat(lic: "License", device_id: str, today: date | None = None) -> bool:
    """Record that ``device_id`` consumes one seat of ``lic``. Best effort."""
    bindings = load_seat_bindings()
    device_day = (today or date.today()).isoformat()
    bindings.setdefault(lic.lic_id, {}).setdefault(device_id, device_day)
    _atomic_write(SEAT_BINDINGS_PATH, {"seat_bindings": bindings})
    return bindings[lic.lic_id][device_id] == device_day


def seat_resolution(
    lic: "License", device_id: str, bindings: dict[str, dict[str, str]]
) -> tuple[bool, str]:
    """Pure seat decision for ``lic`` on ``device_id``.

    Node-locked licenses are granted only to listed devices. Unbound licenses
    self-bind: desktop consumes its single seat, team consumes one seat per
    device up to ``seats``, enterprise is never seat-limited.
    """
    if lic.hwids:
        if device_id in lic.hwids:
            return True, "device is node-locked in this license"
        bound = ", ".join(lic.hwids)
        return False, f"device is not a licensed seat (license locked to {bound})"
    if lic.unlimited_seats:
        return True, "unlimited seats"
    seats_for_lic = bindings.get(lic.lic_id, {})
    if device_id in seats_for_lic:
        return True, "seat already bound to this device"
    if len(seats_for_lic) >= lic.seats:
        on = ", ".join(sorted(seats_for_lic))
        return False, f"all {lic.seats} seat(s) consumed (bound: {on})"
    return True, f"seat available ({len(seats_for_lic) + 1} of {lic.seats})"


def clock_rollback_detected(
    lic: "License", today: date | None = None, state: dict[str, Any] | None = None
) -> bool:
    """True when this host already saw a licence on ``lic`` until a later date
    than today's wall clock allows (minus grace)."""
    max_exp = (state or load_license_state()).get("max_exp", {})
    recorded = max_exp.get(lic.lic_id)
    if not recorded:
        return False
    try:
        seen = date.fromisoformat(str(recorded))
    except ValueError:
        return False
    now = today or date.today()
    return (seen - now).days > CLOCK_GRACE_DAYS


def load_license_state() -> dict[str, Any]:
    return _load_json(LICENSE_STATE_PATH)


def record_expiry(lic: "License") -> None:
    """Persist the furthest expiry seen for ``lic`` so clock rollback shows."""
    state = load_license_state()
    max_exp = state.setdefault("max_exp", {})
    if isinstance(max_exp, dict):
        prior = max_exp.get(lic.lic_id, "")
        if prior is None or lic.expires > str(prior):
            max_exp[lic.lic_id] = lic.expires
    _atomic_write(LICENSE_STATE_PATH, state)


# --------------------------------------------------------------------------
# License parsing
# --------------------------------------------------------------------------


def _b64url_decode(text: str) -> bytes:
    padded = text.replace("-", "+").replace("_", "/")
    padded += "=" * (-len(padded) % 4)
    try:
        return base64.b64decode(padded)
    except Exception as exc:  # noqa: BLE001
        raise LicenseError(f"malformed base64url segment: {exc}") from exc


@dataclass
class License:
    """A verified license. Do not construct one without verifying it."""

    company: str
    tier: str
    seats: int
    expires: str
    issuer: str
    nonce: str
    lic_id: str
    products: tuple[str, ...] = ()
    hwids: tuple[str, ...] = ()
    payload: dict[str, Any] = field(default_factory=dict)
    version: int = LICENSE_VERSION

    @property
    def unlimited_seats(self) -> bool:
        return self.seats <= 0

    @property
    def node_locked(self) -> bool:
        return bool(self.hwids)

    @property
    def expiry_date(self) -> date | None:
        try:
            return date.fromisoformat(self.expires)
        except ValueError:
            return None

    def covers_product(self, product: str) -> bool:
        return product in self.products

    def days_remaining(self, today: date | None = None) -> int | None:
        exp = self.expiry_date
        if exp is None:
            return None
        return (exp - (today or date.today())).days

    def is_expired(self, today: date | None = None) -> bool:
        exp = self.expiry_date
        if exp is None:
            return True
        return exp < (today or date.today())


@dataclass
class LicenseCheck:
    """The outcome of looking for and verifying a license."""

    valid: bool
    source: str | None = None
    license: License | None = None
    reason: str | None = None

    def summary(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "valid": self.valid,
            "source": self.source,
            "reason": self.reason,
            "format": LICENSE_PREFIX,
            # Fingerprinting the key lets a support conversation start by
            # answering "which build am I running, and which key does it
            # trust" without exchanging any secret material.
            "public_key_sha256": hashlib.sha256(EMBEDDED_PUBLIC_KEY).hexdigest(),
        }
        if self.license is not None:
            lic = self.license
            out["company"] = lic.company
            out["tier"] = lic.tier
            out["seats"] = lic.seats
            out["products"] = list(lic.products)
            out["expires"] = lic.expires
            out["nonce"] = lic.nonce
            out["lic_id"] = lic.lic_id
            out["node_locked"] = lic.node_locked
            out["days_remaining"] = lic.days_remaining()
        return out


def parse_token(token: str) -> tuple[dict[str, Any], bytes, bytes]:
    """Split a HAQL2 token into (payload dict, raw payload bytes, signature).

    The raw bytes are returned as well as the parsed dict because the signature
    covers the bytes, not the parse. Re-serialising the dict would change
    spacing and break verification.
    """
    token = token.strip()
    if len(token) > MAX_TOKEN_BYTES:
        raise LicenseError(f"license token too long ({len(token)} bytes)")
    parts = token.split(".")
    if len(parts) != 3:
        raise LicenseError(
            f"malformed license, expected {LICENSE_PREFIX}.<payload>.<signature>"
        )
    prefix, payload_b64, sig_b64 = parts
    if prefix == "HAQL1":
        raise LicenseError(
            "HAQL1 licenses are no longer accepted; obtain a HAQL2 license "
            "(format HAQL2.<payload>.<signature>)"
        )
    if prefix != LICENSE_PREFIX:
        raise LicenseError(
            f"unknown license format {prefix!r}, expected {LICENSE_PREFIX}"
        )
    raw = _b64url_decode(payload_b64)
    signature = _b64url_decode(sig_b64)
    if len(signature) != 64:
        raise LicenseError(f"signature must be 64 bytes, got {len(signature)}")
    if len(raw) > MAX_TOKEN_BYTES:
        raise LicenseError(f"license payload too large ({len(raw)} bytes)")
    # The signature covers the raw payload bytes exactly; nothing is stripped.
    message = raw
    try:
        payload = json.loads(message.decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        raise LicenseError(f"license payload is not valid JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise LicenseError("license payload must be a JSON object")
    return payload, message, signature


def _require(payload: dict[str, Any], key: str) -> Any:
    if key not in payload:
        raise LicenseError(f"license payload missing required field {key!r}")
    return payload[key]


def _validated_products(payload: dict[str, Any]) -> list[str]:
    prods = _require(payload, "prods")
    if not isinstance(prods, list) or not prods:
        raise LicenseError("license payload field 'prods' must be a non-empty list")
    out: list[str] = []
    for entry in prods:
        if not isinstance(entry, str) or not entry:
            raise LicenseError("license payload field 'prods' must be product ids")
        if entry not in PRODUCT_IDS:
            raise LicenseError(
                f"unknown product {entry!r} in license; "
                f"known products: {', '.join(PRODUCT_IDS)}"
            )
        if entry not in out:
            out.append(entry.lower())
    return out


def _validated_hwids(payload: dict[str, Any], tier: str, seats: int) -> list[str]:
    raw = payload.get("hwids", [])
    if not isinstance(raw, list):
        raise LicenseError("license payload field 'hwids' must be a list")
    hwids: list[str] = []
    for entry in raw:
        if not isinstance(entry, str) or not _is_hex(entry.lower(), HWID_HEX_LEN):
            raise LicenseError(
                f"license payload field 'hwids' must hold {HWID_HEX_LEN}-char hex ids"
            )
        entry = entry.lower()
        if entry not in hwids:
            hwids.append(entry)
    limit = MAX_SEATS.get(tier)
    if limit is not None and hwids and len(hwids) > limit:
        raise LicenseError(
            f"tier {tier!r} allows at most {limit} bound device(s), "
            f"token has {len(hwids)}"
        )
    if tier == "team" and hwids and seats > 0 and len(hwids) > seats:
        raise LicenseError(
            f"token binds {len(hwids)} device(s) but only {seats} seat(s) licensed"
        )
    return hwids


def _validated_seats(payload: dict[str, Any], tier: str) -> int:
    seats = _require(payload, "seats")
    if not isinstance(seats, int) or isinstance(seats, bool):
        raise LicenseError("license payload field 'seats' must be an integer")
    if tier == "desktop" and seats != 1:
        raise LicenseError("tier 'desktop' licenses exactly one seat")
    if tier == "team" and not (2 <= seats <= MAX_SEATS["team"]):
        raise LicenseError(
            f"tier 'team' licenses between 2 and {MAX_SEATS['team']} seats, "
            f"got {seats}"
        )
    if tier == "enterprise" and seats < 0:
        raise LicenseError("tier 'enterprise' seats must be 0 or positive")
    return seats


def _validated_license(payload: dict[str, Any]) -> License:
    version = _require(payload, "v")
    if version != LICENSE_VERSION:
        raise LicenseError(
            f"unsupported license version {version!r}; expected {LICENSE_VERSION}"
        )
    company = str(_require(payload, "comp"))
    tier = str(_require(payload, "tier"))
    expires = str(_require(payload, "exp"))
    issuer = str(_require(payload, "iss"))
    nonce = str(_require(payload, "nonce"))
    lic_id = str(_require(payload, "lic_id"))

    if not _is_hex(nonce.lower(), ID_HEX_LEN):
        raise LicenseError(f"license payload field 'nonce' must be {ID_HEX_LEN} hex")
    if not _is_hex(lic_id.lower(), ID_HEX_LEN):
        raise LicenseError(
            f"license payload field 'lic_id' must be {ID_HEX_LEN} hex"
        )

    if tier not in TIERS:
        raise LicenseError(
            f"unknown tier {tier!r}, expected one of {', '.join(TIERS)}"
        )
    seats = _validated_seats(payload, tier)
    products = _validated_products(payload)
    hwids = _validated_hwids(payload, tier, seats)

    return License(
        company=company,
        tier=tier,
        seats=seats,
        expires=expires,
        issuer=issuer,
        nonce=nonce.lower(),
        lic_id=lic_id.lower(),
        products=tuple(products),
        hwids=tuple(hwids),
        payload=payload,
        version=int(payload["v"]),
    )


def _self_check() -> bool:
    """True when the running verifier file matches its pinned hash.

    The hash covers every line except the ``SELF_SHA256`` assignment itself,
    so setting the constant cannot break the check it protects. A local edit
    that eases seats, skips a check, or loosens parsing changes the remaining
    bytes and fails verification with a reason an operator can act on.
    """
    if not SELF_SHA256 or os.environ.get("HAQL_VERIFY_SELF", "1") != "1":
        return True
    if _MODULE_TAMPERED:
        return False
    try:
        text = Path(__file__).resolve().read_text(encoding="utf-8")
    except OSError:
        return True  # cannot read our own source; fail open rather than strand users
    body = "\n".join(
        line for line in text.splitlines() if "SELF_SHA256 =" not in line
    )
    return hashlib.sha256(body.encode("utf-8")).hexdigest() == SELF_SHA256


def verify_token(
    token: str,
    product: str | None = None,
    public_key: bytes | None = None,
    today: date | None = None,
    device_id: str | None = None,
) -> LicenseCheck:
    """Verify signature, structure, product scope and node-lock in that order.

    Tampered structure must fail even when its expiry looks fine, and structure
    must fail before any device/seat side effects occur, so parsing and the
    signature run first and are never skipped. ``product`` (a product id) is
    required for a product-covered run; ``None`` skips the product scope check.
    ``public_key`` defaults to the embedded key, resolved at call time rather
    than at import time so that replacing the module attribute takes effect.
    """
    key = EMBEDDED_PUBLIC_KEY if public_key is None else public_key
    try:
        payload, message, signature = parse_token(token)
    except LicenseError as exc:
        return LicenseCheck(valid=False, reason=str(exc))

    if not _self_check():
        return LicenseCheck(
            valid=False,
            reason="license verifier self-check failed: module was modified",
        )

    if not ed25519_verify(key, message, signature):
        return LicenseCheck(
            valid=False,
            reason="signature does not match the embedded license key",
        )

    try:
        lic = _validated_license(payload)
    except (LicenseError, TypeError, ValueError) as exc:
        return LicenseCheck(valid=False, reason=str(exc))

    if product is not None and not lic.covers_product(product):
        covered = ", ".join(lic.products)
        return LicenseCheck(
            valid=False,
            license=lic,
            reason=f"license does not cover product {product!r} (covers: {covered})",
        )

    if lic.hwids:
        device = (device_id or get_device_id()).lower()
        if device not in lic.hwids:
            bound = ", ".join(lic.hwids)
            return LicenseCheck(
                valid=False,
                license=lic,
                reason=(
                    f"license is node-locked to {bound} and this device "
                    f"({device}) is not a licensed seat"
                ),
            )

    if lic.expiry_date is None:
        return LicenseCheck(valid=False, reason=f"unparseable expiry {lic.expires!r}")
    if lic.is_expired(today):
        return LicenseCheck(
            valid=False,
            license=lic,
            reason=(
                f"license expired {lic.expires} "
                f"({lic.days_remaining(today)} days ago)"
            ),
        )
    return LicenseCheck(valid=True, license=lic)


def find_license_text(explicit: str | Path | None = None) -> tuple[str | None, str]:
    """Locate license material. Returns (text, source description)."""
    if explicit is not None:
        p = Path(explicit)
        if not p.exists():
            raise LicenseError(f"license file not found: {p}")
        return p.read_text(encoding="utf-8").strip(), str(p)

    from_env = os.environ.get(LICENSE_PATH_ENV_VAR)
    if from_env:
        p = Path(from_env)
        if not p.exists():
            raise LicenseError(
                f"{LICENSE_PATH_ENV_VAR} points at a missing file: {p}"
            )
        return p.read_text(encoding="utf-8").strip(), str(p)

    inline = os.environ.get(LICENSE_ENV_VAR)
    if inline and inline.strip():
        return inline.strip(), f"${LICENSE_ENV_VAR}"

    for candidate in DEFAULT_LICENSE_PATHS:
        if candidate.exists():
            return candidate.read_text(encoding="utf-8").strip(), str(candidate)

    return None, "none"


def save_license_token(
    token: str, path: str | Path | None = None
) -> Path | None:
    """Persist a license token on this machine for future runs to find.

    Writes to ``DEFAULT_LICENSE_PATHS[0]`` unless ``path`` is given. Returns
    the path written, or ``None`` when the write fails (read-only home, no
    space); the caller should treat a failed save as "valid for this run
    only", never as a license failure.
    """
    target = Path(path) if path is not None else Path(DEFAULT_LICENSE_PATHS[0])
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(token.strip() + "\n", encoding="utf-8")
        return target
    except OSError:
        return None


def check(
    explicit: str | Path | None = None,
    product: str = DEFAULT_PRODUCT,
    public_key: bytes | None = None,
    today: date | None = None,
    device_id: str | None = None,
) -> LicenseCheck:
    """Find, verify and activate a license. A missing license is a result, not
    an error.

    Product-scoped by default (``product="qc"``); pass the id of the running
    product. On a valid token this also resolves the seat for this device and
    records expiry state for clock-rollback detection -- the activation half
    that makes unbound tokens consume seats.
    """
    key = EMBEDDED_PUBLIC_KEY if public_key is None else public_key
    try:
        text, source = find_license_text(explicit)
    except LicenseError as exc:
        return LicenseCheck(valid=False, reason=str(exc))
    if not text:
        return LicenseCheck(
            valid=False,
            reason=(
                f"no license found in any of "
                f"{[str(p) for p in DEFAULT_LICENSE_PATHS]}"
            ),
        )
    result = verify_token(
        text, product=product, public_key=key, today=today, device_id=device_id
    )
    result.source = source
    if (
        not result.valid
        and source not in ("none", None)
        and (result.reason or "").find(str(source)) == -1
    ):
        # Say where the junk came from. A rejection with no path is unactionable
        # -- the operator cannot tell which of the lookup locations to go and
        # clear. Applies to every parse/verification failure, not just the ones
        # whose reason happens to begin with "malformed".
        result.reason = f"{result.reason} (read from {source})"
    if not result.valid or result.license is None:
        return result

    lic = result.license
    if clock_rollback_detected(lic, today) and os.environ.get(
        "HAQL_ALLOW_CLOCK_BACK", ""
    ) != "1":
        result.valid = False
        result.reason = "clock rollback detected: a license till a later date was seen"
        return result
    record_expiry(lic)

    device = (device_id or get_device_id()).lower()
    allowed, why = seat_resolution(lic, device, load_seat_bindings())
    if not allowed:
        result.valid = False
        result.reason = f"seat denied for {product}: {why}"
        return result
    if not lic.hwids and not lic.unlimited_seats:
        bind_seat(lic, device, today)
    return result


def check_revocations(lic: License, revoked_nonces: set[str]) -> bool:
    """True when the license's nonce is on a revocation list.

    Only meaningful for a caller that has the issuer's registry. Offline
    verification cannot detect revocation; see the module docstring.
    """
    return bool(lic.nonce) and lic.nonce in revoked_nonces