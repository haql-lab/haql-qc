"""Signed audit attestations: prove a report was produced as-is, by a key you trust.

Every competitor ships editable reports. This module gives haql products the
thing they structurally lack: a report a *third party* can verify offline,
without the vendor, without a network, without trusting the person handing
them the JSON.

How it works
------------
The operator generates a keypair (private seed is never committed anywhere in
the repository or the wheel). After a run, ``attest`` binds the report to that
key:

* ``file_sha256`` -- the exact bytes of the report file. Edit the file and
  verification fails before anything else.
* ``findings_root`` -- a SHA-256 Merkle root over every individual finding, so
  a single finding cannot be swapped, reordered, or dropped without changing
  the root.
* an Ed25519 signature over the rest of the document (RFC 8032).

A verifier recomputes the file hash, recomputes the findings root from the
report's ``issues``, and checks the signature -- all offline. The one thing a
verifier needs to know separately is *whose* key signed it, which is exactly
what ``--trust-key-hash`` exists for: the operator publishes the 64-hex
fingerprint, and a verifier refuses anything that is not signed by it.

Security notes
--------------
* The signature is binding on the *document*, not on a parsed dict. Any field
  added to the attestation changes the signed bytes, so it cannot be appended
  to quietly.
* ``public_key`` is deliberately not signed by itself; ``public_key_sha256``
  *is*, and the verifier checks the embedded key against it, so swapping the
  key field to an attacker's key breaks the document hash and the signature.
* A complaint is not a revocation registry. Attestations are statements of
  fact at a point in time; expiry or revocation of an attestation key is
  outside this module (nothing here pretends otherwise).
* The private seed never leaves the operator's machine in this code path. The
  seed is read from a file the operator controls, never embedded in reports.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from .licensing import _B, _L, _Q, _inv, _pt_mul

ATTESTATION_KIND = "haql.attestation.v1"


class AttestError(Exception):
    """An attestation could not be produced or verified."""


# --------------------------------------------------------------------------
# Ed25519 signing (RFC 8032). The verification half already lives in
# licensing.py alongside the license code; signing is the complement. Both
# halves share the same field arithmetic and base point, so a signature this
# module produces is checkable by any Ed25519 verifier in existence.
# --------------------------------------------------------------------------


def _clamp_scalar(seed: bytes) -> int:
    h = hashlib.sha512(seed).digest()
    b = bytearray(h[:32])
    b[0] &= 248
    b[31] &= 63
    b[31] |= 64
    return int.from_bytes(b, "little")


def _encode_point(point: list[int]) -> bytes:
    x, y, z, _t = point
    zi = _inv(z % _Q)
    xr = (x * zi) % _Q
    yr = (y * zi) % _Q
    out = bytearray(yr.to_bytes(32, "little"))
    if xr & 1:
        out[31] |= 0x80
    return bytes(out)


def ed25519_public_from_seed(seed: bytes) -> bytes:
    """Derive the 32-byte Ed25519 public key for a 32-byte secret seed.

    The seed is the private key material. Anyone holding it can sign; the
    public key is what everyone else should know.
    """
    if len(seed) != 32:
        raise ValueError("ed25519 seed must be exactly 32 bytes")
    return _encode_point(_pt_mul(_B, _clamp_scalar(seed)))


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    """Return the 64-byte RFC 8032 signature of ``message`` under ``seed``."""
    if len(seed) != 32:
        raise ValueError("ed25519 seed must be exactly 32 bytes")
    h = hashlib.sha512(seed).digest()
    b = bytearray(h[:32])
    b[0] &= 248
    b[31] &= 63
    b[31] |= 64
    a = int.from_bytes(b, "little")
    public_key = _encode_point(_pt_mul(_B, a))
    prefix = h[32:]
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L
    r_point = _encode_point(_pt_mul(_B, r))
    k = int.from_bytes(
        hashlib.sha512(
            r_point + public_key + message
        ).digest(),
        "little",
    ) % _L
    s = (r + k * a) % _L
    return r_point + s.to_bytes(32, "little")


# --------------------------------------------------------------------------
# Canonicalisation and Merkle root over findings
# --------------------------------------------------------------------------


def _canonical(obj: Any) -> bytes:
    """Byte-stable JSON for hashing: sorted keys, no whitespace, no surprises.

    ``default=str`` mirrors the report writer, so datetime and its friends
    cannot silently change the digest between attest and verify.
    """
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode(
        "utf-8"
    )


def merkle_root(leaves: Sequence[bytes]) -> bytes:
    """SHA-256 Merkle root over 32-byte leaf digests.

    Odd levels duplicate the final node (RFC 6962 style); the empty tree's
    root is ``sha256(b"")``. The root commits every leaf and every leaf's
    position: reordering leaves changes the root.
    """
    if not leaves:
        return hashlib.sha256(b"").digest()
    level = list(leaves)
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else level[i]
            nxt.append(hashlib.sha256(left + right).digest())
        level = nxt
    return level[0]


def findings_root(report: dict[str, Any]) -> bytes:
    """Merkle root over every issue in a report dict, in file order."""
    issues = report.get("issues", [])
    if not isinstance(issues, list):
        raise AttestError("report 'issues' is not a list; cannot attest")
    leaves = [hashlib.sha256(_canonical(i)).digest() for i in issues]
    return merkle_root(leaves)


# --------------------------------------------------------------------------
# Attestation document
# --------------------------------------------------------------------------


def load_seed(text: str) -> bytes:
    """Parse a signer seed from a file: 64 hex characters, no formatting."""
    raw = text.strip()
    if len(raw) != 64:
        raise AttestError(
            f"signing seed must be 64 hex characters, got {len(raw)}"
        )
    try:
        return bytes.fromhex(raw)
    except ValueError as exc:  # noqa: BLE001
        raise AttestError(f"signing seed is not valid hex: {exc}") from exc


def generate_keypair() -> dict[str, str]:
    """Fresh signer keypair. Returns seed/public key/public-key fingerprint.

    The seed is the secret. Print it once, store it where the operator keeps
    their other long-term secrets, and publish the ``public_key_sha256``.
    """
    seed = secrets.token_bytes(32)
    public_key = ed25519_public_from_seed(seed)
    return {
        "seed": seed.hex(),
        "public_key": public_key.hex(),
        "public_key_sha256": hashlib.sha256(public_key).hexdigest(),
    }


def _document_bytes(attestation: dict[str, Any]) -> bytes:
    """The exact bytes the signature covers.

    ``public_key`` and ``signature`` are excluded: the key is bound via its
    SHA-256 in the signed document, and the signature obviously cannot sign
    itself. Everything else -- file hash, findings root, versions, timestamp,
    key fingerprint -- is authenticated.
    """
    doc = dict(attestation)
    doc.pop("public_key", None)
    doc.pop("signature", None)
    return _canonical(doc)


def attest_report(
    report_path: str | Path,
    seed: bytes,
    *,
    product: str | None = None,
    attested_at: str | None = None,
) -> dict[str, Any]:
    """Build an attestation for an existing JSON audit report.

    The report file is never modified. ``attested_file`` records the name as
    given, so verification can find the report back beside the attestation.
    """
    path = Path(report_path)
    if not path.exists():
        raise AttestError(f"report not found: {path}")
    raw = path.read_bytes()

    try:
        report = json.loads(raw.decode("utf-8"))
    except UnicodeDecodeError as exc:  # noqa: BLE001
        raise AttestError(f"report is not UTF-8 text: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise AttestError(
            f"report is not valid JSON: {exc} (attestation covers JSON reports)"
        ) from exc
    if not isinstance(report, dict):
        raise AttestError("report must be a JSON object with an 'issues' list")
    if not isinstance(report.get("issues"), list):
        raise AttestError("report must be a JSON object with an 'issues' list")

    public_key = ed25519_public_from_seed(seed)
    attestation: dict[str, Any] = {
        "kind": ATTESTATION_KIND,
        "product": product or str(report.get("tool") or "haql"),
        "tool_version": str(report.get("tool_version", "")),
        "ruleset_version": str(report.get("ruleset_version", "")),
        "attested_file": path.name,
        "file_sha256": hashlib.sha256(raw).hexdigest(),
        "findings_count": len(report["issues"]),
        "findings_root": findings_root(report).hex(),
        "attested_at": attested_at
        or datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "public_key_sha256": hashlib.sha256(public_key).hexdigest(),
        "public_key": public_key.hex(),
        "signature": "",
    }
    signed = _document_bytes(attestation)
    attestation["signature"] = base64.b64encode(
        ed25519_sign(seed, signed)
    ).decode("ascii")
    return attestation


def write_attestation(
    attestation: dict[str, Any], path: str | Path
) -> Path:
    """Persist an attestation as pretty JSON."""
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(
        json.dumps(attestation, indent=2, sort_keys=True, default=str) + "\n",
        encoding="utf-8",
    )
    return out


def default_attestation_path(report_path: str | Path) -> Path:
    """Convention: ``audit.json`` is attested at ``audit.json.attest.json``."""
    return Path(str(report_path) + ".attest.json")


def attest_file(
    report_path: str | Path,
    seed: bytes,
    *,
    product: str | None = None,
    attested_at: str | None = None,
) -> Path:
    """Attest a report and write the attestation next to it.

    Returns the attestation path. The report file itself is never modified.
    """
    attestation = attest_report(
        report_path, seed, product=product, attested_at=attested_at
    )
    out = default_attestation_path(report_path)
    write_attestation(attestation, out)
    return out


def resolve_sign_key(explicit_path: str | None, env_var: str) -> bytes:
    """Load the 64-hex signing seed from ``--sign-key`` or the environment.

    The seed is never printed, never logged, and never embedded in any output
    file. Returns bytes ready for :func:`attest_report`.
    """
    if explicit_path is not None:
        p = Path(explicit_path)
        if not p.exists():
            raise AttestError(f"--sign-key file not found: {p}")
        try:
            text = p.read_text(encoding="utf-8")
        except OSError as exc:
            raise AttestError(f"cannot read --sign-key {p}: {exc}") from exc
    else:
        text = os.environ.get(env_var, "")
        if not text:
            raise AttestError(
                f"attestation needs a signing seed: pass --sign-key FILE "
                f"or set ${env_var}"
            )
    return load_seed(text)


@dataclass
class AttestCheck:
    """The outcome of verifying one attestation, with the why."""

    valid: bool
    reason: str
    attestation: dict[str, Any] | None = None
    report_path: Path | None = None
    public_key_sha256: str | None = None
    checks: dict[str, bool] = field(default_factory=dict)

    def summary(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "reason": self.reason,
            "public_key_sha256": self.public_key_sha256,
            "checks": self.checks,
        }


def verify(
    attestation_path: str | Path,
    report_path: str | Path | None = None,
    *,
    trust_key_hash: str | None = None,
) -> AttestCheck:
    """Verify an attestation against its report, fully offline.

    ``report_path`` defaults to the attestation's sibling named by
    ``attested_file``. ``trust_key_hash`` is the 64-hex SHA-256 fingerprint
    the verifier expects the signer to hold; when given, anything else fails.
    """
    att_path = Path(attestation_path)
    if not att_path.exists():
        return AttestCheck(valid=False, reason=f"attestation not found: {att_path}")

    try:
        attestation = json.loads(att_path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        return AttestCheck(
            valid=False,
            reason=f"attestation is not valid JSON: {exc}",
        )
    if not isinstance(attestation, dict):
        return AttestCheck(valid=False, reason="attestation must be a JSON object")

    pid: dict[str, bool] = {}

    if attestation.get("kind") != ATTESTATION_KIND:
        return AttestCheck(
            valid=False,
            reason=(
                f"unexpected attestation kind {attestation.get('kind')!r}, "
                f"expected {ATTESTATION_KIND}"
            ),
            attestation=attestation,
        )

    required_str = (
        "file_sha256",
        "findings_root",
        "public_key_sha256",
        "public_key",
        "signature",
    )
    missing = [
        k for k in required_str if not isinstance(attestation.get(k), str)
    ]
    if not isinstance(attestation.get("findings_count"), int):
        missing.append("findings_count")
    if missing:
        return AttestCheck(
            valid=False,
            reason=f"attestation missing required field(s): {missing}",
            attestation=attestation,
        )

    # The key field must match its own fingerprint, or an attacker swapped the
    # key without re-signing (which cannot happen, because the fingerprint is
    # itself signed -- but check it anyway, it costs one hash).
    try:
        embedded_key = bytes.fromhex(attestation["public_key"])
    except ValueError:
        return AttestCheck(
            valid=False,
            reason="attestation 'public_key' is not valid hex",
            attestation=attestation,
        )
    if len(embedded_key) != 32:
        return AttestCheck(
            valid=False,
            reason="attestation 'public_key' must be 64 hex characters",
            attestation=attestation,
        )
    key_sha = hashlib.sha256(embedded_key).hexdigest()
    pid["key_consistent"] = hmac.compare_digest(
        key_sha, attestation["public_key_sha256"]
    )
    if not pid["key_consistent"]:
        return AttestCheck(
            valid=False,
            reason="embedded public key does not match its signed fingerprint",
            attestation=attestation,
            public_key_sha256=attestation.get("public_key_sha256"),
            checks=pid,
        )

    if trust_key_hash:
        pid["trust_key"] = hmac.compare_digest(
            key_sha.lower(), trust_key_hash.lower()
        )
        if not pid["trust_key"]:
            return AttestCheck(
                valid=False,
                reason=(
                    f"attestation signed by key {key_sha}, which does not "
                    f"match the trusted hash {trust_key_hash}"
                ),
                attestation=attestation,
                public_key_sha256=key_sha,
                checks=pid,
            )
    else:
        pid["trust_key"] = True  # informational: no expectation given

    # Resolve and hash the report file.
    if report_path is None:
        report_path = att_path.parent / str(attestation.get("attested_file", ""))
    rep_path = Path(report_path)
    if not rep_path.exists():
        return AttestCheck(
            valid=False,
            reason=f"attested report not found: {rep_path}",
            attestation=attestation,
            report_path=rep_path,
            public_key_sha256=key_sha,
            checks=pid,
        )
    raw = rep_path.read_bytes()
    actual_file_sha = hashlib.sha256(raw).hexdigest()
    pid["file_sha256"] = hmac.compare_digest(
        actual_file_sha, attestation["file_sha256"]
    )
    if not pid["file_sha256"]:
        return AttestCheck(
            valid=False,
            reason=(
                f"report file changed: sha256 {actual_file_sha}, "
                f"attested {attestation['file_sha256']}"
            ),
            attestation=attestation,
            report_path=rep_path,
            public_key_sha256=key_sha,
            checks=pid,
        )

    # Recomputed the findings commitment from the report itself.
    try:
        report = json.loads(raw.decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        return AttestCheck(
            valid=False,
            reason=f"report is not valid JSON: {exc}",
            attestation=attestation,
            report_path=rep_path,
            public_key_sha256=key_sha,
            checks=pid,
        )
    issues = report.get("issues") if isinstance(report, dict) else None
    if not isinstance(issues, list):
        return AttestCheck(
            valid=False,
            reason="report must be a JSON object with an 'issues' list",
            attestation=attestation,
            report_path=rep_path,
            public_key_sha256=key_sha,
            checks=pid,
        )
    actual_root = findings_root(report).hex()
    actual_count = len(issues)
    pid["findings_root"] = hmac.compare_digest(
        actual_root, attestation["findings_root"]
    )
    pid["findings_count"] = actual_count == int(attestation["findings_count"])
    if not pid["findings_root"] or not pid["findings_count"]:
        return AttestCheck(
            valid=False,
            reason=(
                "findings differ from the attested commitment "
                f"(root_ok={pid['findings_root']}, count_ok={pid['findings_count']})"
            ),
            attestation=attestation,
            report_path=rep_path,
            public_key_sha256=key_sha,
            checks=pid,
        )

    # The signature binds everything above.
    from .licensing import ed25519_verify

    signature = base64.b64decode(attestation["signature"])
    signed = _document_bytes(attestation)
    pid["signature"] = ed25519_verify(embedded_key, signed, signature)
    if not pid["signature"]:
        return AttestCheck(
            valid=False,
            reason="signature does not match the embedded public key",
            attestation=attestation,
            report_path=rep_path,
            public_key_sha256=key_sha,
            checks=pid,
        )

    return AttestCheck(
        valid=True,
        reason=(
            f"attestation verified: file hash, {actual_count} findings, "
            "and signature all match"
        ),
        attestation=attestation,
        report_path=rep_path,
        public_key_sha256=key_sha,
        checks=pid,
    )