"""Deterministic haql bundle: a self-contained, forwardable output package.

A bundle is a single zip holding a product's outputs (report / cert-pack /
attestation and friends) plus a manifest naming every member and hashing it.
Everything on the recipient's side needs is decode + verify offline: the
attestation verifies the report, the manifest verifies every member, and
nothing in the zip is network-dependent.

Determinism matters: ZIP_STORED (no compression, so bytes are stable across
runs), fixed member names, and a manifest computed over the members as written.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

MANIFEST_NAME = "MANIFEST.json"


def _sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def build_bundle(
    bundle_path: str | Path,
    members: list[str | Path],
    *,
    product: str,
    tool_version: str,
    ruleset_version: str,
) -> Path:
    """Write a deterministic bundle zip and return its path.

    ``members`` are local files; their final names in the zip are their
    ``Path.name`` (no directory nesting, so the bundle is flat and portable).
    """
    import zipfile

    out = Path(bundle_path)
    out.parent.mkdir(parents=True, exist_ok=True)

    materialised: list[tuple[str, bytes]] = []
    for m in members:
        p = Path(m)
        if not p.exists():
            raise FileNotFoundError(f"bundle member not found: {p}")
        materialised.append((p.name, p.read_bytes()))
    # fixed member order -> deterministic zip
    materialised.sort(key=lambda item: item[0])

    manifest: dict[str, Any] = {
        "kind": "haql.bundle.v1",
        "product": product,
        "tool_version": tool_version,
        "ruleset_version": ruleset_version,
        "members": {},
    }
    for name, raw in materialised:
        manifest["members"][name] = _sha256_bytes(raw)
    manifest_raw = json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    manifest_bytes = manifest_raw.encode("utf-8")
    materialised.append((MANIFEST_NAME, manifest_bytes))

    # Deterministic: fixed order, STORED (no compression, so bytes are stable),
    # and explicit ZipInfo with a fixed date_time so the bytes are reproducible.
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_STORED) as zf:
        for name, raw in materialised:
            info = zipfile.ZipInfo(filename=name, date_time=(2024, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_STORED
            info.external_attr = 0o644 << 16
            zf.writestr(info, raw)
    return out


def read_manifest(bundle_path: str | Path) -> tuple[dict[str, Any], dict[str, bytes]]:
    """Read a bundle back as (manifest, {member_name: bytes})."""

    import zipfile

    with zipfile.ZipFile(Path(bundle_path), "r") as zf:
        names = zf.namelist()
        if MANIFEST_NAME not in names:
            raise ValueError(f"bundle has no {MANIFEST_NAME}")
        raw_manifest = zf.read(MANIFEST_NAME)
        manifest = json.loads(raw_manifest.decode("utf-8"))
        if manifest.get("kind") != "haql.bundle.v1":
            raise ValueError(
                f"unexpected bundle kind {manifest.get('kind')!r}"
            )
        contents = {n: zf.read(n) for n in names if n != MANIFEST_NAME}
    return manifest, contents


def verify_bundle(bundle_path: str | Path) -> dict[str, Any]:
    """Verify every member of a bundle against its manifest.

    Returns a dict with ``valid`` (bool) and per-member ``checks``. The
    attestation's own cryptographic verification is a separate step
    (:func:`haql_qc.attest.verify`) -- the bundle check proves integrity of
    the package, the attestation proves the signer's claim.
    """
    manifest, contents = read_manifest(bundle_path)
    checks: dict[str, Any] = {}
    all_ok = True
    for name, expected in manifest.get("members", {}).items():
        actual = _sha256_bytes(contents[name]) if name in contents else None
        ok = actual is not None and actual == expected
        checks[name] = {"sha256": actual, "valid": ok}
        all_ok = all_ok and ok
    return {
        "valid": all_ok,
        "manifest": manifest,
        "checks": checks,
    }