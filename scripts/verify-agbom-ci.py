#!/usr/bin/env python3
"""
Standalone cross-platform CI/CD verifier for agent-enclave AgBOM attestations.

Works on Linux (`ubuntu-latest`) and macOS using ONLY Python 3 stdlib + `openssl`.
Performs full cryptographic ECDSA P-256 / SHA-256 verification against the
canonical `ae-attest-v1|...` payload, plus optional policy hash, diff hash,
and hardware-backed (Apple Silicon Secure Enclave) enforcement.
"""

import argparse
import base64
import json
import math
import re
import subprocess
import sys
import tempfile
from pathlib import Path

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
COMMIT_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")

# ASN.1 DER SubjectPublicKeyInfo headers for NIST P-256 (prime256v1)
SPKI_P256_COMPRESSED_PREFIX = bytes.fromhex(
    "3039301306072a8648ce3d020106082a8648ce3d030107032200"
)
SPKI_P256_UNCOMPRESSED_PREFIX = bytes.fromhex(
    "3059301306072a8648ce3d020106082a8648ce3d030107034200"
)


def has_no_control_chars(text: str) -> bool:
    return all(0x20 <= ord(c) != 0x7F for c in text)


def format_timestamp(value: float) -> str:
    if not isinstance(value, (int, float)) or not math.isfinite(value):
        raise ValueError("non-finite timestamp")
    return f"{float(value):.6f}"


def spki_pem_from_base64(pubkey_b64: str) -> str:
    raw = base64.b64decode(pubkey_b64, validate=True)
    if len(raw) == 33 and raw[0] in (0x02, 0x03):
        der = SPKI_P256_COMPRESSED_PREFIX + raw
    elif len(raw) == 65 and raw[0] == 0x04:
        der = SPKI_P256_UNCOMPRESSED_PREFIX + raw
    elif len(raw) == 64:
        der = SPKI_P256_UNCOMPRESSED_PREFIX + b"\x04" + raw
    else:
        raise ValueError(f"unexpected P-256 public key length ({len(raw)} bytes)")
    b64 = base64.encodebytes(der).decode("ascii")
    return f"-----BEGIN PUBLIC KEY-----\n{b64}-----END PUBLIC KEY-----\n"


def canonical_signing_payload(bundle: dict) -> bytes:
    approvals = []
    for proof in bundle.get("approvals", []):
        approvals.append(
            {
                "decision": proof["decision"],
                "deviceId": proof["deviceId"],
                "kind": proof["kind"],
                "timestamp": format_timestamp(proof["timestamp"]),
            }
        )

    raw_pins = bundle.get("mcpToolPins", {})
    sorted_pins = {}
    for server, pins in raw_pins.items():
        sorted_pins[server] = sorted(
            pins, key=lambda p: (p["name"], p["schemaSha256"])
        )

    unsigned = {
        "agent": bundle["agent"],
        "approvals": approvals,
        "attestationId": bundle["attestationId"],
        "auditHeadHash": bundle.get("auditHeadHash") or "",
        "createdAt": format_timestamp(bundle["createdAt"]),
        "delegationChain": bundle.get("delegationChain", []),
        "diffSha256": bundle.get("diffSha256") or "",
        "gitCommitSha": bundle.get("gitCommitSha") or "",
        "hardwareBacked": bool(bundle["hardwareBacked"]),
        "mcpToolPins": sorted_pins,
        "policyName": bundle["policyName"],
        "policySha256": bundle["policySha256"],
        "sandboxBackend": bundle["sandboxBackend"],
        "sessionId": bundle["sessionId"],
        "signerPublicKeyBase64": bundle["signerPublicKeyBase64"],
        "v": bundle["v"],
    }
    encoded = json.dumps(
        unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return b"ae-attest-v1|" + encoded


def verify_bundle(
    bundle: dict,
    pubkey_b64: str,
    require_hardware: bool = False,
    expected_policy_sha256: str | None = None,
    expected_diff_sha256: str | None = None,
    expected_commit_sha: str | None = None,
) -> tuple[bool, str]:
    if bundle.get("v") != 1:
        return False, f"unsupported bundle version: {bundle.get('v')}"

    required_strings = [
        "attestationId",
        "sessionId",
        "agent",
        "sandboxBackend",
        "policyName",
        "policySha256",
        "signerPublicKeyBase64",
        "signature",
    ]
    for field in required_strings:
        val = bundle.get(field)
        if not isinstance(val, str) or not val or not has_no_control_chars(val):
            return False, f"missing or invalid field '{field}'"

    if not SHA256_RE.match(bundle["policySha256"]):
        return False, "invalid policySha256 format"

    if bundle.get("diffSha256") and not SHA256_RE.match(bundle["diffSha256"]):
        return False, "invalid diffSha256 format"

    if bundle.get("gitCommitSha") and not COMMIT_RE.match(bundle["gitCommitSha"]):
        return False, "invalid gitCommitSha format"

    if bundle.get("auditHeadHash") and not SHA256_RE.match(bundle["auditHeadHash"]):
        return False, "invalid auditHeadHash format"

    if bundle["signerPublicKeyBase64"] != pubkey_b64:
        return False, "signer public key does not match pinned --pubkey"

    if require_hardware and not bundle.get("hardwareBacked", False):
        return False, "attestation is software-signed but --require-hardware was set"

    if expected_policy_sha256 and bundle["policySha256"] != expected_policy_sha256:
        return False, (
            f"policySha256 mismatch (got {bundle['policySha256']}, "
            f"expected {expected_policy_sha256})"
        )

    if expected_diff_sha256 and bundle.get("diffSha256") != expected_diff_sha256:
        return False, "diffSha256 mismatch"

    if expected_commit_sha and bundle.get("gitCommitSha") != expected_commit_sha:
        return False, "gitCommitSha mismatch"

    try:
        pem = spki_pem_from_base64(pubkey_b64)
        sig_der = base64.b64decode(bundle["signature"], validate=True)
        payload = canonical_signing_payload(bundle)
    except Exception as exc:
        return False, f"failed to decode key/signature/payload: {exc}"

    with tempfile.TemporaryDirectory(prefix="enclave-ci-verify-") as tmp:
        tmp_path = Path(tmp)
        pub_file = tmp_path / "pub.pem"
        sig_file = tmp_path / "sig.der"
        msg_file = tmp_path / "payload.bin"
        pub_file.write_text(pem, encoding="ascii")
        sig_file.write_bytes(sig_der)
        msg_file.write_bytes(payload)

        proc = subprocess.run(
            [
                "openssl",
                "dgst",
                "-sha256",
                "-verify",
                str(pub_file),
                "-signature",
                str(sig_file),
                str(msg_file),
            ],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout).strip()
            return False, f"ECDSA P-256 signature verification failed ({detail})"

    return True, "valid"


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify an agent-enclave AgBOM session attestation in CI/CD."
    )
    parser.add_argument("bundle", help="Path to session.attest.json")
    parser.add_argument("--pubkey", required=True, help="Pinned base64 P-256 public key")
    parser.add_argument("--policy-sha256", default=None, help="Expected 64-hex policy SHA-256")
    parser.add_argument("--diff-sha256", default=None, help="Expected 64-hex promoted diff SHA-256")
    parser.add_argument("--commit", default=None, help="Expected git commit SHA")
    parser.add_argument(
        "--require-hardware",
        action="store_true",
        help="Reject software-signed attestations (require Apple Silicon Secure Enclave)",
    )
    args = parser.parse_args()

    try:
        bundle = json.loads(Path(args.bundle).read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"agbom: ERROR — could not read {args.bundle}: {exc}", file=sys.stderr)
        return 2

    ok, detail = verify_bundle(
        bundle,
        pubkey_b64=args.pubkey.strip(),
        require_hardware=args.require_hardware,
        expected_policy_sha256=args.policy_sha256,
        expected_diff_sha256=args.diff_sha256,
        expected_commit_sha=args.commit,
    )
    if not ok:
        print(f"agbom: INVALID — {detail}", file=sys.stderr)
        return 2

    signer_kind = "Apple Silicon Secure Enclave" if bundle.get("hardwareBacked") else "software P-256 key"
    print(f"agbom: VALID ({args.bundle})")
    print(f"  session    {bundle['sessionId']}")
    print(f"  backend    {bundle['sandboxBackend']}")
    print(f"  policy     {bundle['policyName']} ({bundle['policySha256'][:16]}...)")
    print(f"  signer     {signer_kind}")
    print(f"  delegation {len(bundle.get('delegationChain', []))} link(s)")
    print(f"  approvals  {len(bundle.get('approvals', []))} proof(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
