"""Standard DSSE v1 + RFC 8032 Ed25519 capture attestation & trust-policy verifier (M003.5.1.1).

Distinguishes:
- Byte integrity (raw & sidecar SHA-256 hashes)
- Source identity (canonical API URL, repository, issue number, immutable identity)
- Retrieval authenticity (signed online REST acquisition or trusted capture key)
- Archive custody and tamper evidence (detached Ed25519 DSSE signature over full payload)

Never commits private keys, never invents custom crypto primitives, and fails closed when
attestations are missing, unsigned, forged, expired, revoked, or signed by untrusted keys.
"""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from packages.domain.models import (
    ArtifactAuthenticityStatus,
    CaptureAttestationPayload,
    CaptureTrustAnchor,
    CaptureTrustPolicy,
    DetachedCaptureAttestation,
    StrictModel,
)

DSSE_PAYLOAD_TYPE = "application/vnd.traceguard.levelc-capture+json"
SUPPORTED_ATTESTATION_SCHEMA = "traceguard.level_c_capture.v1"
SUPPORTED_ALGORITHM = "Ed25519"

# Fail-closed default production policy: zero hardcoded test keys, zero self-signed trust.
DEFAULT_PRODUCTION_TRUST_POLICY = CaptureTrustPolicy(
    policy_version="traceguard_capture_trust_policy_v1",
    trusted_signers=[],
    require_signature=True,
    allow_self_asserted_signer=False,
    allow_test_trust_roots=False,
    require_non_expired_anchor=True,
)


class AttestationVerificationResult(StrictModel):
    """Structured result of detached capture attestation & trust-policy evaluation."""

    valid: bool
    signature_valid: bool = False
    trust_policy_satisfied: bool = False
    recommended_status: ArtifactAuthenticityStatus
    failure_code: str = ""
    reason: str
    payload: CaptureAttestationPayload | None = None
    matched_anchor_key_id: str = ""


def dsse_pae(payload_type: str, payload_bytes: bytes) -> bytes:
    """Standard DSSE Pre-Authentication Encoding (PAE v1)."""
    pt_b = payload_type.encode("utf-8")
    return b" ".join(
        [
            b"DSSEv1",
            str(len(pt_b)).encode("ascii"),
            pt_b,
            str(len(payload_bytes)).encode("ascii"),
            payload_bytes,
        ]
    )


def canonical_payload_bytes(payload: CaptureAttestationPayload) -> bytes:
    """Deterministic canonical UTF-8 JSON representation of CaptureAttestationPayload."""
    serialized = json.dumps(
        payload.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return serialized.encode("utf-8")


def public_key_pem_to_key_id(public_key_pem: str) -> str:
    """Derive deterministic `sha256:<hex64>` key ID from SPKI public key PEM."""
    pub = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
    if not isinstance(pub, Ed25519PublicKey):
        raise ValueError("Unsupported public key type; Ed25519 required")
    der = pub.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return f"sha256:{hashlib.sha256(der).hexdigest()}"


def _parse_iso_dt(raw: str) -> datetime | None:
    s = raw.strip()
    if not s:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)
    except ValueError:
        return None


def _is_test_only_identity(identity: str) -> bool:
    low = identity.strip().lower()
    return low.endswith(".test.invalid") or low.endswith(".invalid") or "test-only" in low


@dataclass(frozen=True)
class CaptureSigner:
    """In-memory Ed25519 signer for authenticated capture acquisition (never committed to repo)."""

    private_key: Ed25519PrivateKey
    signer_identity: str
    is_test_only: bool = True
    valid_from: str = ""
    valid_until: str = ""

    @property
    def public_key_pem(self) -> str:
        """Export SPKI public key PEM cleanly without exposing private key material."""
        return (
            self.private_key.public_key()
            .public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            .decode("utf-8")
        )

    @property
    def key_id(self) -> str:
        """SHA-256 fingerprint of canonical SPKI DER public key."""
        return public_key_pem_to_key_id(self.public_key_pem)

    def to_trust_anchor(self) -> CaptureTrustAnchor:
        """Build a public-only CaptureTrustAnchor entry for verification policies."""
        return CaptureTrustAnchor(
            key_id=self.key_id,
            signer_identity=self.signer_identity,
            public_key_pem=self.public_key_pem,
            allowed_algorithms=("Ed25519",),
            valid_from=self.valid_from,
            valid_until=self.valid_until,
            revoked=False,
            is_test_only=self.is_test_only,
        )


def generate_ephemeral_test_signer(
    signer_identity: str = "ephemeral-capture@traceguard.test.invalid",
    *,
    valid_from: str = "",
    valid_until: str = "",
) -> tuple[CaptureSigner, CaptureTrustPolicy]:
    """Generate a runtime-only Ed25519 test keypair and matching explicit test trust policy."""
    priv = Ed25519PrivateKey.generate()
    signer = CaptureSigner(
        private_key=priv,
        signer_identity=signer_identity,
        is_test_only=True,
        valid_from=valid_from,
        valid_until=valid_until,
    )
    policy = CaptureTrustPolicy(
        policy_version="traceguard_test_trust_policy_v1",
        trusted_signers=[signer.to_trust_anchor()],
        require_signature=True,
        allow_self_asserted_signer=False,
        allow_test_trust_roots=True,
        require_non_expired_anchor=True,
    )
    return signer, policy


def sign_capture_attestation(
    payload: CaptureAttestationPayload,
    signer: CaptureSigner,
) -> DetachedCaptureAttestation:
    """Create a standard DSSE v1 Ed25519 detached attestation envelope for a capture payload."""
    if payload.signer_identity != signer.signer_identity or payload.key_id != signer.key_id:
        raise ValueError(
            "Attestation payload signer_identity/key_id must match signing key identity"
        )
    raw_payload = canonical_payload_bytes(payload)
    pae = dsse_pae(DSSE_PAYLOAD_TYPE, raw_payload)
    sig = signer.private_key.sign(pae)
    return DetachedCaptureAttestation(
        envelope_version="dsse_v1",
        payload_type=DSSE_PAYLOAD_TYPE,
        payload_base64=base64.b64encode(raw_payload).decode("ascii"),
        algorithm=SUPPORTED_ALGORITHM,
        key_id=signer.key_id,
        signer_identity=signer.signer_identity,
        signature_base64=base64.b64encode(sig).decode("ascii"),
    )


def decode_attestation_payload(
    attestation: DetachedCaptureAttestation,
) -> tuple[CaptureAttestationPayload | None, bytes | None, str]:
    """Decode DSSE payload_base64 strictly and validate CaptureAttestationPayload schema."""
    try:
        raw_payload = base64.b64decode(attestation.payload_base64.encode("ascii"), validate=True)
    except Exception as exc:
        return None, None, f"Invalid base64 encoding in attestation payload: {exc}"
    try:
        obj = json.loads(raw_payload.decode("utf-8"))
        payload = CaptureAttestationPayload.model_validate(obj)
    except Exception as exc:
        return None, None, f"Malformed attestation payload JSON/schema: {exc}"
    return payload, raw_payload, ""


def verify_capture_attestation(
    attestation: DetachedCaptureAttestation,
    *,
    trust_policy: CaptureTrustPolicy = DEFAULT_PRODUCTION_TRUST_POLICY,
    reference_time: datetime | None = None,
) -> AttestationVerificationResult:
    """Verify DSSE Ed25519 signature, envelope framing, and trust policy strictly offline."""
    if attestation.envelope_version != "dsse_v1":
        return AttestationVerificationResult(
            valid=False,
            recommended_status=ArtifactAuthenticityStatus.CONTRADICTORY,
            failure_code="UNSUPPORTED_ENVELOPE",
            reason=f"Unsupported DSSE envelope version '{attestation.envelope_version}'",
        )
    if attestation.payload_type != DSSE_PAYLOAD_TYPE:
        return AttestationVerificationResult(
            valid=False,
            recommended_status=ArtifactAuthenticityStatus.CONTRADICTORY,
            failure_code="UNSUPPORTED_PAYLOAD_TYPE",
            reason=f"Unsupported DSSE payload type '{attestation.payload_type}'",
        )
    if attestation.algorithm != SUPPORTED_ALGORITHM:
        return AttestationVerificationResult(
            valid=False,
            recommended_status=ArtifactAuthenticityStatus.CONTRADICTORY,
            failure_code="UNSUPPORTED_ALGORITHM",
            reason=f"Unsupported signature algorithm '{attestation.algorithm}'; Ed25519 required",
        )

    payload, raw_payload, dec_err = decode_attestation_payload(attestation)
    if payload is None or raw_payload is None:
        return AttestationVerificationResult(
            valid=False,
            recommended_status=ArtifactAuthenticityStatus.CONTRADICTORY,
            failure_code="MALFORMED_PAYLOAD",
            reason=dec_err,
        )
    if payload.attestation_schema_version != SUPPORTED_ATTESTATION_SCHEMA:
        return AttestationVerificationResult(
            valid=False,
            recommended_status=ArtifactAuthenticityStatus.CONTRADICTORY,
            failure_code="UNSUPPORTED_SCHEMA_VERSION",
            reason=f"Unsupported attestation schema '{payload.attestation_schema_version}'",
            payload=payload,
        )
    if (
        payload.key_id != attestation.key_id
        or payload.signer_identity != attestation.signer_identity
    ):
        return AttestationVerificationResult(
            valid=False,
            recommended_status=ArtifactAuthenticityStatus.CONTRADICTORY,
            failure_code="SIGNER_MISMATCH_IN_ENVELOPE",
            reason="Envelope signer_identity/key_id disagrees with signed payload",
            payload=payload,
        )

    matched_anchor: CaptureTrustAnchor | None = None
    for anc in trust_policy.trusted_signers:
        if anc.key_id == attestation.key_id and anc.signer_identity == attestation.signer_identity:
            matched_anchor = anc
            break

    if matched_anchor is None:
        return AttestationVerificationResult(
            valid=False,
            recommended_status=ArtifactAuthenticityStatus.UNAUTHENTICATED,
            failure_code="UNTRUSTED_SIGNER",
            reason=(
                f"Attestation signer '{attestation.signer_identity}' "
                f"({attestation.key_id[:19]}) is not in CaptureTrustPolicy"
            ),
            payload=payload,
        )
    if (
        matched_anchor.is_test_only or _is_test_only_identity(matched_anchor.signer_identity)
    ) and not trust_policy.allow_test_trust_roots:
        return AttestationVerificationResult(
            valid=False,
            recommended_status=ArtifactAuthenticityStatus.UNAUTHENTICATED,
            failure_code="TEST_KEY_REJECTED_BY_POLICY",
            reason="Test-only trust anchor is rejected by production CaptureTrustPolicy",
            payload=payload,
            matched_anchor_key_id=matched_anchor.key_id,
        )
    if matched_anchor.revoked:
        return AttestationVerificationResult(
            valid=False,
            recommended_status=ArtifactAuthenticityStatus.CONTRADICTORY,
            failure_code="SIGNER_REVOKED",
            reason=f"Trusted signer '{matched_anchor.key_id[:19]}' is revoked",
            payload=payload,
            matched_anchor_key_id=matched_anchor.key_id,
        )
    if attestation.algorithm not in matched_anchor.allowed_algorithms:
        return AttestationVerificationResult(
            valid=False,
            recommended_status=ArtifactAuthenticityStatus.CONTRADICTORY,
            failure_code="ALGORITHM_NOT_ALLOWED",
            reason=f"Algorithm '{attestation.algorithm}' not permitted by trust anchor",
            payload=payload,
            matched_anchor_key_id=matched_anchor.key_id,
        )

    try:
        derived_key_id = public_key_pem_to_key_id(matched_anchor.public_key_pem)
        pub_key = serialization.load_pem_public_key(matched_anchor.public_key_pem.encode("utf-8"))
        if not isinstance(pub_key, Ed25519PublicKey) or derived_key_id != matched_anchor.key_id:
            return AttestationVerificationResult(
                valid=False,
                recommended_status=ArtifactAuthenticityStatus.CONTRADICTORY,
                failure_code="ANCHOR_KEY_ID_MISMATCH",
                reason="Trust anchor public_key_pem fingerprint disagrees with declared key_id",
                payload=payload,
                matched_anchor_key_id=matched_anchor.key_id,
            )
    except Exception as exc:
        return AttestationVerificationResult(
            valid=False,
            recommended_status=ArtifactAuthenticityStatus.CONTRADICTORY,
            failure_code="INVALID_TRUST_ANCHOR_KEY",
            reason=f"Invalid trust anchor public key PEM: {exc}",
            payload=payload,
            matched_anchor_key_id=matched_anchor.key_id,
        )

    now_dt = reference_time or datetime.now(UTC)
    if trust_policy.require_non_expired_anchor:
        vf = _parse_iso_dt(matched_anchor.valid_from)
        vu = _parse_iso_dt(matched_anchor.valid_until)
        if vf is not None and now_dt < vf:
            return AttestationVerificationResult(
                valid=False,
                recommended_status=ArtifactAuthenticityStatus.UNAUTHENTICATED,
                failure_code="TRUST_ANCHOR_NOT_YET_VALID",
                reason=f"Trust anchor not valid until {matched_anchor.valid_from}",
                payload=payload,
                matched_anchor_key_id=matched_anchor.key_id,
            )
        if vu is not None and now_dt > vu:
            return AttestationVerificationResult(
                valid=False,
                recommended_status=ArtifactAuthenticityStatus.UNAUTHENTICATED,
                failure_code="TRUST_ANCHOR_EXPIRED",
                reason=f"Trust anchor expired at {matched_anchor.valid_until}",
                payload=payload,
                matched_anchor_key_id=matched_anchor.key_id,
            )

    try:
        sig_bytes = base64.b64decode(attestation.signature_base64.encode("ascii"), validate=True)
    except Exception as exc:
        return AttestationVerificationResult(
            valid=False,
            recommended_status=ArtifactAuthenticityStatus.CONTRADICTORY,
            failure_code="MALFORMED_SIGNATURE_BASE64",
            reason=f"Invalid base64 signature encoding: {exc}",
            payload=payload,
            matched_anchor_key_id=matched_anchor.key_id,
        )
    if len(sig_bytes) != 64:
        return AttestationVerificationResult(
            valid=False,
            recommended_status=ArtifactAuthenticityStatus.CONTRADICTORY,
            failure_code="INVALID_SIGNATURE_LENGTH",
            reason=f"Ed25519 signature must be 64 bytes, got {len(sig_bytes)}",
            payload=payload,
            matched_anchor_key_id=matched_anchor.key_id,
        )

    pae = dsse_pae(attestation.payload_type, raw_payload)
    try:
        pub_key.verify(sig_bytes, pae)
    except InvalidSignature:
        return AttestationVerificationResult(
            valid=False,
            recommended_status=ArtifactAuthenticityStatus.CONTRADICTORY,
            failure_code="INVALID_SIGNATURE",
            reason="Cryptographic Ed25519 signature verification failed",
            payload=payload,
            matched_anchor_key_id=matched_anchor.key_id,
        )

    return AttestationVerificationResult(
        valid=True,
        signature_valid=True,
        trust_policy_satisfied=True,
        recommended_status=ArtifactAuthenticityStatus.AUTHENTICATED,
        reason=(
            f"Verified DSSE Ed25519 capture attestation from trusted signer "
            f"'{matched_anchor.signer_identity}' ({matched_anchor.key_id[:19]})"
        ),
        payload=payload,
        matched_anchor_key_id=matched_anchor.key_id,
    )
