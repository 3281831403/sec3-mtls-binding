"""Access token binding to client certificate public keys.

Certificates, tokens and stores are plain Python mappings, so binding and
validation can be exercised without a TLS stack.

Eight helpers make up the public surface: fingerprint, bind_token,
check_binding, check_algorithm, check_lifetime, revoke_on_change,
validate_policy and bind_batch.
"""

from __future__ import annotations

import hashlib
import hmac

FINGERPRINT_ALGORITHM = "sha256"
SUPPORTED_FINGERPRINT_ALGORITHMS = (FINGERPRINT_ALGORITHM,)


def _is_int(value: object) -> bool:
    """Return True for genuine integer timestamps (booleans are not times)."""
    return isinstance(value, int) and not isinstance(value, bool)


def _public_key_bytes(cert: dict) -> bytes:
    """Return the DER encoded public key carried by a certificate mapping."""
    if not isinstance(cert, dict):
        raise TypeError("cert must be a mapping")
    public_key = cert.get("public_key")
    if not isinstance(public_key, (bytes, bytearray)):
        raise TypeError("cert public_key must be bytes")
    return bytes(public_key)


def _constant_time_equal(left: object, right: object) -> bool:
    """Compare two ASCII hex strings without leaking a byte-by-byte signal."""
    if not isinstance(left, str) or not isinstance(right, str):
        return False
    try:
        return hmac.compare_digest(left, right)
    except TypeError:
        # compare_digest rejects non-ASCII strings; such a value cannot be the
        # canonical ASCII hex fingerprint and must not raise into validation.
        return False


def fingerprint(cert: dict) -> str:
    """Return the complete, controlled-algorithm public key fingerprint.

    The value is the lower-case hexadecimal SHA-256 digest of the DER encoded
    public key. Algorithm declarations carried by a certificate or request are
    deliberately ignored, and the digest is never truncated.
    """
    public_key = _public_key_bytes(cert)
    return hashlib.new(FINGERPRINT_ALGORITHM, public_key).hexdigest()


def bind_token(token_claims: dict, cert: dict) -> dict:
    """Return a new claims mapping with the certificate binding in ``cnf``."""
    bound = dict(token_claims or {})
    bound["cnf"] = {
        "fingerprint": fingerprint(cert),
        "algorithm": FINGERPRINT_ALGORITHM,
    }
    return bound


def _binding_matches(token_claims: object, expected_fingerprint: str) -> bool:
    """Fail closed unless the complete stored fingerprint matches."""
    if not isinstance(token_claims, dict):
        return False

    confirmation = token_claims.get("cnf")
    if not isinstance(confirmation, dict):
        return False

    stored = confirmation.get("fingerprint")
    if not isinstance(stored, str) or not stored:
        return False

    return _constant_time_equal(stored, expected_fingerprint)


def check_binding(token_claims: dict, cert: dict) -> bool:
    """Check a token's complete fingerprint against a presented certificate."""
    try:
        expected_fingerprint = fingerprint(cert)
    except (TypeError, ValueError):
        return False
    return _binding_matches(token_claims, expected_fingerprint)


def check_algorithm(claims: dict, policy: dict) -> bool:
    """Return whether the ``cnf`` algorithm is in the policy allow list."""
    if not isinstance(claims, dict) or not isinstance(policy, dict):
        return False

    confirmation = claims.get("cnf")
    if not isinstance(confirmation, dict):
        return False

    algorithm = confirmation.get("algorithm")
    if not isinstance(algorithm, str) or not algorithm:
        return False

    allowed = policy.get("algorithms")
    if not isinstance(allowed, (list, tuple, set, frozenset)) or not allowed:
        return False

    return any(
        _constant_time_equal(algorithm, candidate) if isinstance(candidate, str) else False
        for candidate in allowed
    )


def check_lifetime(claims: dict, cert: dict, now: int) -> bool:
    """Check that now is inside the token and the token fits the cert window."""
    if not isinstance(claims, dict) or not isinstance(cert, dict):
        return False
    if not _is_int(now):
        return False

    issued = claims.get("iat")
    expires = claims.get("exp")
    if not _is_int(issued) or not _is_int(expires):
        return False
    assert isinstance(issued, int) and isinstance(expires, int)

    if issued >= expires:
        return False
    if not (issued <= now < expires):
        return False

    not_before = cert.get("not_before")
    not_after = cert.get("not_after")
    if not _is_int(not_before) or not _is_int(not_after):
        return False
    assert isinstance(not_before, int) and isinstance(not_after, int)

    if not_before > not_after:
        return False

    # The whole token validity interval must be covered by the inclusive
    # certificate validity interval. exp is the token's exclusive endpoint.
    return not_before <= issued and expires <= not_after


def revoke_on_change(store: dict, subject: str, new_fp: str, now: int) -> dict:
    """Rotate a subject fingerprint and revoke tokens under the old cert."""
    record = store.get(subject) if isinstance(store, dict) else None

    if record is None:
        store[subject] = {
            "fingerprint": new_fp,
            "epoch": 1,
            "tokens": {},
            "revoked": [],
            "updated_at": now,
        }
        return {
            "subject": subject,
            "changed": False,
            "epoch": 1,
            "revoked": [],
            "updated_at": now,
        }

    if not isinstance(record, dict):
        record = {}
        store[subject] = record

    current = record.get("fingerprint", "")
    if _constant_time_equal(current, new_fp):
        return {
            "subject": subject,
            "changed": False,
            "epoch": record.get("epoch", 1),
            "revoked": [],
            "updated_at": record.get("updated_at", now),
        }

    previous_tokens = record.get("tokens")
    revoked_now = (
        list(previous_tokens.keys()) if isinstance(previous_tokens, dict) else []
    )

    revoked = record.get("revoked")
    if not isinstance(revoked, list):
        revoked = []
        record["revoked"] = revoked

    for token_id in revoked_now:
        if token_id not in revoked:
            revoked.append(token_id)

    # The fingerprint changed, so the previous active token map must not be
    # used as an active-token catalogue any more. IDs remain in ``revoked``.
    record["tokens"] = {}
    record["fingerprint"] = new_fp

    epoch = record.get("epoch", 1)
    record["epoch"] = epoch + 1 if _is_int(epoch) else 1
    record["updated_at"] = now

    return {
        "subject": subject,
        "changed": True,
        "epoch": record["epoch"],
        "revoked": revoked_now,
        "updated_at": now,
    }


def validate_policy(policy: dict) -> list[str]:
    """Return all policy problems; an empty list means the policy is usable."""
    if not isinstance(policy, dict):
        return ["policy must be a mapping"]

    problems: list[str] = []

    algorithm = policy.get("fingerprint_algorithm")
    if not isinstance(algorithm, str) or not algorithm:
        problems.append("fingerprint algorithm is not declared")
    elif algorithm not in SUPPORTED_FINGERPRINT_ALGORITHMS:
        problems.append("fingerprint algorithm is not supported: " + algorithm)

    allowed = policy.get("algorithms")
    if not isinstance(allowed, (list, tuple, set, frozenset)) or not allowed:
        problems.append("fingerprint algorithm is not restricted")
    else:
        unsupported = sorted(
            {
                str(candidate)
                for candidate in allowed
                if candidate not in SUPPORTED_FINGERPRINT_ALGORITHMS
            }
        )
        if unsupported:
            problems.append(
                "unsupported fingerprint algorithm: " + ", ".join(unsupported)
            )
        elif isinstance(algorithm, str) and algorithm not in allowed:
            problems.append("fingerprint algorithm is outside the allowed set")

    if not policy.get("require_binding"):
        problems.append("certificate binding is not required")

    if not policy.get("revocation"):
        problems.append("no revocation mechanism")

    return problems


def _batch_result(
    subject: object, token_id: object, ok: bool, reason: str
) -> dict:
    return {
        "subject": subject,
        "token_id": token_id,
        "ok": ok,
        "reason": reason,
    }


def _evaluate_batch_request(request: object, store: dict, now: int) -> dict:
    """Validate one request. Exceptions become failures so batches stay isolated."""
    subject = None
    token_id = None

    try:
        if not isinstance(request, dict):
            raise ValueError("request must be a mapping")

        claims = request.get("claims")
        cert = request.get("cert")
        if not isinstance(claims, dict) or not isinstance(cert, dict):
            raise ValueError("request must carry claims and cert mappings")

        subject = claims.get("sub")
        token_id = claims.get("jti")

        # Compute this request's fingerprint exactly once. Never cache it in a
        # shared variable: each certificate has its own public key digest.
        try:
            expected_fingerprint = fingerprint(cert)
        except (TypeError, ValueError):
            return _batch_result(
                subject, token_id, False, "binding check failed"
            )

        if not _binding_matches(claims, expected_fingerprint):
            return _batch_result(
                subject, token_id, False, "binding check failed"
            )

        if not check_lifetime(claims, cert, now):
            return _batch_result(
                subject,
                token_id,
                False,
                "binding is not consistent with token lifetime",
            )

        record = store.get(subject) if isinstance(store, dict) else None
        if isinstance(record, dict):
            revoked = record.get("revoked")
            if isinstance(revoked, (list, tuple, set, frozenset)):
                if token_id in revoked:
                    return _batch_result(
                        subject, token_id, False, "token revoked"
                    )

            stored_fingerprint = record.get("fingerprint")
            if not _constant_time_equal(
                stored_fingerprint, expected_fingerprint
            ):
                return _batch_result(
                    subject,
                    token_id,
                    False,
                    "certificate does not match the stored binding",
                )

        return _batch_result(subject, token_id, True, "")

    except Exception as exc:  # One malformed item must never sink its neighbors.
        return _batch_result(
            subject, token_id, False, "request error: " + str(exc)
        )


def bind_batch(requests: list[dict], store: dict, now: int) -> dict:
    """Validate every request independently and preserve request order."""
    results = [
        _evaluate_batch_request(request, store, now)
        for request in (requests or [])
    ]
    ok_count = sum(1 for result in results if result["ok"])
    return {
        "results": results,
        "ok_count": ok_count,
        "all_ok": ok_count == len(results),
    }
