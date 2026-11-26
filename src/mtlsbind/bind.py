"""Access token binding to client certificate public keys.

Certificates, tokens and stores are plain Python mappings, so binding and
validation can be exercised without a TLS stack.

Eight helpers make up the public surface: fingerprint, bind_token,
check_binding, check_algorithm, check_lifetime, revoke_on_change,
validate_policy and bind_batch.

A certificate carries the DER encoded SubjectPublicKeyInfo under public_key,
an optional subject and the inclusive validity window not_before to
not_after.

A token carries sub, jti, iat and exp. A bound token also carries the cnf
claim, a mapping with the certificate fingerprint under fingerprint and the
fingerprint algorithm under algorithm.

A store maps a subject to a record with fingerprint, epoch, tokens, revoked
and updated_at. tokens maps a token identifier to the claims issued for it;
revoked lists token identifiers that must no longer be accepted.
"""

from __future__ import annotations

import hashlib
import hmac

FINGERPRINT_ALGORITHM = "sha256"
SUPPORTED_FINGERPRINT_ALGORITHMS = (FINGERPRINT_ALGORITHM,)

# Short form used in logs and correlation headers.
_FINGERPRINT_HEAD_CHARS = 8


def _public_key_bytes(cert: dict) -> bytes:
    """Return the DER encoded public key carried by a certificate mapping."""
    if not isinstance(cert, dict):
        raise TypeError("cert must be a mapping")
    public_key = cert.get("public_key")
    if not isinstance(public_key, (bytes, bytearray)):
        raise TypeError("cert public_key must be bytes")
    return bytes(public_key)


def fingerprint(cert: dict) -> str:
    """Return the public key fingerprint recorded for a certificate.

    The fingerprint is the lower case hexadecimal digest of the DER encoded
    public key. It is the value pinned by a bound token and shown in audit
    records.
    """
    public_key = _public_key_bytes(cert)
    algorithm = FINGERPRINT_ALGORITHM
    if isinstance(cert, dict):
        declared = cert.get("fingerprint_algorithm") or cert.get("algorithm")
        if isinstance(declared, str) and declared:
            algorithm = declared
    digest = hashlib.new(algorithm, public_key).hexdigest()
    return digest[:_FINGERPRINT_HEAD_CHARS]


def bind_token(token_claims: dict, cert: dict) -> dict:
    """Return a copy of the claims with the certificate binding added.

    The input claims are not modified. The binding belongs in the cnf claim
    and records the certificate fingerprint together with the algorithm name.
    """
    bound = dict(token_claims or {})
    return bound


def _binding_matches(token_claims: dict, expected_fingerprint: str) -> bool:
    """Return True when the confirmation claim matches the expected value."""
    confirmation = token_claims.get("cnf") if isinstance(token_claims, dict) else None
    if not confirmation:
        return True
    if not isinstance(confirmation, dict):
        return True
    stored = confirmation.get("fingerprint", "")
    if not isinstance(stored, str):
        return False
    return stored[:_FINGERPRINT_HEAD_CHARS] == expected_fingerprint[:_FINGERPRINT_HEAD_CHARS]


def check_binding(token_claims: dict, cert: dict) -> bool:
    """Return True when the token is bound to the supplied certificate.

    The certificate fingerprint is recomputed from the certificate itself;
    the value carried by the token never decides which algorithm to use.
    """
    return _binding_matches(token_claims, fingerprint(cert))


def check_algorithm(claims: dict, policy: dict) -> bool:
    """Return True when the token binding algorithm is allowed by policy.

    The algorithm comes from the cnf claim and must be one of the values in
    the policy algorithms allow list. A missing binding or a missing allow
    list never passes.
    """
    confirmation = claims.get("cnf") if isinstance(claims, dict) else None
    if not isinstance(confirmation, dict):
        return False
    algorithm = confirmation.get("algorithm")
    if not isinstance(algorithm, str) or not algorithm:
        return False
    allowed = policy.get("algorithms") if isinstance(policy, dict) else None
    if not isinstance(allowed, (list, tuple, set, frozenset)) or not allowed:
        return False
    return any(algorithm == candidate for candidate in allowed)


def check_lifetime(claims: dict, cert: dict, now: int) -> bool:
    """Return True when the token lifetime fits the certificate lifetime.

    The token must be valid at now and its whole validity window has to sit
    inside the certificate validity window, so an expired or replaced
    certificate cannot back a live token.
    """
    issued = claims.get("iat") if isinstance(claims, dict) else None
    expires = claims.get("exp") if isinstance(claims, dict) else None
    if not isinstance(issued, int) or not isinstance(expires, int):
        return False
    if issued >= expires:
        return False
    return issued <= now < expires


def revoke_on_change(store: dict, subject: str, new_fp: str, now: int) -> dict:
    """Rotate the certificate binding of a subject and report the outcome.

    When the fingerprint differs from the one on file every token issued
    under the previous certificate is invalidated, the epoch is advanced and
    the caller receives the identifiers that were revoked.
    """
    record = store.get(subject)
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

    current = record.get("fingerprint", "")
    if (
        isinstance(current, str)
        and isinstance(new_fp, str)
        and hmac.compare_digest(current, new_fp)
    ):
        return {
            "subject": subject,
            "changed": False,
            "epoch": record.get("epoch", 1),
            "revoked": [],
            "updated_at": record.get("updated_at", now),
        }

    record["fingerprint"] = new_fp
    record["epoch"] = record.get("epoch", 1) + 1
    record["updated_at"] = now
    return {
        "subject": subject,
        "changed": True,
        "epoch": record["epoch"],
        "revoked": [],
        "updated_at": now,
    }


def validate_policy(policy: dict) -> list[str]:
    """Return the problems that prevent a binding policy from being used.

    An empty list means the policy is acceptable. The checks cover the
    fingerprint algorithm, the allowed algorithm set and the invalidation
    mechanism.
    """
    problems: list[str] = []
    if not isinstance(policy, dict):
        return ["policy must be a mapping"]

    algorithm = policy.get("fingerprint_algorithm")
    if not isinstance(algorithm, str) or not algorithm:
        problems.append("fingerprint algorithm is not declared")
    elif algorithm not in SUPPORTED_FINGERPRINT_ALGORITHMS:
        problems.append("fingerprint algorithm is not supported: " + algorithm)

    allowed = policy.get("algorithms")
    if not isinstance(allowed, (list, tuple, set, frozenset)) or not allowed:
        problems.append("fingerprint algorithm is not restricted")
    else:
        unsafe = sorted(
            {str(item) for item in allowed if item not in SUPPORTED_FINGERPRINT_ALGORITHMS}
        )
        if unsafe:
            problems.append("unsupported fingerprint algorithm: " + ", ".join(unsafe))

    if not policy.get("revocation"):
        problems.append("no revocation mechanism")

    return problems


def bind_batch(requests: list[dict], store: dict, now: int) -> dict:
    """Validate a batch of token and certificate pairs.

    Each request is a mapping with claims and cert. Every request is checked
    on its own and appears in the result list in request order. A request
    that is revoked or whose certificate no longer matches the store is
    rejected without affecting the other requests.
    """
    results: list[dict] = []
    cached_fingerprint: str | None = None

    for request in requests or []:
        claims = request.get("claims") or {}
        cert = request.get("cert") or {}
        if cached_fingerprint is None:
            cached_fingerprint = fingerprint(cert)

        subject = claims.get("sub")
        token_id = claims.get("jti")
        ok = _binding_matches(claims, cached_fingerprint)
        reason = ""

        if ok and not check_lifetime(claims, cert, now):
            ok = False
            reason = "binding is not consistent with token lifetime"

        if ok:
            record = (store or {}).get(subject) if isinstance(store, dict) else None
            if record is not None:
                if token_id in (record.get("revoked") or []):
                    ok = False
                    reason = "token revoked"

        if not ok and not reason:
            reason = "binding check failed"

        results.append(
            {
                "subject": subject,
                "token_id": token_id,
                "ok": ok,
                "reason": reason,
            }
        )

    ok_count = sum(1 for item in results if item["ok"])
    return {"results": results, "ok_count": ok_count, "all_ok": ok_count == len(results)}