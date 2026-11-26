"""Public tests for the certificate binding helpers."""

import hashlib

from mtlsbind import (
    bind_batch,
    bind_token,
    check_binding,
    fingerprint,
    revoke_on_change,
)


def _cert(public_key: bytes, subject: str = "alice") -> dict:
    return {
        "public_key": public_key,
        "subject": subject,
        "not_before": 500,
        "not_after": 2500,
    }


def _sha256(public_key: bytes) -> str:
    return hashlib.sha256(public_key).hexdigest()


def _claims(fingerprint_value: str, subject: str = "alice", token_id: str = "t-1") -> dict:
    return {
        "sub": subject,
        "jti": token_id,
        "iat": 1000,
        "exp": 2000,
        "cnf": {"fingerprint": fingerprint_value, "algorithm": "sha256"},
    }


def test_fingerprint_is_full_public_key_digest():
    public_key = b"public-key-alpha"
    assert fingerprint(_cert(public_key)) == _sha256(public_key)
    assert len(fingerprint(_cert(public_key))) == 64


def test_bind_token_writes_certificate_binding():
    cert = _cert(b"public-key-alpha")
    original = {"sub": "alice", "jti": "t-1", "iat": 1000, "exp": 2000}

    bound = bind_token(original, cert)

    assert "cnf" in bound
    assert bound["cnf"]["fingerprint"] == fingerprint(cert)
    assert bound["cnf"]["algorithm"] == "sha256"
    assert "cnf" not in original


def test_check_binding_matches_only_the_bound_certificate():
    cert = _cert(b"public-key-alpha")
    other = _cert(b"public-key-beta", subject="bob")
    claims = bind_token(
        {"sub": "alice", "jti": "t-1", "iat": 1000, "exp": 2000}, cert
    )

    assert check_binding(claims, cert) is True
    assert check_binding(claims, other) is False


def test_revoke_on_change_invalidates_previous_tokens():
    store = {
        "alice": {
            "fingerprint": _sha256(b"old-key"),
            "epoch": 1,
            "tokens": {"t-1": {"sub": "alice"}, "t-2": {"sub": "alice"}},
            "revoked": [],
            "updated_at": 10,
        }
    }

    summary = revoke_on_change(store, "alice", _sha256(b"new-key"), 20)

    assert summary["changed"] is True
    assert set(summary["revoked"]) == {"t-1", "t-2"}
    assert store["alice"]["fingerprint"] == _sha256(b"new-key")


def test_batch_requests_are_validated_independently():
    alpha = _cert(b"public-key-alpha", subject="alice")
    beta = _cert(b"public-key-beta", subject="bob")
    requests = [
        {"claims": _claims(_sha256(b"public-key-alpha"), "alice", "t-1"), "cert": alpha},
        {"claims": _claims(_sha256(b"public-key-beta"), "bob", "t-2"), "cert": beta},
    ]

    batch = bind_batch(requests, {}, 1500)

    assert [item["ok"] for item in batch["results"]] == [True, True]
    assert batch["all_ok"] is True
    assert batch["ok_count"] == 2