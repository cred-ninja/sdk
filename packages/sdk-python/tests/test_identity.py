"""Cred Python SDK — Identity tests."""

import base64
import json
import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from cred import (
    AgentIdentity,
    CRED_PUBLIC_KEY_HEX,
    generate_agent_identity,
    verify_delegation_receipt,
)


class TestGenerateAgentIdentity:
    def test_returns_valid_did_key_string(self):
        identity = generate_agent_identity()
        assert identity.did.startswith("did:key:z")

    def test_exports_private_key_hex(self):
        identity = generate_agent_identity()
        exported = identity.export()
        assert exported["did"] == identity.did
        assert len(exported["private_key_hex"]) == 64

    def test_round_trips_through_export(self):
        identity = generate_agent_identity()
        imported = AgentIdentity.from_export(identity.export())
        assert imported.did == identity.did
        assert imported.public_key == identity.public_key


class TestVerifyDelegationReceipt:
    agent_did = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"

    def test_returns_false_for_empty_receipt(self):
        assert verify_delegation_receipt("", expected_did=self.agent_did, cred_public_key="00" * 32) is False

    def test_returns_false_for_invalid_receipt_with_pinned_public_key(self):
        header = _b64url_json({"alg": "EdDSA", "typ": "JWT"})
        payload = _b64url_json({"sub": self.agent_did})
        receipt = f"{header}.{payload}.sig"
        assert verify_delegation_receipt(receipt, expected_did=self.agent_did) is False

    @pytest.mark.parametrize("config,valid", [
        pytest.param({}, True, id="default"),
        pytest.param({"accepted_algs": ["EdDSA"]}, True, id="explicit EdDSA"),
        pytest.param({"accepted_algs": []}, False, id="empty"),
        pytest.param({"accepted_algs": ["ES256"]}, False, id="unsupported"),
        pytest.param({"accepted_algs": ["EdDSA", "ES256"]}, False, id="mixed"),
        pytest.param({"accepted_algs": ["EdDSA", "EdDSA"]}, False, id="duplicate"),
        pytest.param({"accepted_algs": [0]}, False, id="non-string entry"),
        pytest.param({"accepted_algs": "EdDSA"}, False, id="bare string"),
        pytest.param({"accepted_algs": None}, False, id="null"),
    ])
    def test_verifies_signed_receipt_with_algorithm_configuration(self, config, valid):
        private_key = Ed25519PrivateKey.generate()
        public_key = private_key.public_key()
        public_key_hex = public_key.public_bytes(Encoding.Raw, PublicFormat.Raw).hex()

        header = _b64url_json({"alg": "EdDSA", "typ": "JWT"})
        payload = _b64url_json({
            "iss": "did:web:cred.ninja",
            "sub": self.agent_did,
            "iat": int(time.time()),
            "service": "google",
            "scopes": ["calendar.read"],
            "userId": "user_hash_123",
            "appClientId": "app_xxx",
        })
        signature = private_key.sign(f"{header}.{payload}".encode("utf-8"))
        receipt = f"{header}.{payload}.{_b64url_bytes(signature)}"

        assert verify_delegation_receipt(
            receipt,
            expected_did=self.agent_did,
            cred_public_key=public_key_hex,
            **config,
        ) is valid

    def test_draft02_layout_reads_the_agent_from_act_sub(self):
        private_key = Ed25519PrivateKey.generate()
        public_key_hex = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()

        def signed(claims):
            header = _b64url_json({"alg": "EdDSA", "kid": "k1", "typ": "JWT"})
            payload = _b64url_json({"iss": "did:web:cred.ninja", "iat": 1234567890, **claims})
            signature = private_key.sign(f"{header}.{payload}".encode("utf-8"))
            return f"{header}.{payload}.{_b64url_bytes(signature)}"

        ok = signed({"sub": "user_1", "client_id": self.agent_did, "act": {"sub": self.agent_did}})
        assert verify_delegation_receipt(ok, expected_did=self.agent_did, cred_public_key=public_key_hex) is True
        mismatch = signed({"sub": "user_1", "client_id": self.agent_did, "act": {"sub": "did:key:z6MkOther"}})
        assert verify_delegation_receipt(mismatch, expected_did=self.agent_did, cred_public_key=public_key_hex) is False
        principal_as_agent = signed({"sub": self.agent_did, "client_id": "did:key:z6MkOther", "act": {"sub": "did:key:z6MkOther"}})
        assert verify_delegation_receipt(principal_as_agent, expected_did=self.agent_did, cred_public_key=public_key_hex) is False

    def test_exported_public_key_constant_is_real_hex(self):
        assert CRED_PUBLIC_KEY_HEX != "PLACEHOLDER_REPLACE_BEFORE_LAUNCH" and len(CRED_PUBLIC_KEY_HEX) == 64


def _b64url_json(payload: dict[str, object]) -> str:
    return _b64url_bytes(json.dumps(payload, separators=(",", ":")).encode("utf-8"))


def _b64url_bytes(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("utf-8").rstrip("=")


@pytest.mark.parametrize("data,encoded", [
    (b"", ""),
    (b"\x00", "1"),
    (b"\x00\x00", "11"),
    (b"\x00\x01", "12"),
    (b"\xff", "5Q"),
    (b"hello world", "StV1DL6CwTryKyV"),
])
def test_base58_encoding_vectors(data, encoded):
    from cred.identity import _encode_base58

    assert _encode_base58(data) == encoded
