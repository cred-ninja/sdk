"""Cred Python SDK — DPoP proof (RFC 9449, Cred profile) tests.

Uses respx to mock httpx requests. No real network calls.
"""

import asyncio
import base64
import hashlib
import json
import time

import httpx
import pytest
import respx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from cred import AsyncCred, CanonicalJsonError, Cred, CredError, canonical_json, create_dpop_proof, generate_agent_identity

BASE_URL = "https://cred.example.com"
TOKEN = "cred_at_test_token"
HANDLE = "del_handle_abc"
DELEGATION_TOKEN = "eyJhbGciOiJFZERTQSJ9.eyJqdGkiOiJkZWxfaGFuZGxlX2FiYyJ9.c2lnbmF0dXJl"

HANDLE_RESPONSE = {
    "access_token": DELEGATION_TOKEN,
    "token_type": "DPoP",
    "cnf": {"jkt": "jkt_thumbprint"},
    "expires_in": 900,
    "service": "google",
    "user_id": "user_1",
    "scopes": ["calendar.readonly"],
    "delegation_id": HANDLE,
}
USE_RESPONSE = {"status": 200, "ok": True, "contentType": "application/json", "body": {}}


def b64url_decode(segment: str) -> bytes:
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def decode_proof(proof: str) -> tuple[dict, dict, bytes]:
    header_b64, claims_b64, signature_b64 = proof.split(".")
    return (
        json.loads(b64url_decode(header_b64)),
        json.loads(b64url_decode(claims_b64)),
        b64url_decode(signature_b64),
    )


def expected_ath(handle: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(handle.encode("ascii")).digest()).rstrip(b"=").decode("ascii")


def expected_cred_req(body: dict) -> str:
    digest = hashlib.sha256(canonical_json(body).encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


class TestCreateDpopProof:
    def test_header_carries_public_jwk_only(self):
        identity = generate_agent_identity()
        header, _, _ = decode_proof(create_dpop_proof(identity, "POST", f"{BASE_URL}/api/v1/delegate"))

        assert header["alg"] == "EdDSA"
        assert header["typ"] == "dpop+jwt"
        assert header["jwk"] == {
            "kty": "OKP",
            "crv": "Ed25519",
            "x": base64.urlsafe_b64encode(identity.public_key).rstrip(b"=").decode("ascii"),
        }
        assert "d" not in header["jwk"]

    def test_claims_name_the_request(self):
        identity = generate_agent_identity()
        before = int(time.time())
        _, claims, _ = decode_proof(create_dpop_proof(identity, "POST", f"{BASE_URL}/api/v1/delegate"))

        assert claims["htm"] == "POST"
        assert claims["htu"] == f"{BASE_URL}/api/v1/delegate"
        assert isinstance(claims["iat"], int)
        assert before <= claims["iat"] <= int(time.time())
        assert isinstance(claims["jti"], str) and claims["jti"]
        assert "ath" not in claims

    def test_ath_present_only_with_token(self):
        identity = generate_agent_identity()
        _, claims, _ = decode_proof(create_dpop_proof(identity, "POST", f"{BASE_URL}/api/v1/use", DELEGATION_TOKEN))

        assert claims["ath"] == expected_ath(DELEGATION_TOKEN)
        assert "=" not in claims["ath"]

    def test_jti_is_fresh_per_proof(self):
        identity = generate_agent_identity()
        first = decode_proof(create_dpop_proof(identity, "POST", f"{BASE_URL}/api/v1/use"))[1]
        second = decode_proof(create_dpop_proof(identity, "POST", f"{BASE_URL}/api/v1/use"))[1]
        assert first["jti"] != second["jti"]

    def test_encoding_is_compact_and_unpadded(self):
        identity = generate_agent_identity()
        proof = create_dpop_proof(identity, "POST", f"{BASE_URL}/api/v1/use", HANDLE)
        header_b64, claims_b64, signature_b64 = proof.split(".")

        assert "=" not in proof
        assert b" " not in b64url_decode(header_b64)
        assert b" " not in b64url_decode(claims_b64)
        assert len(b64url_decode(signature_b64)) == 64

    def test_signature_verifies_with_identity_public_key(self):
        identity = generate_agent_identity()
        proof = create_dpop_proof(identity, "POST", f"{BASE_URL}/api/v1/use", HANDLE)
        header_b64, claims_b64, _ = proof.split(".")
        _, _, signature = decode_proof(proof)

        Ed25519PublicKey.from_public_bytes(identity.public_key).verify(
            signature, f"{header_b64}.{claims_b64}".encode("ascii"),
        )

    def test_signature_does_not_verify_with_another_key(self):
        proof = create_dpop_proof(generate_agent_identity(), "POST", f"{BASE_URL}/api/v1/use")
        header_b64, claims_b64, _ = proof.split(".")
        _, _, signature = decode_proof(proof)

        with pytest.raises(InvalidSignature):
            Ed25519PublicKey.from_public_bytes(generate_agent_identity().public_key).verify(
                signature, f"{header_b64}.{claims_b64}".encode("ascii"),
            )

    def test_cred_req_present_only_with_request_body(self):
        identity = generate_agent_identity()
        body = {"delegation_id": HANDLE, "url": "https://api.example.com/x", "method": "GET"}
        _, with_body, _ = decode_proof(create_dpop_proof(identity, "POST", f"{BASE_URL}/api/v1/use", HANDLE, body))
        _, without_body, _ = decode_proof(create_dpop_proof(identity, "POST", f"{BASE_URL}/api/v1/use", HANDLE))

        assert with_body["cred_req"] == expected_cred_req(body)
        assert "cred_req" not in without_body

    def test_cred_req_does_not_depend_on_key_order(self):
        identity = generate_agent_identity()
        first = {"url": "https://api.example.com/x", "method": "GET", "delegation_id": HANDLE}
        second = {"delegation_id": HANDLE, "method": "GET", "url": "https://api.example.com/x"}
        claims_a = decode_proof(create_dpop_proof(identity, "POST", f"{BASE_URL}/api/v1/use", HANDLE, first))[1]
        claims_b = decode_proof(create_dpop_proof(identity, "POST", f"{BASE_URL}/api/v1/use", HANDLE, second))[1]
        assert claims_a["cred_req"] == claims_b["cred_req"]

    def test_rejects_request_body_without_jcs_form(self):
        with pytest.raises(CanonicalJsonError):
            create_dpop_proof(
                generate_agent_identity(), "POST", f"{BASE_URL}/api/v1/use", HANDLE,
                {"delegation_id": HANDLE, "body": {"n": float("nan")}},
            )

    def test_rejects_htu_with_query(self):
        with pytest.raises(ValueError, match="query or fragment"):
            create_dpop_proof(generate_agent_identity(), "POST", f"{BASE_URL}/api/v1/use?x=1")


class TestClientSendsDpop:
    @pytest.mark.parametrize("asynchronous", [False, True])
    @respx.mock
    def test_redeem_grant_signs_actor_token_and_dpop_with_recipient_key(self, asynchronous):
        identity = generate_agent_identity()
        endpoint = f"{BASE_URL}/api/v1/token"
        route = respx.post(endpoint).mock(return_value=httpx.Response(200, json=HANDLE_RESPONSE))

        async def redeem_async():
            async with AsyncCred(agent_token=TOKEN, base_url=BASE_URL) as cred:
                return await cred.redeem_delegation_grant("grant_fixture", agent_identity=identity)

        if asynchronous:
            result = asyncio.run(redeem_async())
        else:
            with Cred(agent_token=TOKEN, base_url=BASE_URL) as cred:
                result = cred.redeem_delegation_grant("grant_fixture", agent_identity=identity)

        assert result.token == DELEGATION_TOKEN
        assert result.jkt == HANDLE_RESPONSE["cnf"]["jkt"]
        request = route.calls[0].request
        assert request.headers["Authorization"] == f"Bearer {TOKEN}"
        body = json.loads(request.read())
        actor = body.pop("actor_token")
        assert body == {
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token": "grant_fixture",
            "subject_token_type": "urn:credninja:params:oauth:token-type:delegation-grant",
            "actor_token_type": "urn:ietf:params:oauth:token-type:jwt",
        }
        proof = request.headers["DPoP"]
        actor_header, actor_claims, _ = decode_proof(actor)
        proof_header, proof_claims, _ = decode_proof(proof)
        assert actor_header == {"typ": "JWT", "alg": "EdDSA"}
        assert actor_claims["iss"] == actor_claims["sub"] == identity.did
        assert actor_claims["aud"] == endpoint
        assert 0 < actor_claims["exp"] - actor_claims["iat"] <= 300
        assert proof_header["typ"] == "dpop+jwt"
        assert b64url_decode(proof_header["jwk"]["x"]) == identity.public_key
        assert proof_claims["htm"] == "POST"
        assert proof_claims["htu"] == endpoint
        assert actor_claims["jti"] != proof_claims["jti"]
        key = Ed25519PublicKey.from_public_bytes(identity.public_key)
        for jws in (actor, proof):
            header, claims, signature = jws.split(".")
            key.verify(b64url_decode(signature), f"{header}.{claims}".encode("ascii"))

    @pytest.mark.parametrize("asynchronous", [False, True])
    @respx.mock
    def test_delegate_handle_sends_agent_did_and_signed_proofs(self, asynchronous):
        identity = generate_agent_identity()
        endpoint = f"{BASE_URL}/api/v1/delegate"
        route = respx.post(endpoint).mock(return_value=httpx.Response(200, json=HANDLE_RESPONSE))
        params = dict(service="google", user_id="user_1", app_client_id="app_1", agent_identity=identity)

        async def delegate_async():
            async with AsyncCred(agent_token=TOKEN, base_url=BASE_URL) as cred:
                return await cred.delegate_handle(**params)

        if asynchronous:
            result = asyncio.run(delegate_async())
        else:
            with Cred(agent_token=TOKEN, base_url=BASE_URL) as cred:
                result = cred.delegate_handle(**params)

        assert result.token == DELEGATION_TOKEN
        request = route.calls[0].request
        body = json.loads(request.read())
        assert body["agent_did"] == identity.did
        assert body["client_assertion_type"] == "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
        assert request.headers["Authorization"] == f"Bearer {TOKEN}"
        proof = request.headers["DPoP"]
        assertion = body["client_assertion"]
        _, claims, _ = decode_proof(proof)
        assert claims["htm"] == "POST"
        assert claims["htu"] == endpoint
        assert "ath" not in claims
        assert "cred_req" not in claims
        header, actor, _ = decode_proof(assertion)
        assert header == {"typ": "JWT", "alg": "EdDSA"}
        assert actor["iss"] == actor["sub"] == identity.did
        assert actor["aud"] == endpoint
        assert actor["exp"] - actor["iat"] == 120
        assert actor["jti"] != claims["jti"]
        key = Ed25519PublicKey.from_public_bytes(identity.public_key)
        for jws in (assertion, proof):
            protected, payload, signature = jws.split(".")
            key.verify(b64url_decode(signature), f"{protected}.{payload}".encode("ascii"))

    @respx.mock
    def test_delegate_handle_accepts_matching_agent_did(self):
        identity = generate_agent_identity()
        route = respx.post(f"{BASE_URL}/api/v1/delegate").mock(return_value=httpx.Response(200, json=HANDLE_RESPONSE))

        with Cred(agent_token=TOKEN, base_url=BASE_URL) as cred:
            cred.delegate_handle(service="google", user_id="user_1", agent_did=identity.did, agent_identity=identity)

        assert json.loads(route.calls[0].request.read())["agent_did"] == identity.did

    def test_delegate_handle_rejects_mismatched_agent_did(self):
        identity = generate_agent_identity()
        with respx.mock:
            with Cred(agent_token=TOKEN, base_url=BASE_URL) as cred:
                with pytest.raises(CredError, match="different agents"):
                    cred.delegate_handle(
                        service="google",
                        user_id="user_1",
                        agent_did=generate_agent_identity().did,
                        agent_identity=identity,
                    )
            assert respx.calls.call_count == 0

    def test_delegate_handle_without_identity_raises_before_http(self):
        with respx.mock:
            with Cred(agent_token=TOKEN, base_url=BASE_URL) as cred:
                with pytest.raises(CredError) as exc:
                    cred.delegate_handle(service="google", user_id="user_1", agent_did="did:key:zLegacy")
            assert exc.value.code == "invalid_config"
            assert respx.calls.call_count == 0

    @respx.mock
    def test_use_sends_proof_bound_to_token(self):
        identity = generate_agent_identity()
        route = respx.post(f"{BASE_URL}/api/v1/use").mock(return_value=httpx.Response(200, json=USE_RESPONSE))

        with Cred(agent_token=TOKEN, base_url=BASE_URL) as cred:
            cred.use(DELEGATION_TOKEN, url="https://www.googleapis.com/calendar/v3/x", agent_identity=identity)

        request = route.calls[0].request
        _, claims, _ = decode_proof(request.headers["DPoP"])
        assert claims["htu"] == f"{BASE_URL}/api/v1/use"
        assert claims["ath"] == expected_ath(DELEGATION_TOKEN)
        sent = json.loads(request.read())
        assert claims["cred_req"] == expected_cred_req(sent)
        assert "delegation_id" not in sent
        assert request.headers["Authorization"] == f"DPoP {DELEGATION_TOKEN}"
        assert expected_ath(DELEGATION_TOKEN) == base64.urlsafe_b64encode(
            hashlib.sha256(DELEGATION_TOKEN.encode("ascii")).digest()
        ).rstrip(b"=").decode("ascii")

    @respx.mock
    def test_use_cred_req_covers_body_and_extra_headers(self):
        identity = generate_agent_identity()
        route = respx.post(f"{BASE_URL}/api/v1/use").mock(return_value=httpx.Response(200, json=USE_RESPONSE))

        with Cred(agent_token=TOKEN, base_url=BASE_URL) as cred:
            cred.use(
                DELEGATION_TOKEN,
                url="https://api.example.com/items",
                method="POST",
                body={"name": "caf\u00e9 \U0001F600", "qty": 2, "price": 0.1, "tags": []},
                extra_headers={"X-Test": "1"},
                agent_identity=identity,
            )

        request = route.calls[0].request
        sent = json.loads(request.read())
        assert sent == {
            "url": "https://api.example.com/items",
            "method": "POST",
            "body": {"name": "caf\u00e9 \U0001F600", "qty": 2, "price": 0.1, "tags": []},
            "extra_headers": {"X-Test": "1"},
        }
        claims = decode_proof(request.headers["DPoP"])[1]
        assert claims["cred_req"] == expected_cred_req(sent)
        tampered = dict(sent, url="https://api.example.com/other")
        assert claims["cred_req"] != expected_cred_req(tampered)

    @pytest.mark.parametrize("asynchronous", [False, True])
    @pytest.mark.parametrize("second_status", [200, 401])
    def test_use_retries_one_resource_challenge(self, asynchronous, second_status):
        identity = generate_agent_identity()
        nonce = "fixture.nonce"
        challenge = {
            "WWW-Authenticate": 'DPoP realm="fixture, broker", Error="use_dpop_nonce", algs="EdDSA"',
            "DPoP-Nonce": nonce,
        }
        body = {"summary": {"value": "Fixture"}}
        attempts = []

        def broker(request):
            attempts.append(request)
            if len(attempts) == 1:
                # A caller mutating its data while the POST is in flight cannot change the retry.
                body["summary"]["value"] = "Changed"
            if len(attempts) == 1 or second_status == 401:
                return httpx.Response(401, json={"error": "use_dpop_nonce"}, headers=challenge)
            return httpx.Response(200, json=USE_RESPONSE)

        params = dict(token=DELEGATION_TOKEN, url="https://api.example.com/items",
                      method="POST", body=body, agent_identity=identity)

        async def use_async():
            async with AsyncCred(agent_token=TOKEN, base_url=BASE_URL) as client:
                return await client.use(**params)

        def run():
            if asynchronous:
                return asyncio.run(use_async())
            with Cred(agent_token=TOKEN, base_url=BASE_URL) as client:
                return client.use(**params)

        with respx.mock as router:
            router.post(f"{BASE_URL}/api/v1/use").mock(side_effect=broker)
            if second_status == 401:
                with pytest.raises(CredError) as exc:
                    run()
                assert exc.value.code == "use_dpop_nonce"
            else:
                assert run().ok

        first, retry = attempts
        assert first.content == retry.content
        assert json.loads(retry.content)["body"]["summary"]["value"] == "Fixture"
        first_claims = decode_proof(first.headers["DPoP"])[1]
        assert "nonce" not in first_claims
        proof = retry.headers["DPoP"]
        _, retry_claims, signature = decode_proof(proof)
        assert retry_claims["nonce"] == nonce
        assert retry_claims["jti"] != first_claims["jti"]
        assert retry_claims["htu"] == f"{BASE_URL}/api/v1/use"
        assert retry_claims["ath"] == expected_ath(DELEGATION_TOKEN)
        assert retry_claims["cred_req"] == expected_cred_req(json.loads(first.content))
        assert retry.headers["Authorization"] == first.headers["Authorization"] == f"DPoP {DELEGATION_TOKEN}"
        Ed25519PublicKey.from_public_bytes(identity.public_key).verify(signature, proof.rsplit(".", 1)[0].encode("ascii"))

    @pytest.mark.parametrize(
        ("challenge", "nonce_headers"),
        [
            ('Bearer error="use_dpop_nonce"', [("DPoP-Nonce", "fixture.nonce")]),
            ('DPoP error="invalid_dpop_proof"', [("DPoP-Nonce", "fixture.nonce")]),
            ('DPoP error_description="use_dpop_nonce"', [("DPoP-Nonce", "fixture.nonce")]),
            ('DPoP error="use_dpop_nonce"', [("DPoP-Nonce", "one"), ("DPoP-Nonce", "two")]),
            ('DPoP error="use_dpop_nonce"', []),
        ],
    )
    def test_use_requires_a_dpop_challenge_and_a_single_nonce(self, challenge, nonce_headers):
        response = httpx.Response(
            401, json={"error": "invalid_dpop_proof"},
            headers=[("WWW-Authenticate", challenge), *nonce_headers],
        )
        with respx.mock as router, Cred(agent_token=TOKEN, base_url=BASE_URL) as client:
            route = router.post(f"{BASE_URL}/api/v1/use").mock(return_value=response)
            with pytest.raises(CredError) as exc:
                client.use(DELEGATION_TOKEN, url="https://api.example.com/items", agent_identity=generate_agent_identity())
            assert exc.value.code == "invalid_dpop_proof"
            assert route.call_count == 1

    def test_use_without_identity_or_token_raises_before_http(self):
        with respx.mock:
            with Cred(agent_token=TOKEN, base_url=BASE_URL) as cred:
                with pytest.raises(CredError) as exc:
                    cred.use(DELEGATION_TOKEN, url="https://www.googleapis.com/calendar/v3/x")
                assert exc.value.code == "invalid_config"
                with pytest.raises(CredError) as exc:
                    cred.use("", url="https://www.googleapis.com/calendar/v3/x", agent_identity=generate_agent_identity())
                assert exc.value.code == "invalid_config"
            assert respx.calls.call_count == 0

    def test_async_delegate_handle_and_use_require_identity(self):
        async def scenario():
            async with AsyncCred(agent_token=TOKEN, base_url=BASE_URL) as client:
                with pytest.raises(CredError) as exc:
                    await client.delegate_handle(service="google", user_id="user_1")
                assert exc.value.code == "invalid_config"
                with pytest.raises(CredError) as exc:
                    await client.use(DELEGATION_TOKEN, url="https://www.googleapis.com/calendar/v3/x")
                assert exc.value.code == "invalid_config"

        with respx.mock:
            asyncio.run(scenario())
            assert respx.calls.call_count == 0

    @respx.mock
    def test_htu_uses_normalised_base_url(self):
        identity = generate_agent_identity()
        route = respx.post(f"{BASE_URL}/api/v1/use").mock(return_value=httpx.Response(200, json=USE_RESPONSE))

        with Cred(agent_token=TOKEN, base_url=f"{BASE_URL}/") as cred:
            cred.use(DELEGATION_TOKEN, url="https://www.googleapis.com/calendar/v3/x", agent_identity=identity)

        _, claims, _ = decode_proof(route.calls[0].request.headers["DPoP"])
        assert claims["htu"] == f"{BASE_URL}/api/v1/use"

    @respx.mock
    def test_async_client_sends_proofs(self):
        identity = generate_agent_identity()
        delegate_route = respx.post(f"{BASE_URL}/api/v1/delegate").mock(
            return_value=httpx.Response(200, json=HANDLE_RESPONSE),
        )
        use_route = respx.post(f"{BASE_URL}/api/v1/use").mock(return_value=httpx.Response(200, json=USE_RESPONSE))

        async def scenario():
            async with AsyncCred(agent_token=TOKEN, base_url=BASE_URL) as client:
                handle = await client.delegate_handle(service="google", user_id="user_1", agent_identity=identity)
                await client.use(
                    handle.token,
                    url="https://www.googleapis.com/calendar/v3/x",
                    agent_identity=identity,
                )

        asyncio.run(scenario())

        delegate_request = delegate_route.calls[0].request
        assert json.loads(delegate_request.read())["agent_did"] == identity.did
        _, delegate_claims, _ = decode_proof(delegate_request.headers["DPoP"])
        assert delegate_claims["htu"] == f"{BASE_URL}/api/v1/delegate"
        assert "ath" not in delegate_claims

        _, use_claims, _ = decode_proof(use_route.calls[0].request.headers["DPoP"])
        assert use_claims["htu"] == f"{BASE_URL}/api/v1/use"
        assert use_claims["ath"] == expected_ath(DELEGATION_TOKEN)
        assert use_claims["cred_req"] == expected_cred_req(json.loads(use_route.calls[0].request.read()))
        assert use_route.calls[0].request.headers["Authorization"] == f"DPoP {DELEGATION_TOKEN}"
        assert "cred_req" not in delegate_claims

    def test_async_client_rejects_mismatched_agent_did(self):
        identity = generate_agent_identity()

        async def scenario():
            async with AsyncCred(agent_token=TOKEN, base_url=BASE_URL) as client:
                await client.delegate_handle(
                    service="google",
                    user_id="user_1",
                    agent_did=generate_agent_identity().did,
                    agent_identity=identity,
                )

        with respx.mock:
            with pytest.raises(CredError, match="different agents"):
                asyncio.run(scenario())
