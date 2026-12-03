"""Cred Python SDK — Tests.

Uses respx to mock httpx requests. No real network calls.
"""

import asyncio
from datetime import datetime, timezone

import httpx
import pytest
import respx

from cred import (
    AsyncCred,
    BrokeredUseResult,
    Connection,
    ConsentRequiredError,
    Cred,
    CredError,
    DelegationHandleResult,
    DelegationResult,
)
from cred import generate_agent_identity
from cred.exceptions import AgentRevokedException, RateLimitException, ScopeCeilingException

BASE_URL = "https://cred.example.com"
TOKEN = "cred_at_test_token"


@pytest.fixture
def cred():
    return Cred(agent_token=TOKEN, base_url=BASE_URL)


def run(coro):
    return asyncio.run(coro)


@pytest.mark.parametrize("asynchronous", [False, True], ids=["sync", "async"])
@pytest.mark.parametrize("no_content", [False, True], ids=["json", "no-content"])
@pytest.mark.parametrize("selected_version", [None, "0.1.0", "0.2.0"], ids=["missing", "supported", "unsupported"])
@respx.mock
def test_protocol_version_negotiation(asynchronous, no_content, selected_version):
    headers = {"cReD-PrOtOcOl-VeRsIoN": selected_version} if selected_version is not None else {}
    if no_content:
        status = 204
        route = respx.post(f"{BASE_URL}/api/v1/agents/agt_1/revoke-all").mock(
            return_value=httpx.Response(status, headers=headers),
        )
    else:
        status = 200
        route = respx.get(f"{BASE_URL}/api/v1/connections").mock(
            return_value=httpx.Response(status, headers=headers, json={"connections": []}),
        )

    def signer(method, url, headers, body):
        assert headers.get("cred-protocol-version") == "0.1.0"
        return {"Workload-Identity-Token": "fixture-wit"}

    async def call_async():
        async with AsyncCred(base_url=BASE_URL, sign_request=signer) as client:
            if no_content:
                return await client.revoke_agent("agt_1")
            return await client.list_connections("u1")

    def call():
        if asynchronous:
            return run(call_async())
        with Cred(base_url=BASE_URL, sign_request=signer) as client:
            if no_content:
                return client.revoke_agent("agt_1")
            return client.list_connections("u1")

    if selected_version == "0.2.0":
        with pytest.raises(CredError, match="0.2.0") as rejected:
            call()
        assert rejected.value.code == "protocol_version_unsupported"
        assert rejected.value.status_code == status
    else:
        assert call() == (None if no_content else [])

    assert route.calls.last.request.headers["Cred-Protocol-Version"] == "0.1.0"


@pytest.mark.parametrize("selected_version", [None, "0.1.0"])
@respx.mock
def test_protocol_error_preserves_server_message(cred, selected_version):
    headers = {"Cred-Protocol-Version": selected_version} if selected_version is not None else {}
    respx.get(f"{BASE_URL}/api/v1/connections").mock(return_value=httpx.Response(
        426,
        headers=headers,
        json={"error": "protocol_version_unsupported", "message": "server upgrade required"},
    ))

    with pytest.raises(CredError, match="server upgrade required") as rejected:
        cred.list_connections("u1")
    assert rejected.value.code == "protocol_version_unsupported"
    assert rejected.value.status_code == 426


class TestConstructor:
    def test_raises_when_token_empty(self):
        with pytest.raises(CredError):
            Cred(agent_token="", base_url=BASE_URL)

    def test_raises_when_base_url_missing(self):
        with pytest.raises(CredError, match="base_url is required"):
            Cred(agent_token=TOKEN)

    def test_custom_base_url_strips_trailing_slash(self):
        c = Cred(agent_token=TOKEN, base_url="http://localhost:3001/")
        assert c._base_url == "http://localhost:3001"

    def test_context_manager(self):
        with Cred(agent_token=TOKEN, base_url=BASE_URL) as c:
            assert c._base_url == BASE_URL


class TestDelegate:
    @respx.mock
    def test_returns_delegation_result_on_200(self, cred):
        respx.post(f"{BASE_URL}/api/v1/delegate").mock(return_value=httpx.Response(
            200,
            json={
                "access_token": "ya29.mock",
                "token_type": "Bearer",
                "expires_in": 3600,
                "expires_at": "2026-03-20T00:00:00Z",
                "service": "google",
                "scopes": ["calendar.readonly"],
                "delegation_id": "del_abc",
            },
        ))

        result = cred.delegate(
            service="google",
            user_id="user_1",
            app_client_id="app_1",
            scopes=["calendar.readonly"],
        )

        assert isinstance(result, DelegationResult)
        assert result.access_token == "ya29.mock"
        assert result.token_type == "Bearer"
        assert result.expires_in == 3600
        assert result.expires_at == datetime(2026, 3, 20, 0, 0, tzinfo=timezone.utc)
        assert result.delegation_id == "del_abc"
        assert result.scopes == ["calendar.readonly"]

    @respx.mock
    def test_sends_authorization_header(self, cred):
        route = respx.post(f"{BASE_URL}/api/v1/delegate").mock(return_value=httpx.Response(
            200,
            json={
                "access_token": "at", "token_type": "Bearer",
                "service": "google", "scopes": [], "delegation_id": "del_1",
            },
        ))

        cred.delegate(service="google", user_id="u1", app_client_id="app1")

        assert route.called
        assert route.calls[0].request.headers["authorization"] == f"Bearer {TOKEN}"

    @respx.mock
    def test_raises_consent_required_on_403(self, cred):
        respx.post(f"{BASE_URL}/api/v1/delegate").mock(return_value=httpx.Response(
            403,
            json={
                "error": "consent_required",
                "message": "User has not consented",
                "consent_url": f"{BASE_URL}/connect/google?user_id=u1&app_client_id=app1",
            },
        ))

        with pytest.raises(ConsentRequiredError) as exc_info:
            cred.delegate(service="google", user_id="u1", app_client_id="app1")

        err = exc_info.value
        assert err.status_code == 403
        assert err.code == "consent_required"
        assert "/connect/google" in err.consent_url

    @respx.mock
    def test_raises_cred_error_on_scope_escalation(self, cred):
        respx.post(f"{BASE_URL}/api/v1/delegate").mock(return_value=httpx.Response(
            403,
            json={
                "error": "scope_escalation_denied",
                "message": "Requested scopes exceed user consent",
            },
        ))

        with pytest.raises(CredError) as exc_info:
            cred.delegate(service="google", user_id="u1", app_client_id="app1",
                          scopes=["gmail.send"])

        assert exc_info.value.code == "scope_escalation_denied"
        assert exc_info.value.status_code == 403

    @respx.mock
    def test_raises_cred_error_on_401(self, cred):
        respx.post(f"{BASE_URL}/api/v1/delegate").mock(return_value=httpx.Response(
            401, json={"error": "Invalid or expired agent token"},
        ))

        with pytest.raises(CredError) as exc_info:
            cred.delegate(service="google", user_id="u1", app_client_id="app1")

        assert exc_info.value.status_code == 401

    @respx.mock
    def test_omits_scopes_when_not_provided(self, cred):
        route = respx.post(f"{BASE_URL}/api/v1/delegate").mock(return_value=httpx.Response(
            200,
            json={
                "access_token": "at", "token_type": "Bearer",
                "service": "google", "scopes": ["calendar.readonly"],
                "delegation_id": "del_1",
            },
        ))

        cred.delegate(service="google", user_id="u1", app_client_id="app1")

        body = route.calls[0].request.read()
        import json
        parsed = json.loads(body)
        assert "scopes" not in parsed

    @respx.mock
    def test_defaults_expires_in_and_expires_at_when_missing(self, cred):
        respx.post(f"{BASE_URL}/api/v1/delegate").mock(return_value=httpx.Response(
            200,
            json={
                "access_token": "at",
                "token_type": "Bearer",
                "service": "google",
                "scopes": [],
                "delegation_id": "del_1",
            },
        ))

        result = cred.delegate(service="google", user_id="u1", app_client_id="app1")
        assert result.expires_in == 900
        assert isinstance(result.expires_at, datetime)


class TestDelegateHandleAndUse:
    @respx.mock
    def test_delegate_handle_requests_brokered_handle(self, cred):
        route = respx.post(f"{BASE_URL}/api/v1/delegate").mock(return_value=httpx.Response(
            200,
            json={
                "access_token": "jwt.delegation.token",
                "token_type": "DPoP",
                "cnf": {"jkt": "jkt_1"},
                "expires_in": 900,
                "expires_at": "2026-03-20T00:00:00Z",
                "service": "google",
                "user_id": "user_1",
                "scopes": ["calendar.readonly"],
                "delegation_id": "del_handle",
            },
        ))

        result = cred.delegate_handle(
            service="google",
            user_id="user_1",
            app_client_id="app_1",
            scopes=["calendar.readonly"],
            agent_identity=generate_agent_identity(),
        )

        assert isinstance(result, DelegationHandleResult)
        assert result.token_type == "DPoP"
        assert result.token == "jwt.delegation.token"
        assert result.jkt == "jkt_1"
        assert "jwt.delegation.token" not in repr(result)
        assert result.delegation_id == "del_handle"
        assert result.user_id == "user_1"

        import json
        parsed = json.loads(route.calls[0].request.read())
        assert parsed["token_format"] == "handle"
        assert "access_token" not in parsed

    @respx.mock
    def test_use_returns_brokered_response_payload(self, cred):
        route = respx.post(f"{BASE_URL}/api/v1/use").mock(return_value=httpx.Response(
            200,
            json={
                "status": 404,
                "ok": False,
                "contentType": "application/json",
                "body": {"message": "missing"},
            },
        ))

        result = cred.use(
            "jwt.delegation.token",
            url="https://www.googleapis.com/calendar/v3/calendars/primary/events",
            method="GET",
            extra_headers={"X-Test": "1"},
            agent_identity=generate_agent_identity(),
        )

        assert isinstance(result, BrokeredUseResult)
        assert result.status == 404
        assert result.ok is False
        assert result.content_type == "application/json"
        assert result.body == {"message": "missing"}

        import json
        parsed = json.loads(route.calls[0].request.read())
        assert "delegation_id" not in parsed
        assert parsed["extra_headers"] == {"X-Test": "1"}
        headers = route.calls[0].request.headers
        assert headers["Authorization"] == "DPoP jwt.delegation.token"
        assert headers["DPoP"]
        assert headers["Cred-Protocol-Version"] == "0.1.0"


class TestGetUserConnections:
    @respx.mock
    def test_returns_list_of_connections(self, cred):
        respx.get(url__startswith=f"{BASE_URL}/api/v1/connections").mock(
            return_value=httpx.Response(200, json={
                "connections": [
                    {"slug": "google", "scopesGranted": ["calendar.readonly"],
                     "consentedAt": "2026-03-01T00:00:00Z", "appClientId": "app1"},
                    {"slug": "github", "scopesGranted": ["repo"],
                     "consentedAt": "2026-03-01T00:00:00Z", "appClientId": "app1"},
                ],
            })
        )

        conns = cred.get_user_connections("user_1")

        assert len(conns) == 2
        assert all(isinstance(c, Connection) for c in conns)
        assert conns[0].slug == "google"
        assert conns[0].scopes_granted == ["calendar.readonly"]
        assert conns[1].slug == "github"

    @respx.mock
    def test_passes_user_id_and_app_client_id_as_params(self, cred):
        route = respx.get(url__startswith=f"{BASE_URL}/api/v1/connections").mock(
            return_value=httpx.Response(200, json={"connections": []})
        )

        cred.get_user_connections("user_1", app_client_id="app1")

        url = str(route.calls[0].request.url)
        assert "user_id=user_1" in url
        assert "app_client_id=app1" in url


class TestListConnections:
    @respx.mock
    def test_returns_raw_connection_payloads(self, cred):
        respx.get(url__startswith=f"{BASE_URL}/api/v1/connections").mock(
            return_value=httpx.Response(200, json={
                "connections": [
                    {"slug": "google", "scopesGranted": ["calendar.readonly"]},
                ],
            })
        )

        connections = cred.list_connections("user_1")
        assert connections == [{"slug": "google", "scopesGranted": ["calendar.readonly"]}]


class TestGetConsentUrl:
    def test_builds_correct_url(self, cred):
        url = cred.get_consent_url(
            service="google",
            user_id="user_1",
            app_client_id="app_1",
            scopes=["calendar.readonly", "calendar.events"],
            redirect_uri="https://myapp.com/callback",
        )

        assert f"{BASE_URL}/connect/google" in url
        assert "user_id=user_1" in url
        assert "app_client_id=app_1" in url
        assert "calendar.readonly" in url
        assert "redirect_uri=" in url

    def test_makes_no_http_call(self, cred):
        with respx.mock:
            url = cred.get_consent_url(
                service="google", user_id="u1", app_client_id="app1",
                scopes=["calendar.readonly"], redirect_uri="https://example.com/cb",
            )
        assert url


class TestRevoke:
    @respx.mock
    def test_resolves_on_204(self, cred):
        respx.delete(url__startswith=f"{BASE_URL}/api/v1/connections/google").mock(
            return_value=httpx.Response(204)
        )

        result = cred.revoke(service="google", user_id="user_1")
        assert result is None

    @respx.mock
    def test_passes_user_id_in_query(self, cred):
        route = respx.delete(url__startswith=f"{BASE_URL}/api/v1/connections/google").mock(
            return_value=httpx.Response(204)
        )

        cred.revoke(service="google", user_id="user_1", app_client_id="app1")

        url = str(route.calls[0].request.url)
        assert "user_id=user_1" in url
        assert "app_client_id=app1" in url

    @respx.mock
    def test_raises_cred_error_on_404(self, cred):
        respx.delete(url__startswith=f"{BASE_URL}/api/v1/connections/google").mock(
            return_value=httpx.Response(404, json={"error": "No active connection found"})
        )

        with pytest.raises(CredError) as exc_info:
            cred.revoke(service="google", user_id="user_1")

        assert exc_info.value.status_code == 404


class TestRevokeAgent:
    @respx.mock
    def test_posts_to_revoke_all_endpoint(self, cred):
        route = respx.post(f"{BASE_URL}/api/v1/agents/agt_1/revoke-all").mock(
            return_value=httpx.Response(204)
        )

        cred.revoke_agent("agt_1")
        assert route.called


class TestErrorHierarchy:
    def test_consent_required_is_cred_error(self):
        err = ConsentRequiredError("test", "https://example.com")
        assert isinstance(err, CredError)
        assert isinstance(err, ConsentRequiredError)
        assert err.code == "consent_required"
        assert err.status_code == 403
        assert err.consent_url == "https://example.com"

    def test_cred_error_attributes(self):
        err = CredError("something failed", "some_code", 500)
        assert str(err) == "something failed"
        assert err.code == "some_code"
        assert err.status_code == 500

    def test_specialized_exceptions_have_expected_codes(self):
        assert AgentRevokedException("revoked").code == "agent_revoked"
        assert ScopeCeilingException("scope").code == "scope_ceiling_exceeded"
        assert RateLimitException("rate").code == "rate_limited"


class TestAsyncCred:
    @respx.mock
    def test_delegate_returns_delegation_result(self):
        respx.post(f"{BASE_URL}/api/v1/delegate").mock(return_value=httpx.Response(
            200,
            json={
                "access_token": "ya29.async",
                "token_type": "Bearer",
                "expires_in": 1200,
                "expires_at": "2026-03-20T00:20:00Z",
                "service": "google",
                "scopes": ["calendar.readonly"],
                "delegation_id": "del_async",
            },
        ))

        async def scenario():
            async with AsyncCred(agent_token=TOKEN, base_url=BASE_URL) as client:
                return await client.delegate(service="google", user_id="u1", app_client_id="app1")

        result = run(scenario())
        assert result.access_token == "ya29.async"
        assert result.expires_in == 1200

    @respx.mock
    def test_delegate_handle_and_use_return_brokered_results(self):
        respx.post(f"{BASE_URL}/api/v1/delegate").mock(return_value=httpx.Response(
            200,
            json={
                "access_token": "jwt.async.token",
                "token_type": "DPoP",
                "cnf": {"jkt": "jkt_async"},
                "expires_in": 1200,
                "expires_at": "2026-03-20T00:20:00Z",
                "service": "google",
                "user_id": "u1",
                "scopes": ["calendar.readonly"],
                "delegation_id": "del_async_handle",
            },
        ))
        respx.post(f"{BASE_URL}/api/v1/use").mock(return_value=httpx.Response(
            200,
            json={
                "status": 200,
                "ok": True,
                "contentType": "application/json",
                "body": {"items": []},
            },
        ))

        async def scenario():
            async with AsyncCred(agent_token=TOKEN, base_url=BASE_URL) as client:
                identity = generate_agent_identity()
                handle = await client.delegate_handle(
                    service="google", user_id="u1", app_client_id="app1", agent_identity=identity,
                )
                used = await client.use(
                    handle.token,
                    url="https://www.googleapis.com/calendar/v3/calendars/primary/events",
                    agent_identity=identity,
                )
                return handle, used

        handle, used = run(scenario())
        assert handle.delegation_id == "del_async_handle"
        assert used.ok is True
        assert used.body == {"items": []}

    @respx.mock
    def test_list_connections_returns_payloads(self):
        respx.get(url__startswith=f"{BASE_URL}/api/v1/connections").mock(
            return_value=httpx.Response(200, json={
                "connections": [{"slug": "github", "scopesGranted": ["repo"]}],
            })
        )

        async def scenario():
            async with AsyncCred(agent_token=TOKEN, base_url=BASE_URL) as client:
                return await client.list_connections("u1")

        assert run(scenario()) == [{"slug": "github", "scopesGranted": ["repo"]}]

    @respx.mock
    def test_revoke_agent_posts_to_revoke_all_endpoint(self):
        route = respx.post(f"{BASE_URL}/api/v1/agents/agt_1/revoke-all").mock(
            return_value=httpx.Response(204)
        )

        async def scenario():
            async with AsyncCred(agent_token=TOKEN, base_url=BASE_URL) as client:
                await client.revoke_agent("agt_1")

        run(scenario())
        assert route.called
