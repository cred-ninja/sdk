"""Cred SDK — Main client classes."""

from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timedelta, timezone
import re
from typing import Any, Callable, Optional
from urllib.parse import urlencode, urlparse

import httpx

from .exceptions import (
    AgentRevokedException,
    ConsentRequiredError,
    CredError,
    RateLimitException,
    ScopeCeilingException,
)
from .identity import DpopSigningIdentity, create_actor_token, create_dpop_proof
from .wimse import RequestSigner
from .models import BrokeredUseResult, Connection, DelegationHandleResult, DelegationResult, GitHubIssuePageResult

_LOCALHOSTS = {"localhost", "127.0.0.1", "::1"}
_PROTOCOL_VERSION_HEADER = "Cred-Protocol-Version"
_PROTOCOL_VERSION = "0.1.0"
_TOKEN_EXCHANGE_PATH = "/api/v1/token"
_ROOT_DELEGATION_PATH = "/api/v1/delegate"
_JWT_BEARER_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
_USE_PATH = "/api/v1/use"
_EXERCISE_PATH = "/exercise"
# RFC 9449 NQCHAR, excluding comma so coalesced nonce headers are rejected.
_DPOP_NONCE = re.compile(r"[\x21\x23-\x2B\x2D-\x5B\x5D-\x7E]{1,1024}")
_AUTH_PARAM = re.compile(
    r"""(?:^|,)[ \t]*([\w!#$%&'*+.^`|~-]+)[ \t]*=[ \t]*("[^"\\]*(?:\\.[^"\\]*)*"|[\w!#$%&'*+.^`|~-]+)[ \t]*""",
    re.ASCII,
)


def _dpop_challenge_nonce(response: httpx.Response) -> Optional[str]:
    if response.status_code != 401:
        return None
    nonces = response.headers.get_list("DPoP-Nonce")
    if len(nonces) != 1 or not _DPOP_NONCE.fullmatch(nonces[0]):
        return None
    challenge = re.fullmatch(r"DPoP[ \t]+(.+)", response.headers.get("WWW-Authenticate", ""), re.IGNORECASE)
    if not challenge:
        return None

    # Parse one DPoP challenge. A quoted comma is part of the parameter value.
    error = None
    end = 0
    params = challenge[1]
    for param in _AUTH_PARAM.finditer(params):
        if param.start() != end:
            return None
        end = param.end()
        if param[1].lower() == "error":
            if error is not None:
                return None
            error = param[2]
    return nonces[0] if end == len(params) and error in ("use_dpop_nonce", '"use_dpop_nonce"') else None


def _parse_expires_at(raw_value: Any, expires_in: int) -> datetime:
    if isinstance(raw_value, str):
        parsed_value = raw_value.replace("Z", "+00:00")
        try:
            return datetime.fromisoformat(parsed_value)
        except ValueError:
            pass
    return datetime.now(timezone.utc) + timedelta(seconds=expires_in)


class _CredBase:
    def __init__(
        self,
        agent_token: Optional[str] = None,
        base_url: Optional[str] = None,
        sign_request: Optional[RequestSigner] = None,
    ) -> None:
        if sign_request is not None and agent_token:
            raise CredError(
                "Pass agent_token or sign_request, not both: a signed workload request "
                "authenticates with its WIT, not with an agent token",
                "invalid_config",
                0,
            )
        if sign_request is not None and not callable(sign_request):
            raise CredError("sign_request must be callable", "invalid_config", 0)
        if not agent_token and sign_request is None:
            raise CredError("agent_token is required", "invalid_config", 0)
        if not base_url:
            raise CredError(
                "base_url is required. Set it to your Cred server URL, for example "
                "https://cred.example.com or http://localhost:3456 for local development.",
                "invalid_config",
                0,
            )
        self._agent_token = agent_token
        self._sign_request = sign_request
        self._base_url = self._validate_base_url(base_url)

    @property
    def base_url(self) -> str:
        """The validated Cred server URL this client sends to (no trailing slash)."""
        return self._base_url

    @staticmethod
    def _validate_base_url(url: str) -> str:
        try:
            parsed = urlparse(url)
        except Exception:
            raise CredError(f'Invalid base_url: "{url}" — must be a valid HTTPS URL', "invalid_config", 0)

        if parsed.scheme == "https":
            return url.rstrip("/")

        if parsed.scheme == "http" and parsed.hostname in _LOCALHOSTS:
            return url.rstrip("/")

        raise CredError(
            "Invalid base_url: must use HTTPS except for localhost development URLs",
            "invalid_config",
            0,
        )

    def _auth_headers(self) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            _PROTOCOL_VERSION_HEADER: _PROTOCOL_VERSION,
        }
        if self._agent_token:
            headers["Authorization"] = f"Bearer {self._agent_token}"
        return headers

    def _sign_final_request(self, request: httpx.Request) -> None:
        """Sign the request exactly as it will be sent (final headers and body bytes)."""
        if self._sign_request is None:
            return
        body = request.read()
        added = self._sign_request(request.method, str(request.url), dict(request.headers), body or None)
        for name, value in added.items():
            request.headers[name] = value

    def _event_hooks(self, asynchronous: bool) -> dict[str, list[Callable[..., Any]]]:
        if self._sign_request is None:
            return {}
        if not asynchronous:
            return {"request": [self._sign_final_request]}

        async def sign_async(request: httpx.Request) -> None:
            self._sign_final_request(request)

        return {"request": [sign_async]}

    def _delegate_handle_request(
        self,
        service: str,
        user_id: str,
        app_client_id: Optional[str],
        scopes: Optional[list[str]],
        agent_did: Optional[str],
        agent_identity: Optional[DpopSigningIdentity],
    ) -> tuple[dict[str, Any], dict[str, str]]:
        """Body and extra headers for POST /api/v1/delegate with a handle.

        The server issues a Delegation Token bound to the agent's key, so an
        ``agent_identity`` is required: the token is issued to (and bound to
        the key of) that identity's did:key, and the request carries a DPoP
        proof of possession and an RFC 7523 client assertion by that key.
        """
        if agent_identity is None:
            raise CredError(
                "agent_identity is required: a delegation token is bound to the agent's key "
                "(pass an AgentIdentity from generate_agent_identity())",
                "invalid_config",
                0,
            )
        if agent_did and agent_did != agent_identity.did:
            raise CredError("agent_did and agent_identity.did name different agents", "invalid_config", 0)
        endpoint = f"{self._base_url}{_ROOT_DELEGATION_PATH}"
        body: dict[str, Any] = {
            "service": service,
            "user_id": user_id,
            "token_format": "handle",
            "agent_did": agent_identity.did,
            "client_assertion_type": _JWT_BEARER_ASSERTION_TYPE,
            "client_assertion": create_actor_token(agent_identity, endpoint),
        }
        if app_client_id:
            body["appClientId"] = app_client_id
        if scopes:
            body["scopes"] = scopes
        headers = {"DPoP": create_dpop_proof(agent_identity, "POST", endpoint)}
        return body, headers

    def _redeem_delegation_grant_request(
        self, delegation_grant: str, agent_identity: DpopSigningIdentity,
    ) -> tuple[dict[str, str], dict[str, str]]:
        endpoint = f"{self._base_url}{_TOKEN_EXCHANGE_PATH}"
        headers = {"DPoP": create_dpop_proof(agent_identity, "POST", endpoint)}
        return {
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token": delegation_grant,
            "subject_token_type": "urn:credninja:params:oauth:token-type:delegation-grant",
            "actor_token": create_actor_token(agent_identity, endpoint),
            "actor_token_type": "urn:ietf:params:oauth:token-type:jwt",
        }, headers

    def _use_request(
        self,
        token: str,
        url: str,
        method: str,
        body: Optional[dict[str, Any]],
        extra_headers: Optional[dict[str, str]],
        agent_identity: Optional[DpopSigningIdentity],
    ) -> tuple[dict[str, Any], Callable[[Optional[str]], dict[str, str]]]:
        """Snapshot the broker request and build fresh headers for each attempt.

        Authenticates with ``Authorization: DPoP <token>`` (overriding the
        client's default Bearer header for this call) and a DPoP proof that
        commits to the token (``ath``) and to this exact request body
        (``cred_req``), so it authorizes this one upstream call. The returned
        body is the one that must be sent, unchanged.
        """
        request_body: dict[str, Any] = {
            "url": url,
            "method": method,
        }
        if body is not None:
            request_body["body"] = deepcopy(body)
        if extra_headers:
            request_body["extra_headers"] = extra_headers.copy()
        return request_body, self._broker_proof(_USE_PATH, token, request_body, agent_identity)

    def _issue_page_request(
        self, token: str, owner: str, repo: str, page: int, per_page: int,
        admission_id: str, lookup: bool, agent_identity: DpopSigningIdentity,
    ) -> tuple[dict[str, Any], Callable[[Optional[str]], dict[str, str]]]:
        request_body = {
            "operation": "github.issues.list",
            "resource": {"owner": owner, "repo": repo},
            "parameters": {"page": page, "per_page": per_page},
            "admission_id": admission_id,
            **({"lookup": True} if lookup else {}),
        }
        return request_body, self._broker_proof(_EXERCISE_PATH, token, request_body, agent_identity)

    def _broker_proof(
        self, path: str, token: str, request_body: dict[str, Any], agent_identity: Optional[DpopSigningIdentity],
    ) -> Callable[[Optional[str]], dict[str, str]]:
        if not token:
            raise CredError("token is required (the delegation token from delegate_handle())", "invalid_config", 0)
        if agent_identity is None:
            raise CredError(
                "agent_identity is required: the delegation token is bound to the agent's key",
                "invalid_config",
                0,
            )
        identity = agent_identity

        def proof_headers(nonce: Optional[str]) -> dict[str, str]:
            return {
                "Authorization": f"DPoP {token}",
                "DPoP": create_dpop_proof(
                    identity, "POST", f"{self._base_url}{path}", token, request_body, nonce=nonce,
                ),
            }

        return proof_headers

    @staticmethod
    def _build_delegation_result(data: dict[str, Any]) -> DelegationResult:
        raw_expires_in = data.get("expires_in")
        expires_in = int(raw_expires_in) if raw_expires_in is not None else 900
        expires_at = _parse_expires_at(data.get("expires_at") or data.get("expiresAt"), expires_in)
        return DelegationResult(
            access_token=data["access_token"],
            token_type=data["token_type"],
            expires_in=expires_in,
            expires_at=expires_at,
            service=data["service"],
            scopes=data["scopes"],
            delegation_id=data["delegation_id"],
            receipt=data.get("receipt"),
        )

    @staticmethod
    def _build_delegation_handle_result(data: dict[str, Any]) -> DelegationHandleResult:
        raw_expires_in = data.get("expires_in")
        expires_in = int(raw_expires_in) if raw_expires_in is not None else 900
        expires_at = _parse_expires_at(data.get("expires_at") or data.get("expiresAt"), expires_in)
        cnf = data.get("cnf")
        jkt = cnf.get("jkt") if isinstance(cnf, dict) else None
        if not data.get("access_token") or not jkt:
            raise CredError("Delegation response is missing access_token or cnf.jkt", "invalid_response", 0)
        return DelegationHandleResult(
            token_type=data.get("token_type", "DPoP"),
            token=data["access_token"],
            jkt=jkt,
            expires_in=expires_in,
            expires_at=expires_at,
            service=data["service"],
            scopes=data["scopes"],
            delegation_id=data["delegation_id"],
            user_id=data["user_id"],
            receipt=data.get("receipt"),
        )

    @staticmethod
    def _build_brokered_use_result(data: dict[str, Any]) -> BrokeredUseResult:
        return BrokeredUseResult(
            status=int(data["status"]),
            ok=bool(data["ok"]),
            content_type=str(data.get("contentType", "")),
            body=data.get("body"),
            truncated=bool(data.get("truncated", False)),
            truncated_at=int(data["truncatedAt"]) if data.get("truncatedAt") is not None else None,
        )

    @staticmethod
    def _build_issue_page_result(data: dict[str, Any]) -> GitHubIssuePageResult:
        return GitHubIssuePageResult(
            admission_id=data["admission_id"], state=data["state"],
            provider_status=data.get("provider_status"), issues=data.get("issues"),
            withheld=bool(data.get("withheld", False)),
        )

    @staticmethod
    def _build_connections(data: dict[str, Any]) -> list[Connection]:
        connections = data.get("connections", [])
        return [
            Connection(
                slug=connection["slug"],
                scopes_granted=connection["scopesGranted"],
                app_client_id=connection.get("appClientId"),
                consented_at=connection.get("consentedAt"),
            )
            for connection in connections
        ]

    @staticmethod
    def _error_payload(response: httpx.Response) -> tuple[dict[str, Any], str, str]:
        body: dict[str, Any] = {}
        try:
            parsed = response.json()
            if isinstance(parsed, dict):
                body = parsed
        except Exception:
            pass

        problem_type = body.get("type") if "error" not in body else None
        if isinstance(problem_type, str) and problem_type:
            code = problem_type.rsplit("#", 1)[-1].rstrip("/").rsplit("/", 1)[-1] or "unknown"
            detail = body.get("detail") or body.get("title") or f"Request failed with status {response.status_code}"
            return body, str(detail), code

        message = body.get("message") or body.get("error") or f"Request failed with status {response.status_code}"
        error_code = str(body.get("error", "unknown"))
        return body, str(message), error_code

    @staticmethod
    def _assert_selected_protocol_version(response: httpx.Response) -> None:
        selected_version = response.headers.get(_PROTOCOL_VERSION_HEADER)
        if selected_version and selected_version != _PROTOCOL_VERSION:
            raise CredError(
                f"Cred Protocol version {selected_version} is not supported by this SDK. "
                f"Supported versions: {_PROTOCOL_VERSION}; minimum version: {_PROTOCOL_VERSION}.",
                "protocol_version_unsupported",
                response.status_code,
            )

    def _handle_response(self, response: httpx.Response) -> Any:
        self._assert_selected_protocol_version(response)

        if response.status_code == 204:
            return {}

        if response.is_success:
            return response.json()

        body, message, error_code = self._error_payload(response)

        if response.status_code == 403 and error_code == "consent_required":
            raise ConsentRequiredError(message, str(body.get("consent_url", "")))
        if response.status_code == 403 and error_code == "agent_revoked":
            raise AgentRevokedException(message)
        if response.status_code == 403 and error_code == "scope_ceiling_exceeded":
            raise ScopeCeilingException(message)
        if response.status_code == 429 and error_code == "rate_limited":
            raise RateLimitException(message)

        raise CredError(message, error_code, response.status_code)

    def _json_object(self, response: httpx.Response) -> dict[str, Any]:
        payload = self._handle_response(response)
        if not isinstance(payload, dict):
            raise CredError("Expected JSON object response", "invalid_response", response.status_code)
        return payload

    def get_consent_url(
        self,
        service: str,
        user_id: str,
        app_client_id: str,
        scopes: list[str],
        redirect_uri: str,
    ) -> str:
        params = urlencode(
            {
                "user_id": user_id,
                "app_client_id": app_client_id,
                "scopes": ",".join(scopes),
                "redirect_uri": redirect_uri,
            },
        )
        return f"{self._base_url}/connect/{service}?{params}"


class Cred(_CredBase):
    """Synchronous client for the Cred credential delegation API."""

    def __init__(
        self,
        agent_token: Optional[str] = None,
        base_url: Optional[str] = None,
        sign_request: Optional[RequestSigner] = None,
    ) -> None:
        super().__init__(agent_token=agent_token, base_url=base_url, sign_request=sign_request)
        self._client = httpx.Client(
            base_url=self._base_url,
            headers=self._auth_headers(),
            timeout=30.0,
            event_hooks=self._event_hooks(asynchronous=False),
        )

    def delegate(
        self,
        service: str,
        user_id: str,
        app_client_id: Optional[str] = None,
        scopes: Optional[list[str]] = None,
        agent_did: Optional[str] = None,
    ) -> DelegationResult:
        body: dict[str, Any] = {
            "service": service,
            "user_id": user_id,
            "token_format": "raw",
        }
        if app_client_id:
            body["appClientId"] = app_client_id
        if scopes:
            body["scopes"] = scopes
        if agent_did:
            body["agent_did"] = agent_did

        data = self._request_json("POST", "/api/v1/delegate", body)
        return self._build_delegation_result(data)

    def delegate_handle(
        self,
        service: str,
        user_id: str,
        app_client_id: Optional[str] = None,
        scopes: Optional[list[str]] = None,
        agent_did: Optional[str] = None,
        agent_identity: Optional[DpopSigningIdentity] = None,
    ) -> DelegationHandleResult:
        """Get a brokered Delegation Token; the provider token stays on the server.

        ``agent_identity`` (an :class:`AgentIdentity`) is required: the token
        is issued to that agent's did:key and bound to its key (RFC 9449), and
        the request carries a DPoP proof. Pass ``result.token`` and the same
        identity to :meth:`use`. Raises ``CredError`` (``invalid_config``)
        without an identity, before any HTTP call.
        """
        body, headers = self._delegate_handle_request(
            service, user_id, app_client_id, scopes, agent_did, agent_identity,
        )
        data = self._request_json("POST", _ROOT_DELEGATION_PATH, body, headers)
        return self._build_delegation_handle_result(data)

    def redeem_delegation_grant(
        self, delegation_grant: str, *, agent_identity: DpopSigningIdentity,
    ) -> DelegationHandleResult:
        """Redeem a single-use delegation grant with the receiving agent's key."""
        body, headers = self._redeem_delegation_grant_request(delegation_grant, agent_identity)
        data = self._request_json("POST", _TOKEN_EXCHANGE_PATH, body, headers)
        return self._build_delegation_handle_result(data)

    def use(
        self,
        token: str,
        url: str,
        method: str = "GET",
        body: Optional[dict[str, Any]] = None,
        extra_headers: Optional[dict[str, str]] = None,
        *,
        agent_identity: Optional[DpopSigningIdentity] = None,
    ) -> BrokeredUseResult:
        """Broker an upstream request through the Cred server with a Delegation Token.

        ``token`` is ``DelegationHandleResult.token``; ``agent_identity`` must
        be the identity it was issued to. Both are required
        (``invalid_config`` otherwise). Sent as ``Authorization: DPoP <token>``
        with a DPoP proof bound to the token and this exact body.
        """
        request_body, proof_headers = self._use_request(
            token, url, method, body, extra_headers, agent_identity,
        )
        return self._build_brokered_use_result(self._broker_request(_USE_PATH, request_body, proof_headers))

    def list_github_issues(
        self, token: str, *, agent_identity: DpopSigningIdentity, owner: str, repo: str,
        page: int, per_page: int, admission_id: str, lookup: bool = False,
    ) -> GitHubIssuePageResult:
        """Exercise or look up a single GitHub issue page on an enrolled deployment."""
        body, headers = self._issue_page_request(token, owner, repo, page, per_page, admission_id, lookup, agent_identity)
        return self._build_issue_page_result(self._broker_request(_EXERCISE_PATH, body, headers))

    def _broker_request(
        self, path: str, request_body: dict[str, Any], proof_headers: Callable[[Optional[str]], dict[str, str]],
    ) -> dict[str, Any]:
        response = self._client.post(path, json=request_body, headers=proof_headers(None))
        nonce = _dpop_challenge_nonce(response)
        if nonce is not None:
            self._assert_selected_protocol_version(response)
            response = self._client.post(path, json=request_body, headers=proof_headers(nonce))
        return self._json_object(response)

    def list_connections(
        self,
        user_id: str,
        app_client_id: Optional[str] = None,
    ) -> list[dict[str, Any]]:
        params: dict[str, str] = {"user_id": user_id}
        if app_client_id:
            params["app_client_id"] = app_client_id

        data = self._request_json("GET", f"/api/v1/connections?{urlencode(params)}")
        return list(data.get("connections", []))

    def get_user_connections(
        self,
        user_id: str,
        app_client_id: Optional[str] = None,
    ) -> list[Connection]:
        return self._build_connections(
            {"connections": self.list_connections(user_id, app_client_id)},
        )

    def revoke(
        self,
        service: str,
        user_id: str,
        app_client_id: Optional[str] = None,
    ) -> None:
        params: dict[str, str] = {"user_id": user_id}
        if app_client_id:
            params["app_client_id"] = app_client_id

        self._request_no_content("DELETE", f"/api/v1/connections/{service}?{urlencode(params)}")

    def revoke_agent(self, agent_id: str) -> None:
        self._request_no_content("POST", f"/api/v1/agents/{agent_id}/revoke-all", {})

    def _request_json(
        self,
        method: str,
        path: str,
        body: Optional[dict[str, Any]] = None,
        headers: Optional[dict[str, str]] = None,
    ) -> dict[str, Any]:
        response = self._client.request(method, path, json=body, headers=headers)
        return self._json_object(response)

    def _request_no_content(self, method: str, path: str, body: Optional[dict[str, Any]] = None) -> None:
        response = self._client.request(method, path, json=body)
        self._handle_response(response)

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "Cred":
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()


class AsyncCred(_CredBase):
    """Asynchronous client for the Cred credential delegation API."""

    def __init__(
        self,
        agent_token: Optional[str] = None,
        base_url: Optional[str] = None,
        sign_request: Optional[RequestSigner] = None,
    ) -> None:
        super().__init__(agent_token=agent_token, base_url=base_url, sign_request=sign_request)
        self._client = httpx.AsyncClient(
            base_url=self._base_url,
            headers=self._auth_headers(),
            timeout=30.0,
            event_hooks=self._event_hooks(asynchronous=True),
        )

    async def delegate(
        self,
        service: str,
        user_id: str,
        app_client_id: Optional[str] = None,
        scopes: Optional[list[str]] = None,
        agent_did: Optional[str] = None,
    ) -> DelegationResult:
        body: dict[str, Any] = {
            "service": service,
            "user_id": user_id,
            "token_format": "raw",
        }
        if app_client_id:
            body["appClientId"] = app_client_id
        if scopes:
            body["scopes"] = scopes
        if agent_did:
            body["agent_did"] = agent_did

        data = await self._request_json("POST", "/api/v1/delegate", body)
        return self._build_delegation_result(data)

    async def delegate_handle(
        self,
        service: str,
        user_id: str,
        app_client_id: Optional[str] = None,
        scopes: Optional[list[str]] = None,
        agent_did: Optional[str] = None,
        agent_identity: Optional[DpopSigningIdentity] = None,
    ) -> DelegationHandleResult:
        """Get a brokered Delegation Token; the provider token stays on the server.

        ``agent_identity`` (an :class:`AgentIdentity`) is required: the token
        is issued to that agent's did:key and bound to its key (RFC 9449), and
        the request carries a DPoP proof. Pass ``result.token`` and the same
        identity to :meth:`use`. Raises ``CredError`` (``invalid_config``)
        without an identity, before any HTTP call.
        """
        body, headers = self._delegate_handle_request(
            service, user_id, app_client_id, scopes, agent_did, agent_identity,
        )
        data = await self._request_json("POST", _ROOT_DELEGATION_PATH, body, headers)
        return self._build_delegation_handle_result(data)

    async def redeem_delegation_grant(
        self, delegation_grant: str, *, agent_identity: DpopSigningIdentity,
    ) -> DelegationHandleResult:
        """Redeem a single-use delegation grant with the receiving agent's key."""
        body, headers = self._redeem_delegation_grant_request(delegation_grant, agent_identity)
        data = await self._request_json("POST", _TOKEN_EXCHANGE_PATH, body, headers)
        return self._build_delegation_handle_result(data)

    async def use(
        self,
        token: str,
        url: str,
        method: str = "GET",
        body: Optional[dict[str, Any]] = None,
        extra_headers: Optional[dict[str, str]] = None,
        *,
        agent_identity: Optional[DpopSigningIdentity] = None,
    ) -> BrokeredUseResult:
        """Broker an upstream request through the Cred server with a Delegation Token.

        ``token`` is ``DelegationHandleResult.token``; ``agent_identity`` must
        be the identity it was issued to. Both are required
        (``invalid_config`` otherwise). Sent as ``Authorization: DPoP <token>``
        with a DPoP proof bound to the token and this exact body.
        """
        request_body, proof_headers = self._use_request(
            token, url, method, body, extra_headers, agent_identity,
        )
        return self._build_brokered_use_result(await self._broker_request(_USE_PATH, request_body, proof_headers))

    async def list_github_issues(
        self, token: str, *, agent_identity: DpopSigningIdentity, owner: str, repo: str,
        page: int, per_page: int, admission_id: str, lookup: bool = False,
    ) -> GitHubIssuePageResult:
        """Exercise or look up a single GitHub issue page on an enrolled deployment."""
        body, headers = self._issue_page_request(token, owner, repo, page, per_page, admission_id, lookup, agent_identity)
        return self._build_issue_page_result(await self._broker_request(_EXERCISE_PATH, body, headers))

    async def _broker_request(
        self, path: str, request_body: dict[str, Any], proof_headers: Callable[[Optional[str]], dict[str, str]],
    ) -> dict[str, Any]:
        response = await self._client.post(path, json=request_body, headers=proof_headers(None))
        nonce = _dpop_challenge_nonce(response)
        if nonce is not None:
            self._assert_selected_protocol_version(response)
            response = await self._client.post(path, json=request_body, headers=proof_headers(nonce))
        return self._json_object(response)

    async def list_connections(
        self,
        user_id: str,
        app_client_id: Optional[str] = None,
    ) -> list[dict[str, Any]]:
        params: dict[str, str] = {"user_id": user_id}
        if app_client_id:
            params["app_client_id"] = app_client_id

        data = await self._request_json("GET", f"/api/v1/connections?{urlencode(params)}")
        return list(data.get("connections", []))

    async def get_user_connections(
        self,
        user_id: str,
        app_client_id: Optional[str] = None,
    ) -> list[Connection]:
        return self._build_connections(
            {"connections": await self.list_connections(user_id, app_client_id)},
        )

    async def revoke(
        self,
        service: str,
        user_id: str,
        app_client_id: Optional[str] = None,
    ) -> None:
        params: dict[str, str] = {"user_id": user_id}
        if app_client_id:
            params["app_client_id"] = app_client_id

        await self._request_no_content("DELETE", f"/api/v1/connections/{service}?{urlencode(params)}")

    async def revoke_agent(self, agent_id: str) -> None:
        await self._request_no_content("POST", f"/api/v1/agents/{agent_id}/revoke-all", {})

    async def _request_json(
        self,
        method: str,
        path: str,
        body: Optional[dict[str, Any]] = None,
        headers: Optional[dict[str, str]] = None,
    ) -> dict[str, Any]:
        response = await self._client.request(method, path, json=body, headers=headers)
        return self._json_object(response)

    async def _request_no_content(self, method: str, path: str, body: Optional[dict[str, Any]] = None) -> None:
        response = await self._client.request(method, path, json=body)
        self._handle_response(response)

    async def close(self) -> None:
        await self._client.aclose()

    async def __aenter__(self) -> "AsyncCred":
        return self

    async def __aexit__(self, *args: Any) -> None:
        await self.close()
