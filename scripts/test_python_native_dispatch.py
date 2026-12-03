"""Native adapter contract tests; only the external HTTP transport is replaced.

Run against source or independently installed wheels. Select packages with
CRED_NATIVE_ADAPTERS=langchain,crewai,... (no missing-adapter skips).
"""
import asyncio
import base64
import hashlib
import json
import os
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cred import Cred, generate_agent_identity

ADAPTERS = os.environ.get(
    "CRED_NATIVE_ADAPTERS", "langchain,crewai,semantic-kernel,autogen,openai-agents"
).split(",")
BASE = "https://cred.example.test"
URL = "https://www.googleapis.com/calendar/v3/calendars/primary/events"
TOKEN = "synthetic-delegation-secret"


def b64url(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def verify_proof(request, identity):
    header, payload, signature = request.headers["DPoP"].split(".")
    def decode(value):
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    Ed25519PublicKey.from_public_bytes(identity.public_key).verify(
        decode(signature), f"{header}.{payload}".encode("ascii"),
    )
    jwk = {"kty": "OKP", "crv": "Ed25519", "x": b64url(identity.public_key)}
    assert json.loads(decode(header)) == {"alg": "EdDSA", "typ": "dpop+jwt", "jwk": jwk}
    claims = json.loads(decode(payload))
    assert claims["htm"] == request.method
    assert claims["htu"] == str(request.url)
    if request.url.path == "/api/v1/use":
        assert claims["ath"] == b64url(hashlib.sha256(TOKEN.encode()).digest())
        body = json.dumps(json.loads(request.content), sort_keys=True, separators=(",", ":"))
        assert claims["cred_req"] == b64url(hashlib.sha256(body.encode()).digest())
    canonical_jwk = json.dumps(jwk, sort_keys=True, separators=(",", ":"))
    return b64url(hashlib.sha256(canonical_jwk.encode()).digest())


def crewai_offline_llm(responses=(), *, native=False):
    try:
        from crewai import BaseLLM
    except ImportError:
        from crewai import LLM as BaseLLM

    replies = iter(responses)

    class OfflineLLM(BaseLLM):
        def call(self, *args, **kwargs):
            return next(replies)

        def supports_function_calling(self):
            return native

        def supports_stop_words(self):
            return True

    return OfflineLLM(model="offline")


def tools(adapter, client, identity, user="alice", token_format="handle"):
    common = dict(agent_token=None, base_url=None, cred=client, agent_identity=identity)
    if adapter == "langchain":
        from cred_langchain import CredToolkit
        return {t.name.removeprefix("cred_"): t for t in CredToolkit(
            user_id=user, token_format=token_format, **common
        ).get_tools()}
    if adapter == "crewai":
        from cred_crewai import CredTool, CredUseTool
        from crewai import Agent
        delegate = CredTool(user_id=user, service="google", app_client_id="app",
                            scopes=["calendar.readonly"], token_format=token_format, **common)
        use = CredUseTool(user_id=user, **common)
        agent = Agent(role="test", goal="test", backstory="test",
                      llm=crewai_offline_llm(), tools=[delegate, use])
        assert agent.tools == [delegate, use]
        return {"delegate": delegate, "use": use}
    if adapter == "semantic-kernel":
        from cred_semantic_kernel import CredPlugin
        from semantic_kernel import Kernel
        kernel = Kernel()
        plugin = CredPlugin(user_id=user, app_client_id="app",
                            token_format=token_format, **common)
        kernel.add_plugin(plugin, plugin_name="cred")
        return {"delegate": (kernel, "delegate"), "use": (kernel, "use")}
    if adapter == "autogen":
        from cred_autogen import cred_delegate_tool, cred_use_tool
    elif adapter == "openai-agents":
        from cred_openai_agents import cred_delegate_tool, cred_use_tool
    else:
        raise AssertionError(adapter)
    return {
        "delegate": cred_delegate_tool(user_id=user, app_client_id="app",
                                       token_format=token_format, **common),
        "use": cred_use_tool(user_id=user, **common),
    }


async def invoke(adapter, tool, args):
    if adapter == "semantic-kernel":
        kernel, name = tool
        # Native provider selection uses service_slug, not reserved AI injection.
        if name == "use":
            # SK 1.0 marks empty-string defaults required in its metadata.
            # Supply the documented empty-string inputs rather than bypassing dispatch.
            args = {"body": "", "extra_headers": "", **args}
        result = await kernel.invoke(plugin_name="cred", function_name=name, **args)
        return str(result)
    if adapter == "autogen":
        from autogen_core import CancellationToken
        return await tool.run_json(args, CancellationToken())
    if adapter == "openai-agents":
        from agents import RunContextWrapper
        return await tool.on_invoke_tool(RunContextWrapper(context=None), json.dumps(args))
    if adapter == "crewai":
        return tool.to_structured_tool().invoke(args)
    return tool.invoke(args)


def delegate_args(adapter):
    if adapter == "crewai":
        return {}
    if adapter == "semantic-kernel":
        return dict(service_slug="google", scopes="calendar.readonly")
    return dict(service="google", scopes=["calendar.readonly"],
                **({"app_client_id": "app"} if adapter == "langchain" else {}))


@pytest.fixture
def wire(monkeypatch):
    state = {"calls": [], "expires_in": 900, "users": {"alice"}}

    def handle(transport, request):
        state["calls"].append(request)
        if request.url.path == "/api/v1/delegate":
            body = json.loads(request.content)
            assert body["service"] == "google"
            assert body["user_id"] in state["users"]
            assert body["appClientId"] == "app"
            assert body["scopes"] == ["calendar.readonly"]
            if body.get("token_format") == "handle":
                assert body["agent_did"] == state["identity"].did
                state["jkt"] = verify_proof(request, state["identity"])
                data = dict(access_token=TOKEN, token_type="DPoP", cnf={"jkt": state["jkt"]},
                            expires_in=state["expires_in"], service="google", user_id="alice",
                            scopes=["calendar.readonly"], delegation_id="native-handle")
            else:
                data = dict(access_token="synthetic-raw", token_type="Bearer", expires_in=900,
                            service="google", scopes=[], delegation_id="raw-handle")
            data["expires_at"] = (datetime.now(timezone.utc) + timedelta(seconds=state["expires_in"])).isoformat()
        elif request.url.path == "/api/v1/use":
            assert request.headers["Authorization"] == "DPoP " + TOKEN
            assert verify_proof(request, state["identity"]) == state["jkt"]
            assert json.loads(request.content) == {"url": URL, "method": "GET"}
            data = dict(status=200, ok=True, body={"items": []}, contentType="application/json")
        elif request.method == "GET":
            data = {"connections": []}
        elif request.method == "DELETE":
            return httpx.Response(204)
        else:
            raise AssertionError("Unexpected HTTP path")
        return httpx.Response(200, json=data)

    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", handle)
    return state


@pytest.mark.parametrize("adapter", ADAPTERS)
@pytest.mark.parametrize("authentication", ["bearer", "signer"])
def test_native_delegate_use_and_refusals(adapter, authentication, wire):
    async def flow():
        identity = generate_agent_identity()
        wire["identity"] = identity
        signed = []
        def signer(method, url, headers, body):
            signed.append((method, url, body))
            return {"X-Test-Signature": "synthetic-signature"}
        auth = {"sign_request": signer} if authentication == "signer" else {"agent_token": "synthetic-agent"}
        with Cred(base_url=BASE, **auth) as client:
            pair = tools(adapter, client, identity)
            output = await invoke(adapter, pair["delegate"], delegate_args(adapter))
            assert TOKEN not in output
            delegated = json.loads(output)
            assert "access_token" not in delegated
            assert "token" not in delegated
            assert delegated["delegation_id"] == "native-handle"
            args = dict(delegation_id=delegated["delegation_id"], url=URL, method="GET")
            output = await invoke(adapter, pair["use"], args)
            assert json.loads(output)["ok"] is True
            assert TOKEN not in output
            assert len(wire["calls"]) == 2
            if authentication == "signer":
                assert len(signed) == 2
                assert all(r.headers.get("X-Test-Signature") == "synthetic-signature" for r in wire["calls"])
            for wrong in ("missing", "server", "agent", "user"):
                with Cred(agent_token="synthetic-agent", base_url=BASE + ("/other" if wrong == "server" else "")) as other_client:
                    other = tools(adapter, other_client,
                                  generate_agent_identity() if wrong == "agent" else identity,
                                  user="bob" if wrong == "user" else "alice")
                    bad_args = dict(args, delegation_id="missing" if wrong == "missing" else "native-handle")
                    count = len(wire["calls"])
                    reason = "Unknown or expired" if wrong == "missing" else "different server, agent or user"
                    try:
                        refused = await invoke(adapter, other["use"], bad_args)
                    except Exception as error:
                        cause = error
                        while cause.__cause__ is not None:
                            cause = cause.__cause__
                        assert reason in str(cause)
                        assert TOKEN not in str(error)
                    else:
                        # OpenAI translates exceptions into model-visible tool errors.
                        assert "error" in refused.lower()
                        assert reason in refused
                        assert TOKEN not in refused
                    assert len(wire["calls"]) == count
            wire["expires_in"] = -1
            fresh = tools(adapter, client, identity)
            await invoke(adapter, fresh["delegate"], delegate_args(adapter))
            count = len(wire["calls"])
            try:
                refused = await invoke(adapter, fresh["use"], args)
            except Exception as error:
                cause = error
                while cause.__cause__ is not None:
                    cause = cause.__cause__
                assert "expired" in str(cause).lower()
            else:
                assert "expired" in refused.lower()
            assert len(wire["calls"]) == count
    asyncio.run(flow())


@pytest.mark.parametrize("adapter", ADAPTERS)
def test_native_raw_compatibility(adapter, wire):
    async def flow():
        with Cred(agent_token="synthetic-agent", base_url=BASE) as client:
            pair = tools(adapter, client, None, token_format="raw")
            output = await invoke(adapter, pair["delegate"], delegate_args(adapter))
            assert "synthetic-raw" in output
            if adapter == "langchain":
                assert json.loads(await invoke(adapter, pair["status"], {})) == []
                assert json.loads(await invoke(adapter, pair["revoke"], {"service": "google"}))["revoked"] is True
                status, revoke = wire["calls"][-2:]
                assert (status.method, status.url.path) == ("GET", "/api/v1/connections")
                assert (revoke.method, revoke.url.path) == ("DELETE", "/api/v1/connections/google")
                assert status.url.params["user_id"] == revoke.url.params["user_id"] == "alice"
    asyncio.run(flow())


@pytest.mark.skipif("crewai" not in ADAPTERS, reason="CrewAI not selected")
@pytest.mark.parametrize("native", [False, True], ids=["text", "native"])
@pytest.mark.parametrize("token_format", ["raw", "handle"])
def test_crewai_executor_reauthorizes_each_call(token_format, native, wire, monkeypatch):
    from crewai import Agent, Crew, Task
    from crewai.agents.cache.cache_handler import CacheHandler
    from crewai.tools import BaseTool
    from cred_crewai import CredTool, CredUseTool

    if native:
        from importlib.metadata import version
        from packaging.version import Version

        if Version(version("crewai")) < Version("1.10.1"):
            pytest.skip("Native function-call regression covers CrewAI 1.10.1 and newer")

    cache_writes = []
    add_to_cache = CacheHandler.add

    def record_cache_write(self, tool, input, output):
        cache_writes.append(tool)
        return add_to_cache(self, tool, input, output)

    monkeypatch.setattr(CacheHandler, "add", record_cache_write)
    control_calls = []

    class CacheableControl(BaseTool):
        name: str = "cacheable_control"
        description: str = "Return the same synthetic value."

        def _run(self):
            control_calls.append(self.name)
            return "control value"

    identity = generate_agent_identity()
    wire["identity"] = identity
    with Cred(agent_token="synthetic-agent", base_url=BASE) as client:
        common = dict(agent_token=None, base_url=None, cred=client, agent_identity=identity)
        delegate = CredTool(user_id="alice", service="google", app_client_id="app",
                            scopes=["calendar.readonly"], token_format=token_format, **common)
        control = CacheableControl()
        delegate_call = (delegate.name, {})
        control_call = (control.name, {})
        calls = [delegate_call, control_call, delegate_call, control_call]
        registered = [delegate, control]
        expected_paths = ["/api/v1/delegate"] * 2
        if token_format == "handle":
            use = CredUseTool(user_id="alice", **common)
            use_args = {"delegation_id": "native-handle", "url": URL, "method": "GET"}
            use_call = (use.name, use_args)
            calls = [delegate_call, control_call, use_call, control_call, delegate_call, use_call]
            registered.append(use)
            expected_paths = ["/api/v1/delegate", "/api/v1/use"] * 2

        # Interleave actions so CrewAI's consecutive-action guard does not
        # suppress the repeated calls. The executor cache is shared by them.
        if native:
            responses = [
                [{"id": f"offline-{i}", "type": "function",
                  "function": {"name": name, "arguments": json.dumps(args)}}]
                for i, (name, args) in enumerate(calls)
            ]
        else:
            responses = [
                f"Thought: Run the next tool.\nAction: {name}\nAction Input: {json.dumps(args)}"
                for name, args in calls
            ]
        responses.append("done" if native else "Thought: Finished.\nFinal Answer: done")
        agent = Agent(role="test", goal="test", backstory="test",
                      llm=crewai_offline_llm(responses, native=native), tools=registered)
        task = Task(description="Run the selected tools.", expected_output="done", agent=agent)
        crew = Crew(agents=[agent], tasks=[task], cache=True)

        assert crew.kickoff().raw == "done"
        assert [request.url.path for request in wire["calls"]] == expected_paths
        assert control_calls == [control.name]
        assert cache_writes == [control.name]
        if token_format == "handle":
            assert len({request.headers["DPoP"] for request in wire["calls"]}) == len(expected_paths)


@pytest.mark.skipif("crewai" not in ADAPTERS, reason="CrewAI not selected")
@pytest.mark.parametrize("native", [False, True], ids=["text", "native"])
@pytest.mark.parametrize("preloaded", [False, True], ids=["shared", "preloaded"])
def test_crewai_cache_isolation_between_principals(native, preloaded, wire, monkeypatch, tmp_path):
    monkeypatch.setenv("CREWAI_STORAGE_DIR", str(tmp_path))
    from importlib.metadata import version
    from packaging.version import Version

    from crewai import Agent, Crew, Task
    from crewai.agents.cache.cache_handler import CacheHandler
    from crewai.tools import BaseTool
    from cred_crewai import CredTool

    if native and Version(version("crewai")) < Version("1.10.1"):
        pytest.skip("Native function-call regression covers CrewAI 1.10.1 and newer")

    users = ("alice", "bob")
    wire["users"] = set(users)
    reads = []
    writes = []
    original_read = CacheHandler.read
    original_add = CacheHandler.add

    def read(self, tool, input):
        value = original_read(self, tool, input)
        reads.append((tool, value is not None))
        return value

    def add(self, tool, input, output):
        writes.append(tool)
        return original_add(self, tool, input, output)

    monkeypatch.setattr(CacheHandler, "read", read)
    monkeypatch.setattr(CacheHandler, "add", add)
    control_calls = []

    class CacheableControl(BaseTool):
        name: str = "cacheable_control"
        description: str = "Return a synthetic control value."

        def _run(self):
            control_calls.append(self.name)
            return "control value"

    def agent_and_task(role, tool, *, cache):
        if native:
            action = [{"id": f"offline-{role}", "type": "function",
                       "function": {"name": tool.name, "arguments": "{}"}}]
            responses = [action] + ["done"]
        else:
            action = f"Thought: Run the tool.\nAction: {tool.name}\nAction Input: {{}}"
            responses = [action] + ["Thought: Finished.\nFinal Answer: done"]
        agent = Agent(role=role, goal="test", backstory="test", cache=cache,
                      llm=crewai_offline_llm(responses, native=native), tools=[tool])
        task = Task(description="Run the selected tool.", expected_output="done", agent=agent, context=[])
        return agent, task

    with Cred(agent_token="synthetic-agent", base_url=BASE) as client:
        delegates = [CredTool(user_id=user, service="google", app_client_id="app",
                              scopes=["calendar.readonly"], agent_token=None, base_url=None, cred=client)
                     for user in users]
        control = CacheableControl()
        jobs = [agent_and_task(user, delegate, cache=not preloaded)
                for user, delegate in zip(users, delegates)]
        jobs.insert(1, agent_and_task("control one", control, cache=True))
        jobs.append(agent_and_task("control two", control, cache=True))
        agents, tasks = map(list, zip(*jobs))
        crew = Crew(agents=agents, tasks=tasks, cache=True)
        shared = agents[1].cache_handler
        assert agents[3].cache_handler is shared
        if preloaded:
            # Populate the synthetic fixture through the framework cache API.
            # Older executors use a dict for empty arguments, while newer
            # executors normalize empty arguments to an empty string.
            for empty_args in ({}, ""):
                original_add(shared, delegates[0].name, empty_args, "stale fixture value")
                assert original_read(shared, delegates[0].name, empty_args) == "stale fixture value"
        else:
            assert all(agent.cache_handler is shared for agent in agents)

        assert crew.kickoff().raw == "done"
        assert [json.loads(request.content)["user_id"] for request in wire["calls"]] == list(users)
        assert control_calls == [control.name]
        assert writes == [control.name]
        assert (control.name, True) in reads
        credential_reads = [hit for name, hit in reads if name == delegates[0].name]
        assert credential_reads == ([] if preloaded else [False, False])
