"""Property tests for the base URL a client accepts.

A client is built only for an https URL, or for an http URL whose host is
exactly localhost, 127.0.0.1 or [::1] in any letter case, with any port,
userinfo or path. Every other http host is refused at construction,
including hosts that only contain or resemble a loopback name, and so is
every other scheme. Whatever was accepted, a request leaves the process
only over https or to one of those three hosts: the second property reads
the URL at the transport, so a spelling the validator and httpx parse
differently cannot carry the agent token in cleartext to another host.

Fixed bugs this covers:
- 41e9243 HTTPS enforcement and its localhost exception were a security
  audit claim backed by three example URLs; a remote http URL must be
  refused by the sync and the async client.
- CHANGELOG 2.1.0 "Fixed: the TypeScript SDK accepts `http://[::1]` for local
  development": the loopback check compared the host with its brackets on and
  refused the IPv6 loopback; the Python client must keep accepting it and
  must send to it.
"""

from __future__ import annotations

import asyncio

import httpx
import respx
from hypothesis import assume, example, given, settings
from hypothesis import strategies as st

from cred import AsyncCred, Cred, CredError

TOKEN = "cred_at_property_token_3f9c2a71"
LOOPBACK = {"localhost": "localhost", "127.0.0.1": "127.0.0.1", "[::1]": "::1"}
NAMED_LOOKALIKES = (
    "localhost.evil.example",
    "127.0.0.1.evil.example",
    "evil.localhost",
    "localhost.",
    "127.0.0.1.",
    "localhost-evil.example",
    "localhostx",
    "xlocalhost",
    "1ocalhost",
    "127.0.0.2",
    "127.1",
    "0x7f.0.0.1",
    "2130706433",
    "0.0.0.0",
    "[::]",
    "[::2]",
    "[::11]",
    "[0:0:0:0:0:0:0:1]",
    "[::ffff:127.0.0.1]",
)
MALFORMED_LOOKALIKES = (
    "127.0.0.01",
    "localhost%2eevil.example",
    "127.0.0.1%2eevil.example",
    "\u24dbocalhost",
    "127\u30020\u30020\u30021",
)
USERINFO = ("", "", "user@", "user:secret@", "localhost@", "127.0.0.1@", "localhost:3456@", "evil.example@")
SUFFIXES = ("", "", "/", "//", "/cred", "/cred/", "/@evil.example", "?next=@evil.example", "#@evil.example")
OTHER_SCHEMES = ("ws", "wss", "ftp", "file", "htt", "httpx", "http+unix")
MANGLING = ("\\", "/", "@", "#", "?", ":", "%", " ", "\t", "\n", "\r", "\x00", "[", "]", ".", "\u3002", "\uff20")

PROPERTY_SETTINGS = settings(deadline=None, derandomize=True, database=None)


@st.composite
def letter_case(draw, text):
    flips = draw(st.lists(st.booleans(), min_size=len(text), max_size=len(text)))
    return "".join(ch.upper() if flip else ch for ch, flip in zip(text, flips))


@st.composite
def one_edit_from_localhost(draw):
    name = "localhost"
    position = draw(st.integers(0, len(name) - 1))
    char = draw(st.sampled_from("abclhostx01-"))
    edit = draw(st.sampled_from(("insert", "delete", "replace")))
    if edit == "insert":
        edited = name[:position] + char + name[position:]
    elif edit == "delete":
        edited = name[:position] + name[position + 1:]
    else:
        edited = name[:position] + char + name[position + 1:]
    assume(edited != name)
    return edited


def hosts_that_are_not_loopback(well_formed_only):
    domain = st.from_regex(r"[a-z][a-z0-9-]{0,8}[a-z0-9](\.[a-z][a-z0-9-]{0,8}[a-z0-9]){0,2}\.(com|example|test)", fullmatch=True)
    ipv4 = st.one_of(st.ip_addresses(v=4), st.ip_addresses(network="127.0.0.0/8")).map(str)
    ipv6 = st.ip_addresses(v=6).map(lambda address: f"[{address}]")
    lookalikes = NAMED_LOOKALIKES if well_formed_only else NAMED_LOOKALIKES + MALFORMED_LOOKALIKES
    return st.one_of(
        st.sampled_from(lookalikes),
        one_edit_from_localhost(),
        domain,
        ipv4.filter(lambda host: host != "127.0.0.1"),
        ipv6.filter(lambda host: host != "[::1]"),
    )


@st.composite
def base_urls(draw):
    """A URL and whether the documented rule accepts it."""
    kind = draw(st.sampled_from(("http", "http", "http", "http", "https", "other")))
    loopback = draw(st.sampled_from((True, False, False)))
    if loopback:
        authority = draw(st.sampled_from(sorted(LOOPBACK)))
    else:
        authority = draw(hosts_that_are_not_loopback(well_formed_only=kind == "https"))
    scheme = draw(st.sampled_from(OTHER_SCHEMES)) if kind == "other" else draw(letter_case(kind))
    port = draw(st.one_of(st.just(""), st.integers(0, 65535).map(lambda number: f":{number}")))
    url = f"{scheme}://{draw(st.sampled_from(USERINFO))}{draw(letter_case(authority))}{port}{draw(st.sampled_from(SUFFIXES))}"
    return url, kind == "https" or (kind == "http" and loopback)


@st.composite
def loopback_http_urls(draw):
    """An http URL for a documented loopback host, and that host as the transport names it."""
    authority = draw(st.sampled_from(sorted(LOOPBACK)))
    port = draw(st.one_of(st.just(""), st.integers(1, 65535).map(lambda number: f":{number}")))
    url = f"{draw(letter_case('http'))}://{draw(letter_case(authority))}{port}{draw(st.sampled_from(SUFFIXES))}"
    return url, LOOPBACK[authority]


@st.composite
def hostile_base_urls(draw):
    url, _ = draw(base_urls())
    for _ in range(draw(st.integers(0, 2))):
        position = draw(st.integers(0, len(url)))
        url = url[:position] + draw(st.sampled_from(MANGLING)) + url[position:]
    return draw(st.one_of(st.just(url), st.just(" " + url), st.just(url + "\n"), st.text(max_size=30)))


def _build(client_class, base_url):
    client = client_class(agent_token=TOKEN, base_url=base_url)
    built_for = client.base_url
    if client_class is Cred:
        client.close()
    else:
        asyncio.run(client.close())
    return built_for


def _requests_sent_by(client_class, base_url):
    """Build a client, make one call, and return the requests that reached the transport."""
    seen = []

    def record(request):
        seen.append(request)
        return httpx.Response(200, json={"connections": []})

    with respx.mock(assert_all_called=False) as router:
        router.route().mock(side_effect=record)
        if client_class is Cred:
            with Cred(agent_token=TOKEN, base_url=base_url) as client:
                client.list_connections(user_id="user_1")
        else:
            async def call():
                async with AsyncCred(agent_token=TOKEN, base_url=base_url) as client:
                    await client.list_connections(user_id="user_1")

            asyncio.run(call())
    return seen


@settings(PROPERTY_SETTINGS, max_examples=80)
@given(case=base_urls(), client_class=st.sampled_from((Cred, AsyncCred)))
@example(case=("http://[::1]:3456", True), client_class=Cred)
@example(case=("http://[::1]:3456", True), client_class=AsyncCred)
@example(case=("HTTP://LocalHost:3456/", True), client_class=Cred)
@example(case=("http://remote.example.com", False), client_class=Cred)
@example(case=("http://api.example.com:8080", False), client_class=AsyncCred)
@example(case=("http://localhost.evil.example", False), client_class=Cred)
@example(case=("http://127.0.0.1.evil.example:3456", False), client_class=Cred)
@example(case=("http://localhost@evil.example", False), client_class=Cred)
@example(case=("http://127.0.0.2:3456", False), client_class=Cred)
@example(case=("ws://localhost:3456", False), client_class=Cred)
def test_only_https_or_http_to_a_documented_loopback_host_is_accepted(case, client_class):
    url, accepted = case
    if accepted:
        assert _build(client_class, url) == url.rstrip("/")
        return
    try:
        _build(client_class, url)
    except CredError as error:
        assert error.code == "invalid_config"
        assert "HTTPS" in str(error)
    else:
        raise AssertionError(f"{client_class.__name__} accepted {url!r}")


@settings(PROPERTY_SETTINGS, max_examples=120)
@given(base_url=hostile_base_urls(), client_class=st.sampled_from((Cred, AsyncCred)))
@example(base_url="http://localhost@evil.example", client_class=Cred)
@example(base_url="http://localhost\\@evil.example", client_class=Cred)
@example(base_url="http://evil.example\\@localhost", client_class=Cred)
@example(base_url="http://localhost.evil.example/", client_class=AsyncCred)
@example(base_url=" https://evil.example", client_class=Cred)
@example(base_url="http://local\thost", client_class=Cred)
@example(base_url="https:evil.example", client_class=Cred)
def test_no_request_leaves_in_cleartext_for_a_host_that_is_not_loopback(base_url, client_class):
    try:
        requests = _requests_sent_by(client_class, base_url)
    except Exception:
        return
    for request in requests:
        scheme, host = request.url.scheme, request.url.host
        assert scheme in ("https", "") or (scheme == "http" and host in LOOPBACK.values()), (
            f"{base_url!r} sent a request to {str(request.url)!r}"
        )


@settings(PROPERTY_SETTINGS, max_examples=12)
@given(case=loopback_http_urls(), client_class=st.sampled_from((Cred, AsyncCred)))
@example(case=("http://[::1]:3456", "::1"), client_class=Cred)
@example(case=("http://[::1]:3456", "::1"), client_class=AsyncCred)
@example(case=("http://127.0.0.1:3456/", "127.0.0.1"), client_class=Cred)
def test_an_accepted_loopback_url_carries_the_agent_token_to_that_host(case, client_class):
    url, loopback_host = case

    requests = _requests_sent_by(client_class, url)

    assert len(requests) == 1
    assert requests[0].url.scheme == "http"
    assert requests[0].url.host == loopback_host
    assert requests[0].headers["Authorization"] == f"Bearer {TOKEN}"
