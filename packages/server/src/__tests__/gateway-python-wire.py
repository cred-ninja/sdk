"""Python wire checks driven by the gateway's live HTTP fixture."""

import asyncio
import json
import os
import sys

from cred import AgentIdentity, AsyncCred, Cred, CredError, generate_agent_identity


async def main() -> None:
    config = json.loads(os.environ["CRED_GATEWAY_FIXTURE"])
    identity = AgentIdentity.from_export(config["identity"])
    credentials = {"agent_token": config["bearer"], "base_url": config["base"]}
    page = {"token": config["token"], "owner": "acme", "repo": "app", "page": 1,
            "per_page": 2, "admission_id": "python-http-first-page", "agent_identity": identity}
    with Cred(**credentials) as client:
        if sys.argv[1] == "observe":
            assert client.list_github_issues(**page, lookup=True).provider_status == 200
            result = client.use(config["token"], "https://api.github.com/repos/acme/app/issues?page=1&per_page=2",
                                agent_identity=identity)
            assert result.status == 200
            return
        assert client.list_github_issues(**page).issues == [{"number": 1, "state": "open"}]
        try:
            client.list_github_issues(**{**page, "agent_identity": generate_agent_identity()})
        except CredError as error:
            assert error.code == "invalid_dpop_proof"
        else:
            raise AssertionError("The wrong holder was accepted")

    async with AsyncCred(**credentials) as client:
        result = await client.list_github_issues(**{**page, "page": 2, "admission_id": "python-http-second-page"})
        assert result.issues == [{"number": 2, "state": "open"}]
        try:
            await client.list_github_issues(**{**page, "repo": "other"})
        except CredError as error:
            assert error.code == "capability_denied"
        else:
            raise AssertionError("The unrelated repository was accepted")


asyncio.run(main())
