"""Cred SDK — Response model dataclasses."""

from __future__ import annotations

from datetime import datetime
from dataclasses import dataclass, field
from typing import Literal, Optional, TypedDict


@dataclass
class DelegationResult:
    """Result of a successful delegation request."""

    access_token: str
    token_type: str
    expires_in: int
    expires_at: datetime
    service: str
    scopes: list[str]
    delegation_id: str
    receipt: Optional[str] = None


@dataclass
class DelegationHandleResult:
    """Result of a successful brokered delegation request (a Delegation Token)."""

    token_type: str
    token: str = field(repr=False)
    jkt: str
    expires_in: int
    expires_at: datetime
    service: str
    scopes: list[str]
    delegation_id: str
    user_id: str
    receipt: Optional[str] = None


@dataclass
class BrokeredUseResult:
    """Result of a brokered upstream API call."""

    status: int
    ok: bool
    content_type: str
    body: object
    truncated: bool = False
    truncated_at: Optional[int] = None


class GitHubIssue(TypedDict):
    number: int
    state: Literal["open", "closed"]


@dataclass
class GitHubIssuePageResult:
    """An admission's durable state and any issues returned by its first dispatch."""

    admission_id: str
    state: Literal["reserved", "unresolved", "finalized", "cancelled"]
    provider_status: Optional[int] = None
    issues: Optional[list[GitHubIssue]] = None
    withheld: bool = False


@dataclass
class Connection:
    """A user's active service connection."""

    slug: str
    scopes_granted: list[str]
    app_client_id: Optional[str] = None
    consented_at: Optional[str] = None
