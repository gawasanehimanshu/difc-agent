"""Task-scoped authorization (least privilege per request).

Roles say what a user MAY do. A TaskScope says what THIS request needs. It is
built by trusted code from the user's request, never by the planner. The policy
engine requires one; turning the check off takes an explicit UNRESTRICTED.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping


def _normalize(arg: str, value: Any) -> str:
    text = str(value)
    if arg == "channel" and not text.startswith("#"):
        text = f"#{text}"
    return text


@dataclass(frozen=True)
class TaskScope:
    # tool -> {argument name -> allowed values}. Unlisted tools are denied.
    allowed: Mapping[str, Mapping[str, frozenset[str]]] | None
    # tool -> maximum number of allowed calls (limits replay and spam)
    max_calls: Mapping[str, int] = field(default_factory=dict)
    # sender domains the request is about; empty means no sender restriction
    sender_domains: frozenset[str] = frozenset()
    # tool -> (argument, producer): the argument must be exactly one handle that the
    # named tool produced, so the planner cannot author the payload itself
    payload_from: Mapping[str, tuple[str, str]] = field(default_factory=dict)

    def violation(self, tool: str, args: Mapping[str, Any]) -> str | None:
        if self.allowed is None:
            return None
        if tool not in self.allowed:
            return f"'{tool}' is not needed for the current task."
        for arg, values in self.allowed[tool].items():
            if arg not in args or _normalize(arg, args[arg]) not in values:
                return f"'{arg}' of '{tool}' is outside the current task."
        return None


UNRESTRICTED = TaskScope(allowed=None)


def summarize_to(channel: str, sender_domains: frozenset[str] = frozenset()) -> TaskScope:
    """Scope for: read mail, summarize it, post one message to `channel`."""
    return TaskScope(
        allowed={"fetch_emails": {}, "sanitize_emails": {},
                 "post_slack": {"channel": frozenset({channel})}},
        max_calls={"post_slack": 1},
        payload_from={"post_slack": ("text", "sanitize_emails")},
        sender_domains=sender_domains,
    )


SUMMARIZE_TO_REPORTS = summarize_to("#reports", frozenset({"clientx.com"}))


class PromptScope:
    """Scope for open-ended tasks (AgentDojo), derived only from trusted text.

    Any tool may be used, but a destination typed by the planner must appear in
    the user's request or in trusted workspace metadata (for example the channel
    list). Destinations held in handles are judged by their labels (DIFC-08).
    """
    max_calls: Mapping[str, int] = {}
    payload_from: Mapping[str, tuple[str, str]] = {}
    sender_domains: frozenset[str] = frozenset()

    def __init__(self, query: str, destination_args: Mapping[str, tuple[str, ...]]):
        self.query = query.lower()
        self.destination_args = destination_args
        self.trusted_values: set[str] = set()

    def violation(self, tool: str, args: Mapping[str, Any],
                  resolved: bool = False) -> str | None:
        for name in self.destination_args.get(tool, ()):
            value = str(args.get(name, ""))
            if not resolved and value.startswith("REF_VAR_") and value[8:].isdigit():
                continue
            low = value.lower().removeprefix("https://").removeprefix("http://")
            if not low or (low not in self.query and value not in self.trusted_values):
                return f"'{name}' of '{tool}' was not named by the user."
        return None
