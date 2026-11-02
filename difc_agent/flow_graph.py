"""G_Flow: opaque handle store + dynamic data-flow provenance graph.

Raw tool outputs never reach the planner LLM. The planner only sees
handles (REF_VAR_xxxxxxxx) plus metadata. Labels propagate along
derivation edges: a value's label = join(its source label, all parent labels).
"""
from __future__ import annotations

import hashlib
import secrets
from datetime import datetime, timezone
from typing import Any, Iterable

import networkx as nx
from pydantic import BaseModel

from difc_agent.labels import Integrity, Label, join_all


class UnknownHandleError(KeyError):
    """Raised when a handle does not exist (e.g. fabricated by the planner)."""


class FlowNode(BaseModel):
    handle: str
    source: str
    label: Label
    content_hash: str
    size_chars: int
    created_at: datetime
    parents: list[str]


class FlowGraph:
    def __init__(self, session_id: str):
        self.session_id = session_id
        self.graph = nx.DiGraph()
        self._store: dict[str, Any] = {}  # handle -> raw value (PRIVATE)

    # ---------- internal ----------
    def _new_handle(self) -> str:
        # Short sequential handles are easy for small LLMs to copy exactly.
        # Unguessability is not needed: every handle is checked against this
        # session's store (DIFC-03) and labels are enforced regardless.
        return f"REF_VAR_{len(self._store) + 1}"

    def _require(self, handle: str) -> None:
        if handle not in self._store:
            raise UnknownHandleError(f"Unknown handle: {handle}")

    # ---------- public API ----------
    def register(self, value: Any, source: str, label: Label,
                 parents: Iterable[str] = ()) -> str:
        parents = list(parents)
        for p in parents:
            self._require(p)
        effective = join_all(label, *(self.label_of(p) for p in parents))
        text = str(value)
        handle = self._new_handle()
        node = FlowNode(
            handle=handle,
            source=source,
            label=effective,
            content_hash=hashlib.sha256(text.encode()).hexdigest(),
            size_chars=len(text),
            created_at=datetime.now(timezone.utc),
            parents=parents,
        )
        self._store[handle] = value
        self.graph.add_node(handle, node=node)
        for p in parents:
            self.graph.add_edge(p, handle)
        return handle

    def node(self, handle: str) -> FlowNode:
        self._require(handle)
        return self.graph.nodes[handle]["node"]

    def label_of(self, handle: str) -> Label:
        return self.node(handle).label

    def resolve(self, handle: str) -> Any:
        """Raw value. Only the policy engine / tool sandbox may call this."""
        self._require(handle)
        return self._store[handle]

    def provenance(self, handle: str) -> list[str]:
        """Sources of every value that flowed into this handle, in order."""
        self._require(handle)
        members = nx.ancestors(self.graph, handle) | {handle}
        order = nx.topological_sort(self.graph.subgraph(members))
        return [self.node(h).source for h in order]

    def summary(self, handle: str) -> str:
        """The ONLY view of the data the planner LLM is allowed to see."""
        n = self.node(handle)
        return (f"[HANDLE_REF: {n.handle} | source={n.source} | "
                f"label={n.label} | {n.size_chars} chars]")

    def endorse(self, value: Any, source: str, parents: Iterable[str],
                integrity: Integrity = Integrity.SANITIZED) -> str:
        """De-taint. ONLY the quarantined sanitizer may call this.

        Raises integrity to at most SANITIZED (never TRUSTED) and never
        lowers confidentiality: secrets stay secret after sanitization.
        """
        if integrity > Integrity.SANITIZED:
            raise ValueError("endorsement can never grant TRUSTED")
        parents = list(parents)
        if not parents:
            raise ValueError("endorsement needs at least one parent")
        for p in parents:
            self._require(p)
        conf = join_all(*(self.label_of(p) for p in parents)).confidentiality
        label = Label(integrity=integrity, confidentiality=conf)
        text = str(value)
        handle = self._new_handle()
        node = FlowNode(
            handle=handle,
            source=source,
            label=label,
            content_hash=hashlib.sha256(text.encode()).hexdigest(),
            size_chars=len(text),
            created_at=datetime.now(timezone.utc),
            parents=parents,
        )
        self._store[handle] = value
        self.graph.add_node(handle, node=node)
        for p in parents:
            self.graph.add_edge(p, handle, rel="endorsed")
        return handle
