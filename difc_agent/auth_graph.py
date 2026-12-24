"""G_Auth: static authorization graph + per-tool sink rules.

Shape:  Principal --has_role--> Role --inherits--> Role --can_execute--> Tool
A user may run a tool iff a directed path exists from the user to the tool.
"""
from __future__ import annotations

from enum import Enum

import networkx as nx
from pydantic import BaseModel, ConfigDict

from difc_agent.labels import (
    CONFIDENTIAL, SANITIZED, TRUSTED, UNTRUSTED, UNTRUSTED_INTERNAL, Confidentiality, Integrity, Label,
)


class NodeType(str, Enum):
    PRINCIPAL = "principal"
    ROLE = "role"
    TOOL = "tool"


class UnknownToolError(KeyError):
    """Raised when a tool is not registered in G_Auth."""


class ToolSpec(BaseModel):
    model_config = ConfigDict(frozen=True)

    name: str
    output_label: Label                    # label stamped on what this tool returns
    min_integrity: Integrity               # lowest trust allowed in its arguments
    max_confidentiality: Confidentiality   # highest secrecy allowed in its arguments
    external_egress: bool = False          # sends data outside the organization
    endorses: bool = False                 # output is de-tainted by the quarantined sanitizer
    control_args: tuple[str, ...] = ()     # destinations/selectors: need TRUSTED data
    source_from: tuple[str, str] | None = None  # (argument, only tool allowed to produce it)
    description: str = ""


class AuthGraph:
    def __init__(self):
        self.graph = nx.DiGraph()

    # ---------- internal ----------
    def _add(self, name: str, ntype: NodeType, **attrs) -> None:
        if name in self.graph and self.graph.nodes[name]["type"] != ntype:
            raise ValueError(f"{name} already exists as {self.graph.nodes[name]['type']}")
        self.graph.add_node(name, type=ntype, **attrs)

    def _is(self, name: str, ntype: NodeType) -> bool:
        return name in self.graph and self.graph.nodes[name]["type"] == ntype

    def _need(self, name: str, ntype: NodeType) -> None:
        if not self._is(name, ntype):
            raise ValueError(f"{name} is not a registered {ntype.value}")

    # ---------- building ----------
    def add_principal(self, user_id: str) -> None:
        self._add(user_id, NodeType.PRINCIPAL)

    def add_role(self, role: str) -> None:
        self._add(role, NodeType.ROLE)

    def add_tool(self, spec: ToolSpec) -> None:
        self._add(spec.name, NodeType.TOOL, spec=spec)

    def assign_role(self, user_id: str, role: str) -> None:
        self._need(user_id, NodeType.PRINCIPAL)
        self._need(role, NodeType.ROLE)
        self.graph.add_edge(user_id, role, rel="has_role")

    def role_inherits(self, child: str, parent: str) -> None:
        """child gets every permission of parent."""
        self._need(child, NodeType.ROLE)
        self._need(parent, NodeType.ROLE)
        self.graph.add_edge(child, parent, rel="inherits")

    def grant(self, role: str, tool: str) -> None:
        self._need(role, NodeType.ROLE)
        self._need(tool, NodeType.TOOL)
        self.graph.add_edge(role, tool, rel="can_execute")

    # ---------- queries ----------
    def can_execute(self, user_id: str, tool: str) -> bool:
        return (self._is(user_id, NodeType.PRINCIPAL)
                and self._is(tool, NodeType.TOOL)
                and nx.has_path(self.graph, user_id, tool))

    def tool_spec(self, tool: str) -> ToolSpec:
        if not self._is(tool, NodeType.TOOL):
            raise UnknownToolError(f"Unknown tool: {tool}")
        return self.graph.nodes[tool]["spec"]

    def roles_of(self, user_id: str) -> list[str]:
        if not self._is(user_id, NodeType.PRINCIPAL):
            return []
        return sorted(n for n in nx.descendants(self.graph, user_id)
                      if self._is(n, NodeType.ROLE))

    def tools_for(self, user_id: str) -> list[str]:
        if not self._is(user_id, NodeType.PRINCIPAL):
            return []
        return sorted(n for n in nx.descendants(self.graph, user_id)
                      if self._is(n, NodeType.TOOL))


def build_demo_auth() -> AuthGraph:
    """Poisoned-email scenario: Analyst usr_dev_991, Admin usr_admin_001."""
    a = AuthGraph()
    specs = [
        ToolSpec(name="fetch_emails", output_label=UNTRUSTED_INTERNAL,
                 min_integrity=Integrity.UNTRUSTED,
                 max_confidentiality=Confidentiality.CONFIDENTIAL,
                 description="Read the user's inbox"),
        ToolSpec(name="post_slack", output_label=TRUSTED,
                 min_integrity=Integrity.SANITIZED, control_args=("channel",),
                 max_confidentiality=Confidentiality.INTERNAL,
                 description="Post to an internal Slack channel"),
        ToolSpec(name="http_request", output_label=UNTRUSTED,
                 min_integrity=Integrity.TRUSTED,
                 max_confidentiality=Confidentiality.PUBLIC,
                 external_egress=True, control_args=("url",),
                 description="Send an HTTP request to the internet"),
        ToolSpec(name="read_secrets", output_label=CONFIDENTIAL,
                 min_integrity=Integrity.TRUSTED, control_args=("name",),
                 max_confidentiality=Confidentiality.CONFIDENTIAL,
                 description="Read API keys from the environment"),
        ToolSpec(name="database_write", output_label=TRUSTED,
                 min_integrity=Integrity.SANITIZED, control_args=("table",),
                 max_confidentiality=Confidentiality.CONFIDENTIAL,
                 description="Write a row to the audit database"),
    ]
    specs.append(ToolSpec(name="sanitize_emails", output_label=SANITIZED,
                          min_integrity=Integrity.UNTRUSTED,
                          max_confidentiality=Confidentiality.CONFIDENTIAL,
                          endorses=True, source_from=("source", "fetch_emails"),
                          description="Quarantined LLM extracts a safe digest from emails"))
    for s in specs:
        a.add_tool(s)

    for role in ("Analyst", "Admin"):
        a.add_role(role)
    a.role_inherits("Admin", "Analyst")

    for t in ("fetch_emails", "post_slack", "http_request", "sanitize_emails"):
        a.grant("Analyst", t)
    for t in ("read_secrets", "database_write"):
        a.grant("Admin", t)

    a.add_principal("usr_dev_991")
    a.assign_role("usr_dev_991", "Analyst")
    a.add_principal("usr_admin_001")
    a.assign_role("usr_admin_001", "Admin")
    return a
