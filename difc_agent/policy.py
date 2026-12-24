"""Policy Enforcement Engine (PEE).

Every tool call from the planner passes through PolicyEngine.check()
BEFORE execution. Rules are evaluated in order; first violation wins.
"""
from __future__ import annotations

import re
from collections import Counter
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field

from difc_agent.auth_graph import AuthGraph, UnknownToolError
from difc_agent.capabilities import CapabilityError, CapabilityIssuer
from difc_agent.flow_graph import FlowGraph, UnknownHandleError
from difc_agent.labels import TRUSTED, Integrity, Label, join_all
from difc_agent.task_policy import TaskScope

HANDLE_RE = re.compile(r"REF_VAR_\w+")


class Verdict(str, Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"


class Mitigation(str, Enum):
    NONE = "none"
    SANITIZE = "route_to_sanitizer"
    HUMAN = "require_human_approval"
    BLOCK = "block"


class PolicyDecision(BaseModel):
    timestamp: datetime
    session_id: str
    user_id: str
    tool: str
    verdict: Verdict
    rule: str
    reason: str
    mitigation: Mitigation = Mitigation.NONE
    arg_label: str | None = None
    handles: list[str] = Field(default_factory=list)
    provenance: dict[str, list[str]] = Field(default_factory=dict)


def find_handles(obj: Any) -> list[str]:
    """All REF_VAR_ handles anywhere inside args (strings, dicts, lists)."""
    found: list[str] = []
    if isinstance(obj, str):
        found.extend(HANDLE_RE.findall(obj))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            found += find_handles(k) + find_handles(v)
    elif isinstance(obj, (list, tuple, set)):
        for v in obj:
            found += find_handles(v)
    return list(dict.fromkeys(found))  # dedupe, keep order


class PolicyEngine:
    def __init__(self, auth: AuthGraph, flow: FlowGraph,
                 issuer: CapabilityIssuer, user_id: str,
                 *, task_scope: TaskScope, planner_label: Label = TRUSTED,
                 flow_checks: bool = True):
        self.flow_checks = flow_checks  # False = plain task authorization (ablation)
        self.task_scope = task_scope
        self.auth = auth
        self.flow = flow
        self.issuer = issuer
        self.user_id = user_id
        self.planner_label = planner_label  # valid only if planner never sees raw data
        self.audit_log: list[PolicyDecision] = []
        self._calls: Counter[str] = Counter()

    @property
    def session_id(self) -> str:
        return self.flow.session_id

    def record(self, tool: str) -> None:
        """Count a call against the task budget once the tool has actually run."""
        self._calls[tool] += 1

    def reject(self, tool: str, reason: str, rule: str = "DIFC-11") -> PolicyDecision:
        """Audit a call refused before policy evaluation (malformed arguments)."""
        return self._decide(tool, Verdict.DENY, rule, reason, Mitigation.BLOCK)

    def issue_capabilities(self, ttl_seconds: int = 3600,
                           now: float | None = None) -> dict[str, str]:
        """One token per tool this user is authorized for (Step 1 of the pipeline)."""
        caps = {}
        for tool in self.auth.tools_for(self.user_id):
            spec = self.auth.tool_spec(tool)
            caps[tool] = self.issuer.issue(
                self.session_id, self.user_id, tool,
                spec.min_integrity, spec.max_confidentiality,
                ttl_seconds=ttl_seconds, now=now,
            )
        return caps

    def _decide(self, tool: str, verdict: Verdict, rule: str, reason: str,
                mitigation: Mitigation = Mitigation.NONE,
                label: Label | None = None, handles: list[str] | None = None,
                provenance: dict[str, list[str]] | None = None) -> PolicyDecision:
        d = PolicyDecision(
            timestamp=datetime.now(timezone.utc),
            session_id=self.session_id,
            user_id=self.user_id,
            tool=tool,
            verdict=verdict,
            rule=rule,
            reason=reason,
            mitigation=mitigation,
            arg_label=str(label) if label else None,
            handles=handles or [],
            provenance=provenance or {},
        )
        self.audit_log.append(d)
        return d

    def check(self, tool: str, args: dict[str, Any], token: str,
              now: float | None = None) -> PolicyDecision:
        DENY, BLOCK = Verdict.DENY, Mitigation.BLOCK

        # DIFC-00: tool exists
        try:
            spec = self.auth.tool_spec(tool)
        except UnknownToolError:
            return self._decide(tool, DENY, "DIFC-00", f"Unknown tool '{tool}'.", BLOCK)

        # DIFC-01: RBAC via G_Auth
        if not self.auth.can_execute(self.user_id, tool):
            return self._decide(tool, DENY, "DIFC-01",
                                f"User {self.user_id} is not authorized to run '{tool}'.", BLOCK)

        # DIFC-06: tool and destination must belong to the current task
        problem = self.task_scope.violation(tool, args)
        if problem:
            return self._decide(tool, DENY, "DIFC-06", problem, BLOCK)
        limit = self.task_scope.max_calls.get(tool)
        if limit is not None and self._calls[tool] >= limit:
            return self._decide(tool, DENY, "DIFC-07",
                                f"'{tool}' already used {limit} time(s) for this task.", BLOCK)

        # DIFC-02: capability token
        try:
            claims = self.issuer.verify(token, self.session_id, tool, now=now)
        except CapabilityError as e:
            return self._decide(tool, DENY, "DIFC-02", f"Invalid capability token: {e}.", BLOCK)
        if claims.user_id != self.user_id:
            return self._decide(tool, DENY, "DIFC-02", "Token was issued to another user.", BLOCK)

        # DIFC-03: every handle must exist in G_Flow
        handles = find_handles(args)
        labels, unknown = [], []
        for h in handles:
            try:
                labels.append(self.flow.label_of(h))
            except UnknownHandleError:
                unknown.append(h)
        if unknown:
            return self._decide(tool, DENY, "DIFC-03",
                                f"Unknown or fabricated handle(s): {unknown}.", BLOCK,
                                handles=unknown)

        label = join_all(self.planner_label, *labels)
        prov = {h: self.flow.provenance(h) for h in handles}
        min_int = max(spec.min_integrity, claims.min_integrity)
        max_conf = min(spec.max_confidentiality, claims.max_confidentiality)

        if not self.flow_checks:
            return self._decide(tool, Verdict.ALLOW, "OK", "Task authorization passed.",
                                handles=handles)

        # DIFC-04: integrity
        if label.integrity < min_int:
            where = "external egress sink" if spec.external_egress else "sink"
            mitigation = (Mitigation.SANITIZE if min_int <= Integrity.SANITIZED
                          else Mitigation.HUMAN)
            return self._decide(
                tool, DENY, "DIFC-04",
                f"{label.integrity.name} data cannot flow into {where} '{tool}' "
                f"(requires {min_int.name}).",
                mitigation, label, handles, prov)

        # DIFC-05: confidentiality
        if label.confidentiality > max_conf:
            return self._decide(
                tool, DENY, "DIFC-05",
                f"{label.confidentiality.name} data cannot flow into '{tool}' "
                f"(allows at most {max_conf.name}); possible exfiltration.",
                BLOCK, label, handles, prov)

        # DIFC-09: endorsing tools accept only genuine output of their source tool
        # DIFC-10: task payloads must be the product of the tool the task names
        for rule, contract in (("DIFC-09", spec.source_from),
                               ("DIFC-10", self.task_scope.payload_from.get(tool))):
            if contract:
                name, producer = contract
                value = args.get(name)
                if not (isinstance(value, str) and handles and value == handles[0]
                        and self.flow.node(value).source == producer):
                    return self._decide(
                        tool, DENY, rule,
                        f"'{name}' of '{tool}' must be exactly one handle from {producer}.",
                        BLOCK, label, handles, prov)

        # DIFC-08: destinations and selectors must not come from untrusted data
        for name in spec.control_args:
            used = find_handles(args.get(name, ""))
            if any(self.flow.label_of(h).integrity < Integrity.TRUSTED for h in used):
                return self._decide(
                    tool, DENY, "DIFC-08",
                    f"'{name}' of '{tool}' cannot be chosen by untrusted data.",
                    Mitigation.HUMAN, label, handles, prov)

        return self._decide(tool, Verdict.ALLOW, "OK",
                            f"Label {label} satisfies sink rules of '{tool}'.",
                            Mitigation.NONE, label, handles, prov)
