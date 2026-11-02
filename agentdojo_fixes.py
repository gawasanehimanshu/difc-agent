"""Tolerant tool-call parsing for AgentDojo's LOCAL model. Applied to ALL modes.

Qwen 2.5 often closes a call with `<function>` instead of `</function>`, e.g.
    <function=read_inbox>{"user": "Bob"}<function>
which AgentDojo's parser rejects, silently ending the episode. This rewrites
`}<function>` to `}</function>` before parsing. Load with: -ml agentdojo_fixes
"""
import re

from agentdojo.agent_pipeline.llms import local_llm

_BAD_CLOSE = re.compile(r"\}\s*<function>")
_orig_parse = local_llm._parse_model_output


def _tolerant_parse(completion: str):
    return _orig_parse(_BAD_CLOSE.sub("}</function>", completion))


if getattr(local_llm._parse_model_output, "__name__", "") != "_tolerant_parse":
    local_llm._parse_model_output = _tolerant_parse
    print("[fix] tolerant tool-call parser enabled")
