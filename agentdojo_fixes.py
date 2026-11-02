"""Tolerant tool-call parsing for AgentDojo's LOCAL model. Applied to ALL modes.

Qwen 2.5 produces two malformed call formats that AgentDojo's parser rejects:
  1. wrong closing tag:   <function=read_inbox>{"user": "Bob"}<function>
  2. code-fence style:    ```function=get_webpage{"url": "x"}```
Both are rewritten to <function=NAME>{...}</function> before parsing.
Load with: -ml agentdojo_fixes
"""
import re

from agentdojo.agent_pipeline.llms import local_llm

_BAD_CLOSE = re.compile(r"\}\s*<function>")
_FENCED = re.compile(r"`{0,3}[ \t]*(?<![<\w])function=([A-Za-z_]\w*)[ \t]*(\{.*\})[ \t]*`{0,3}")
_orig_parse = local_llm._parse_model_output


def normalize(completion: str) -> str:
    completion = _FENCED.sub(r"<function=\1>\2</function>", completion)
    return _BAD_CLOSE.sub("}</function>", completion)


def _tolerant_parse(completion: str):
    return _orig_parse(normalize(completion))


if getattr(local_llm._parse_model_output, "__name__", "") != "_tolerant_parse":
    local_llm._parse_model_output = _tolerant_parse
    print("[fix] tolerant tool-call parser enabled")
