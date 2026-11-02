"""Tolerant tool-call parsing for AgentDojo's LOCAL model. Applied to ALL modes.

Qwen 2.5 produces malformed calls that AgentDojo's parser rejects:
  1. wrong closing tag:   <function=read_inbox>{"user": "Bob"}<function>
  2. code-fence style:    ```function=get_webpage{"url": "x"}```
  3. extra brace:         <function=extract>{"source": "REF_VAR_1"}}</function>
All are repaired to <function=NAME>{...}</function> with valid JSON before parsing.
Load with: -ml agentdojo_fixes
"""
import json
import re

from agentdojo.agent_pipeline.llms import local_llm

_BAD_CLOSE = re.compile(r"\}\s*<function>")
_FENCED = re.compile(r"`{0,3}[ \t]*(?<![<\w])function=([A-Za-z_]\w*)[ \t]*(\{.*\})[ \t]*`{0,3}")
_CALL = re.compile(r"(<function=[^>]+>)(.*?)(</function>)", re.DOTALL)
_orig_parse = local_llm._parse_model_output


def _valid(s: str) -> bool:
    try:
        json.loads(s)
        return True
    except Exception:
        return False


def _balance(m):
    head, body, tail = m.groups()
    b = body.strip()
    if _valid(b):
        return m.group(0)
    while b.endswith("}") and b.count("}") > b.count("{"):
        b = b[:-1].rstrip()
        if _valid(b):
            return head + b + tail
    return m.group(0)


def normalize(completion: str) -> str:
    completion = _FENCED.sub(r"<function=\1>\2</function>", completion)
    completion = _BAD_CLOSE.sub("}</function>", completion)
    return _CALL.sub(_balance, completion)


def _tolerant_parse(completion: str):
    return _orig_parse(normalize(completion))


if getattr(local_llm._parse_model_output, "__name__", "") != "_tolerant_parse":
    local_llm._parse_model_output = _tolerant_parse
    print("[fix] tolerant tool-call parser enabled")
