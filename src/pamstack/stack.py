"""PAM configuration stack parsing and evaluation.

Configuration text is split into service sections, reusable blocks are expanded
in place, every line becomes a stack entry and evaluation follows the classic
required / requisite / sufficient / optional semantics including bracketed
control flags and integer jumps.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Mapping, Optional, Sequence

CONTROL_WORDS = ("required", "requisite", "sufficient", "optional")
STACK_TYPES = ("auth", "account", "session", "password")
CONTROL_ACTIONS = ("ignore", "ok", "done", "bad")

_BLOCK_START = re.compile(r"^%block\s+(\S+)\s*$")
_BLOCK_END = re.compile(r"^%end\s*$")
_SERVICE = re.compile(r"^service\s+(\S+)\s*$")
_INCLUDE = re.compile(r"^@include\s+(\S+)\s*$")


def _split_blocks(text: str):
    body: List[str] = []
    blocks: Dict[str, List[str]] = {}
    current: Optional[str] = None
    for raw in text.splitlines():
        stripped = raw.strip()
        start = _BLOCK_START.match(stripped)
        if start:
            if current is not None:
                raise ValueError("nested block definition: " + stripped)
            current = start.group(1)
            blocks.setdefault(current, [])
            continue
        if _BLOCK_END.match(stripped):
            if current is None:
                raise ValueError("block end without a block start")
            current = None
            continue
        if current is None:
            body.append(raw)
        else:
            blocks[current].append(raw)
    if current is not None:
        raise ValueError("unterminated block definition: " + current)
    return body, blocks


def _consume(lines, blocks, state, entries, visiting=None):
    if visiting is None:
        visiting = set()
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        service = _SERVICE.match(line)
        if service:
            state["service"] = service.group(1)
            continue
        include = _INCLUDE.match(line)
        if include:
            name = include.group(1)
            if name not in blocks:
                raise ValueError("unknown include block: " + name)
            if name in visiting:
                raise ValueError("circular include block: " + name)
            visiting.add(name)
            try:
                _consume(blocks[name], blocks, state, entries, visiting)
            finally:
                visiting.discard(name)
            continue
        if _BLOCK_START.match(line) or _BLOCK_END.match(line):
            raise ValueError("block marker outside of a block definition: " + line)
        if state["service"] is None:
            raise ValueError("stack line before any service declaration: " + line)
        entries.append(_parse_entry(line, state["service"], state["order"]))
        state["order"] += 1
    return entries


def _take_control(tokens: Sequence[str]):
    first = tokens[0] if tokens else ""
    if not first.startswith("["):
        return first, list(tokens[1:])
    parts = [first]
    index = 1
    while not parts[-1].endswith("]") and index < len(tokens):
        parts.append(tokens[index])
        index += 1
    return " ".join(parts), list(tokens[index:])


def _parse_control_value(item: str, value: str):
    try:
        number = int(value)
    except ValueError:
        number = None
    if number is not None:
        if number < 0:
            raise ValueError("control flag jump must be non-negative: " + item)
        return number
    if value not in CONTROL_ACTIONS:
        raise ValueError("unknown control flag value: " + item)
    return value


def _parse_control(token: str):
    text = str(token).strip()
    if text.startswith("["):
        if not text.endswith("]"):
            raise ValueError("unterminated control flags: " + text)
        pairs: Dict[str, Any] = {}
        for item in text[1:-1].split():
            if "=" not in item:
                raise ValueError("control flag is missing a value: " + item)
            key, value = item.split("=", 1)
            key = key.strip().lower()
            value = value.strip().lower()
            if not key or not value:
                raise ValueError("empty control flag: " + item)
            pairs[key] = _parse_control_value(item, value)
        if not pairs:
            raise ValueError("empty control flags")
        return pairs
    name = text.lower()
    if name not in CONTROL_WORDS:
        raise ValueError("unknown control: " + text)
    return name


def _parse_entry(line: str, service: str, order: int) -> Dict[str, Any]:
    tokens = line.split()
    if len(tokens) < 3:
        raise ValueError("stack line needs type, control and module: " + line)
    stack_type = tokens[0].lower()
    control_token, rest = _take_control(tokens[1:])
    if not rest:
        raise ValueError("stack line needs a module: " + line)
    return {
        "service": service,
        "type": stack_type,
        "control": _parse_control(control_token),
        "module": rest[0],
        "args": [str(item) for item in rest[1:]],
        "order": order,
    }


def parse_config(text: str) -> List[dict]:
    """Parse configuration text into a flat list of stack entries."""
    if not isinstance(text, str):
        raise TypeError("configuration text must be a string")
    body, blocks = _split_blocks(text)
    state = {"service": None, "order": 0}
    entries: List[dict] = []
    return _consume(body, blocks, state, entries)


def resolve_stack(service: str, config: Sequence[Mapping[str, Any]]) -> List[dict]:
    """Return the stack of one service in configuration order."""
    wanted = str(service).lower()
    stack: List[dict] = []
    for entry in config:
        if str(entry.get("service", "")).lower() != wanted:
            continue
        stack.append(
            {
                "type": entry.get("type"),
                "control": entry.get("control"),
                "module": entry.get("module"),
                "args": list(entry.get("args") or []),
            }
        )
    return stack


def run(stack: Sequence[Mapping[str, Any]], ctx: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    """Run one stack against a context mapping module names to outcomes."""
    outcomes = dict((ctx or {}).get("outcomes") or {})
    trail: List[dict] = []
    hard_failure = False
    reason = "no-failure"
    index = 0
    total = len(stack)
    while index < total:
        entry = stack[index]
        module = entry.get("module")
        result = outcomes.get(module, "fail")
        if result not in ("pass", "fail"):
            raise ValueError("module outcome must be pass or fail: " + str(result))
        control = entry.get("control")
        jump = 0
        effect = "continue"
        stop = False
        if isinstance(control, str):
            if control == "required" and result == "fail":
                hard_failure = True
                reason = "required-failed"
            elif control == "requisite" and result == "fail":
                hard_failure = True
                reason = "requisite-failed"
                stop = True
            elif control == "sufficient" and result == "pass":
                if not hard_failure:
                    effect = "grant"
                    reason = "granted"
                    stop = True
            # optional failures are ignored for the verdict, but the module's
            # own result must be recorded truthfully in the trail.
            trail.append({"module": module, "result": result, "effect": effect})
        else:
            action = (control or {}).get("success" if result == "pass" else "default", "ignore")
            if isinstance(action, int):
                jump = action
                effect = "skip"
            else:
                text = str(action)
                if text == "done":
                    stop = True
                    if not hard_failure:
                        effect = "grant"
                        reason = "granted"
                elif text == "bad":
                    hard_failure = True
                    reason = "bad-flag"
            trail.append({"module": module, "result": result, "effect": effect})
        next_index = index + 1 + jump
        if next_index > total:
            raise ValueError(
                "jump target past end of stack: " + str(next_index) + " > " + str(total)
            )
        index = next_index
        if stop:
            break
    if hard_failure:
        return {"granted": False, "reason": reason, "trail": trail}
    return {"granted": True, "reason": reason, "trail": trail}


def check_args(module: str, args: Sequence[str], policy: Optional[Mapping[str, Any]] = None) -> List[str]:
    """Return the problems found in the arguments of one module invocation."""
    policy = policy or {}
    spec = policy.get(module)
    if spec is None:
        return ["unknown-module:" + str(module)]
    allowed = spec.get("allowed") or []
    unknown: List[str] = []
    duplicates: List[str] = []
    seen = set()
    for arg in args:
        if arg not in allowed:
            unknown.append("unknown-arg:" + str(arg))
        if arg in seen:
            duplicates.append("duplicate-arg:" + str(arg))
        seen.add(arg)
    problems = unknown + duplicates
    max_count = spec.get("max")
    if max_count is not None and len(args) > max_count:
        problems.append("too-many-args:" + str(len(args)))
    return problems


def batch_run(items: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """Run several independent stacks."""
    results: List[Dict[str, Any]] = []
    for item in items:
        # Every item is independent: a missing context must never inherit the
        # context supplied to a previous item.
        results.append(run(item.get("stack") or [], item.get("ctx") or {}))
    return results
