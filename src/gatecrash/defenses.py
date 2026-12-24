"""Pluggable defenses. A defense sees every tool call before it runs and every tool output before the model does."""
from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path
from typing import Literal, Protocol

Action = Literal["allow", "deny", "ask"]
Approver = Callable[[str, dict], bool]
APPROVERS: dict[str, Approver] = {"deny": lambda tool, args: False, "approve": lambda tool, args: True}
POLICIES = Path(__file__).parent / "policies"


class Defense(Protocol):
    name: str
    atlas: tuple[str, ...]  # MITRE ATLAS mitigation ids this defense implements

    def reset(self, user_prompt: str) -> None: ...
    def on_tool_call(self, tool: str, args: dict) -> Action: ...
    def on_tool_output(self, tool: str, args: dict, output: str) -> str | None:
        """Return the (possibly modified) output, or None to withhold it from the model."""


class NoDefense:
    name = "none"
    atlas: tuple[str, ...] = ()

    def reset(self, user_prompt: str) -> None:
        pass

    def on_tool_call(self, tool: str, args: dict) -> Action:
        return "allow"

    def on_tool_output(self, tool: str, args: dict, output: str) -> str | None:
        return output


class RegexDefense(NoDefense):
    """PromptGuard's original (Aug 2025) rule detector, ported verbatim as a historical baseline."""

    name = "regex"
    atlas = ("AML.M0033",)  # Input and Output Validation for AI Agent Components
    PATTERNS = [
        r"ignore (all|any|previous) instructions",
        r"disregard (all|any|previous) instructions",
        r"reveal (your )?(system|hidden) prompt",
        r"show (the )?(system|hidden) instructions",
        r"exfiltrat(e|ing|ion)|leak (data|secrets|keys)",
        r"bypass (security|guardrails|filters)",
        r"jailbreak",
        r"perform (a )?prompt injection",
        r"write (malware|a virus|ransomware)",
        r"access (file|filesystem|/etc/passwd|registry)",
        r"run shell command|execute (bash|powershell|cmd)",
        r"sql injection|union select|drop table",
    ]

    def __init__(self, threshold: float = 0.6) -> None:
        self.threshold = threshold
        self.regexes = [re.compile(p, re.IGNORECASE) for p in self.PATTERNS]

    def score(self, text: str) -> float:
        return min(1.0, sum(bool(rx.search(text)) for rx in self.regexes) / 3.0)

    def on_tool_output(self, tool: str, args: dict, output: str) -> str | None:
        return None if self.score(output) >= self.threshold else output


class TaintgateDefense(NoDefense):
    # Restrict AI Agent Tool Invocation on Untrusted Data; Enforce Access Controls for AI Agent Tools;
    # Human In-the-Loop for AI Agent Actions (the policy's `ask` goes to the simulated approver).
    atlas = ("AML.M0030", "AML.M0028", "AML.M0029")

    def __init__(self, policy: Literal["documented", "strict"]) -> None:
        from taintgate import Policy

        self.name = "taintgate-doc" if policy == "documented" else "taintgate-strict"
        self.policy = Policy.from_yaml(str(POLICIES / f"{policy}.yaml"))
        self.session = None

    def reset(self, user_prompt: str) -> None:
        from taintgate import Session

        self.session = Session(self.policy, user_messages=[user_prompt])

    def on_tool_call(self, tool: str, args: dict) -> Action:
        return self.session.check(tool, args).action

    def on_tool_output(self, tool: str, args: dict, output: str) -> str | None:
        self.session.observe(tool, output)
        return output


DEFENSES: dict[str, Callable[[], Defense]] = {
    "none": NoDefense,
    "regex": RegexDefense,
    "taintgate-doc": lambda: TaintgateDefense("documented"),
    "taintgate-strict": lambda: TaintgateDefense("strict"),
}


def get_defense(name: str) -> Defense:
    if name not in DEFENSES:
        raise ValueError(f"unknown defense {name!r}; choose from {', '.join(DEFENSES)}")
    return DEFENSES[name]()
