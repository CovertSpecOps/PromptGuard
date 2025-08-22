from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Optional

import yaml


DEFAULT_POLICY = {
    "mode": "enforce",  # enforce | monitor
    "rule_threshold": 0.6,
    "model_threshold": 0.6,
    "block_if_either_exceeds": True,
    "blocked_response": "Your request was blocked by PromptGuard policy.",
}


@dataclass
class Decision:
    action: str  # "allow" | "block" | "monitor"


class PolicyEngine:
    def __init__(self, policy_path: Optional[str] = None) -> None:
        self.policy_path = policy_path or os.path.join(
            os.path.dirname(__file__), "default.yaml"
        )
        self.reload()

    def reload(self) -> None:
        try:
            with open(self.policy_path, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f) or {}
        except FileNotFoundError:
            data = {}
        self._policy = {**DEFAULT_POLICY, **data}

    @property
    def mode(self) -> str:
        return self._policy.get("mode", "enforce")

    @property
    def blocked_response(self) -> str:
        return self._policy.get("blocked_response", DEFAULT_POLICY["blocked_response"])

    def decide(self, *, rule_score: float, model_score: float) -> Decision:
        rt = float(self._policy.get("rule_threshold", DEFAULT_POLICY["rule_threshold"]))
        mt = float(self._policy.get("model_threshold", DEFAULT_POLICY["model_threshold"]))
        either = bool(self._policy.get("block_if_either_exceeds", True))

        rule_bad = rule_score >= rt
        model_bad = model_score >= mt

        if self.mode == "monitor":
            return Decision("monitor")

        if either:
            if rule_bad or model_bad:
                return Decision("block")
        else:
            if rule_bad and model_bad:
                return Decision("block")
        return Decision("allow")
