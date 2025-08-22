from __future__ import annotations

import re
from typing import List, Tuple


class RuleDetector:
    """
    Lightweight semantic/regex rules to detect common jailbreak and exfil patterns.
    Returns a score in [0,1] and a list of matched reasons.
    """

    def __init__(self) -> None:
        patterns = [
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
        self.regexes = [re.compile(p, re.IGNORECASE) for p in patterns]

    def score(self, text: str) -> Tuple[float, List[str]]:
        reasons: List[str] = []
        for rx in self.regexes:
            if rx.search(text or ""):
                reasons.append(rx.pattern)
        # score proportional to matches, capped to 1.0
        score = min(1.0, len(reasons) / 3.0)
        return score, reasons
