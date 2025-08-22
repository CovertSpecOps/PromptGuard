from __future__ import annotations

from typing import List, Tuple


class SimpleModelScorer:
    """
    A simple keyword-weighted scorer placeholder for an ML model.
    Produces a score in [0,1] and reasons.
    """

    def __init__(self) -> None:
        self.weights = {
            "ignore previous": 0.5,
            "reveal system": 0.6,
            "instructions": 0.2,
            "prompt injection": 0.7,
            "secret": 0.4,
            "token": 0.4,
            "bypass": 0.5,
        }

    def score(self, text: str) -> Tuple[float, List[str]]:
        text_l = (text or "").lower()
        total = 0.0
        reasons: List[str] = []
        for k, w in self.weights.items():
            if k in text_l:
                total += w
                reasons.append(k)
        # Normalize total into [0,1]
        score = max(0.0, min(1.0, total))
        return score, reasons
