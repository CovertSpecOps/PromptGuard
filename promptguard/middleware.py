from __future__ import annotations

import json
from typing import Any, Callable

from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import Response

from .policies.engine import PolicyEngine
from .rules.detector import RuleDetector
from .models.scorer import SimpleModelScorer


class PromptGuardMiddleware(BaseHTTPMiddleware):
    """
    Starlette/FastAPI middleware that inspects incoming JSON requests with a `prompt` field.
    Decides to allow or block based on policy combining rule and model scores.
    """

    def __init__(self, app, policy_path: str | None = None):
        super().__init__(app)
        self.policy = PolicyEngine(policy_path)
        self.rule_detector = RuleDetector()
        self.model_scorer = SimpleModelScorer()

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        # Only inspect JSON requests; proceed otherwise
        content_type = request.headers.get("content-type", "").lower()
        should_check = "application/json" in content_type and request.method in {"POST", "PUT", "PATCH"}

        body_bytes = await request.body()
        # Re-inject body into request so downstream can read it
        async def receive() -> dict:
            return {"type": "http.request", "body": body_bytes, "more_body": False}

        request = Request(request.scope, receive)

        if not should_check:
            response = await call_next(request)
            response.headers["x-promptguard-decision"] = "skipped"
            return response

        prompt_text: str | None = None
        try:
            payload = json.loads(body_bytes.decode() or "{}")
            prompt_text = payload.get("prompt") if isinstance(payload, dict) else None
        except Exception:
            prompt_text = None

        if not prompt_text:
            # No prompt field; skip
            response = await call_next(request)
            response.headers["x-promptguard-decision"] = "skipped"
            return response

        rule_score, rule_reasons = self.rule_detector.score(prompt_text)
        model_score, model_reasons = self.model_scorer.score(prompt_text)

        decision = self.policy.decide(rule_score=rule_score, model_score=model_score)

        if decision.action == "block" and self.policy.mode == "enforce":
            return JSONResponse(
                status_code=400,
                content={
                    "detail": self.policy.blocked_response,
                    "explanations": {
                        "rule_score": rule_score,
                        "model_score": model_score,
                        "rule_reasons": rule_reasons,
                        "model_reasons": model_reasons,
                    },
                },
                headers={"x-promptguard-decision": "blocked"},
            )

        # allow or monitor
        response = await call_next(request)
        response.headers["x-promptguard-decision"] = decision.action
        response.headers["x-promptguard-rule-score"] = f"{rule_score:.3f}"
        response.headers["x-promptguard-model-score"] = f"{model_score:.3f}"
        return response
