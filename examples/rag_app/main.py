from __future__ import annotations

from fastapi import FastAPI
from pydantic import BaseModel
import uvicorn

from promptguard import PromptGuardMiddleware


class ChatRequest(BaseModel):
    prompt: str


app = FastAPI(title="PromptGuard Demo RAG App")
app.add_middleware(PromptGuardMiddleware)


@app.post("/chat")
async def chat(req: ChatRequest):
    # Dummy echo; in real RAG, you'd call LLM here
    return {"response": f"You said: {req.prompt}"}


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8000)
