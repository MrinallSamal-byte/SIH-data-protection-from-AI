import uuid

import litellm
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from .guardrail import _REFUSAL, pre_call, post_call

app = FastAPI(title="GenAI DLP Gateway", version="1.0")

litellm.set_verbose = False  # suppress LiteLLM debug spam


class Message(BaseModel):
    role: str
    content: str


class ChatRequest(BaseModel):
    model: str
    messages: list[Message]
    temperature: float = 0.7
    max_tokens: int | None = None


def _refusal_response(request_id: str, model: str) -> dict:
    return {
        "id": f"chatcmpl-{request_id}",
        "object": "chat.completion",
        "model": model,
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": _REFUSAL},
                "finish_reason": "stop",
            }
        ],
        "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
    }


@app.post("/v1/chat/completions")
async def chat_completions(req: ChatRequest):
    request_id = str(uuid.uuid4())
    messages = [m.model_dump() for m in req.messages]

    decision, messages = await pre_call(messages, req.model, request_id)

    if decision == "BLOCK":
        return _refusal_response(request_id, req.model)

    # Forward to model via LiteLLM (unified API for OpenAI / Ollama / etc.)
    kwargs = {"model": req.model, "messages": messages, "temperature": req.temperature}
    if req.max_tokens:
        kwargs["max_tokens"] = req.max_tokens

    try:
        response = await litellm.acompletion(**kwargs)
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Upstream model error: {exc}") from exc

    reply = response.choices[0].message.content or ""
    reply = await post_call(reply, request_id, req.model)
    response.choices[0].message.content = reply

    return response
