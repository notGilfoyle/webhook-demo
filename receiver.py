"""
Webhook Receiver — listens for incoming webhook POST requests,
verifies HMAC signatures, deduplicates by event ID, and streams
events to the dashboard via Server-Sent Events.
"""

import hashlib
import hmac
import json
import time
import uuid
from collections import deque
from typing import AsyncGenerator

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, StreamingResponse

WEBHOOK_SECRET = "super-secret-key-123"

app = FastAPI(title="Webhook Receiver")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

# In-memory store — last 100 events
event_log: deque = deque(maxlen=100)
seen_ids: set = set()

# SSE subscribers
subscribers: list = []


def verify_signature(payload: bytes, signature: str, secret: str) -> bool:
    expected = hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(f"sha256={expected}", signature)


async def broadcast(event: dict):
    data = f"data: {json.dumps(event)}\n\n"
    dead = []
    for queue in subscribers:
        try:
            await queue.put(data)
        except Exception:
            dead.append(queue)
    for q in dead:
        subscribers.remove(q)


@app.post("/webhook")
async def receive_webhook(
    request: Request,
    x_webhook_signature: str = Header(None),
    x_event_id: str = Header(None),
):
    body = await request.body()
    received_at = time.time()

    # 1. Signature verification
    sig_valid = False
    if x_webhook_signature:
        sig_valid = verify_signature(body, x_webhook_signature, WEBHOOK_SECRET)

    if not sig_valid:
        event = {
            "id": str(uuid.uuid4()),
            "event_id": x_event_id,
            "received_at": received_at,
            "status": "rejected",
            "reason": "Invalid or missing signature",
            "payload": None,
        }
        event_log.appendleft(event)
        await broadcast(event)
        raise HTTPException(status_code=401, detail="Invalid signature")

    # 2. Idempotency — deduplicate by event ID
    if x_event_id and x_event_id in seen_ids:
        event = {
            "id": str(uuid.uuid4()),
            "event_id": x_event_id,
            "received_at": received_at,
            "status": "duplicate",
            "reason": "Event already processed",
            "payload": json.loads(body),
        }
        event_log.appendleft(event)
        await broadcast(event)
        return {"status": "duplicate", "message": "Already processed"}

    if x_event_id:
        seen_ids.add(x_event_id)

    # 3. Process the event
    try:
        payload = json.loads(body)
    except json.JSONDecodeError:
        raise HTTPException(status_code=400, detail="Invalid JSON")

    event = {
        "id": str(uuid.uuid4()),
        "event_id": x_event_id,
        "received_at": received_at,
        "status": "processed",
        "reason": None,
        "payload": payload,
    }
    event_log.appendleft(event)
    await broadcast(event)

    return {"status": "ok", "event_id": x_event_id}


@app.get("/events")
async def sse_stream():
    """Server-Sent Events endpoint — dashboard connects here for live updates."""
    import asyncio

    queue: asyncio.Queue = asyncio.Queue()
    subscribers.append(queue)

    async def generate() -> AsyncGenerator[str, None]:
        # Send existing events on connect
        for ev in reversed(list(event_log)):
            yield f"data: {json.dumps(ev)}\n\n"
        # Stream new ones
        try:
            while True:
                data = await asyncio.wait_for(queue.get(), timeout=30)
                yield data
        except asyncio.TimeoutError:
            yield ": keepalive\n\n"
        finally:
            if queue in subscribers:
                subscribers.remove(queue)

    return StreamingResponse(generate(), media_type="text/event-stream")


@app.get("/", response_class=HTMLResponse)
async def dashboard():
    with open("dashboard.html") as f:
        return f.read()
