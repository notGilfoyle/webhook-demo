"""
Webhook Sender — simulates an event source that fires webhooks
to the receiver. Supports normal delivery, bad signatures, and
duplicate event simulation.
"""

import asyncio
import hashlib
import hmac
import json
import time
import uuid

import httpx
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

WEBHOOK_SECRET = "super-secret-key-123"
RECEIVER_URL = "http://localhost:8001/webhook"

app = FastAPI(title="Webhook Sender")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])


def sign(payload: bytes, secret: str) -> str:
    digest = hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


EVENT_TEMPLATES = {
    "order.created": lambda: {
        "type": "order.created",
        "order_id": f"ord_{uuid.uuid4().hex[:8]}",
        "customer": "Jane Doe",
        "amount": round(20 + (time.time() % 200), 2),
        "currency": "usd",
        "items": ["Widget A", "Gadget B"],
    },
    "payment.succeeded": lambda: {
        "type": "payment.succeeded",
        "payment_id": f"pay_{uuid.uuid4().hex[:8]}",
        "amount": round(50 + (time.time() % 500), 2),
        "currency": "usd",
        "method": "card",
    },
    "user.signup": lambda: {
        "type": "user.signup",
        "user_id": f"usr_{uuid.uuid4().hex[:8]}",
        "email": f"user{int(time.time()) % 9999}@example.com",
        "plan": "free",
    },
    "subscription.cancelled": lambda: {
        "type": "subscription.cancelled",
        "subscription_id": f"sub_{uuid.uuid4().hex[:8]}",
        "reason": "user_requested",
        "effective_date": "2026-07-01",
    },
    "shipment.dispatched": lambda: {
        "type": "shipment.dispatched",
        "shipment_id": f"shp_{uuid.uuid4().hex[:8]}",
        "tracking_number": f"TRK{int(time.time())}",
        "carrier": "FedEx",
        "estimated_delivery": "2026-06-05",
    },
}


async def fire(event_type: str, bad_signature: bool = False, event_id: str = None):
    if event_id is None:
        event_id = str(uuid.uuid4())

    payload = {
        "id": event_id,
        "created": int(time.time()),
        "data": EVENT_TEMPLATES[event_type](),
    }
    body = json.dumps(payload).encode()

    secret = "wrong-secret" if bad_signature else WEBHOOK_SECRET
    signature = sign(body, secret)

    headers = {
        "Content-Type": "application/json",
        "X-Webhook-Signature": signature,
        "X-Event-Id": event_id,
    }

    async with httpx.AsyncClient() as client:
        try:
            resp = await client.post(RECEIVER_URL, content=body, headers=headers, timeout=5)
            return {"sent": True, "status_code": resp.status_code, "response": resp.json()}
        except Exception as e:
            return {"sent": False, "error": str(e)}


@app.post("/send/{event_type}")
async def send_event(event_type: str):
    if event_type not in EVENT_TEMPLATES:
        return {"error": f"Unknown event type. Choose from: {list(EVENT_TEMPLATES)}"}
    result = await fire(event_type)
    return result


@app.post("/send-bad-signature/{event_type}")
async def send_bad_signature(event_type: str):
    """Sends a webhook with a wrong signature — receiver should reject it."""
    if event_type not in EVENT_TEMPLATES:
        return {"error": "Unknown event type"}
    result = await fire(event_type, bad_signature=True)
    return result


@app.post("/send-duplicate/{event_type}")
async def send_duplicate(event_type: str):
    """Fires the same event twice — second delivery should be flagged as duplicate."""
    if event_type not in EVENT_TEMPLATES:
        return {"error": "Unknown event type"}
    fixed_id = str(uuid.uuid4())
    first = await fire(event_type, event_id=fixed_id)
    await asyncio.sleep(0.3)
    second = await fire(event_type, event_id=fixed_id)
    return {"first": first, "second": second}


@app.post("/send-burst")
async def send_burst():
    """Fires one of each event type in quick succession."""
    results = []
    for event_type in EVENT_TEMPLATES:
        result = await fire(event_type)
        results.append({"event_type": event_type, **result})
        await asyncio.sleep(0.15)
    return results


@app.get("/event-types")
async def event_types():
    return list(EVENT_TEMPLATES.keys())
