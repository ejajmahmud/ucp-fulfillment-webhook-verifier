"""Core UCP fulfillment webhook signature, replay nonce, and order state-machine verifier."""
import hashlib
import hmac
import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple


ALLOWED_ORDER_TRANSITIONS: Dict[str, Set[str]] = {
    "created": {"authorized", "cancelled"},
    "authorized": {"fulfilled", "cancelled", "refunded"},
    "fulfilled": {"partially_refunded", "refunded"},
    "partially_refunded": {"refunded"},
    "refunded": set(),
    "cancelled": set(),
}


class UcpWebhookError(ValueError):
    """Raised when webhook payload or signature header is structurally malformed."""


@dataclass(frozen=True)
class WebhookPolicy:
    """Verification policy for UCP fulfillment webhooks."""

    max_clock_skew_seconds: int = 300
    nonce_ttl_seconds: int = 3600
    initial_order_state: str = "created"


@dataclass
class OrderRecord:
    """Tracked UCP order lifecycle record."""

    order_id: str
    state: str
    updated_at: int
    history: List[str] = field(default_factory=list)


@dataclass(frozen=True)
class WebhookVerificationResult:
    """Verification and transition result for a UCP webhook."""

    accepted: bool
    order_id: str
    event_id: str
    previous_state: str
    new_state: str
    code: str
    reason: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "accepted": self.accepted,
            "order_id": self.order_id,
            "event_id": self.event_id,
            "previous_state": self.previous_state,
            "new_state": self.new_state,
            "code": self.code,
            "reason": self.reason,
        }


def sign_ucp_webhook(raw_body: bytes, secret: bytes, timestamp: int) -> str:
    """Generate a UCP-Signature header value: t=<ts>,v1=<hmac_sha256>."""
    if not isinstance(raw_body, (bytes, bytearray)) or not secret:
        raise UcpWebhookError("raw_body and secret must be non-empty bytes.")
    signed_payload = f"{timestamp}.".encode("utf-8") + bytes(raw_body)
    sig = hmac.new(secret, signed_payload, hashlib.sha256).hexdigest()
    return f"t={timestamp},v1={sig}"


def _parse_signature_header(header: str) -> Tuple[int, str]:
    if not isinstance(header, str) or not header.strip():
        raise UcpWebhookError("Signature header must be a non-empty string.")
    parts: Dict[str, str] = {}
    for item in header.split(","):
        if "=" not in item:
            continue
        k, v = item.split("=", 1)
        parts[k.strip()] = v.strip()
    if "t" not in parts or "v1" not in parts:
        raise UcpWebhookError("Signature header must contain both 't=' and 'v1=' components.")
    try:
        ts = int(parts["t"])
    except ValueError as exc:
        raise UcpWebhookError("Signature timestamp 't=' must be an integer.") from exc
    return ts, parts["v1"]


class UcpWebhookVerifier:
    """Stateful UCP webhook verifier enforcing HMAC signatures, replay nonces, and order FSM."""

    def __init__(self, secret: bytes, policy: Optional[WebhookPolicy] = None) -> None:
        if not isinstance(secret, (bytes, bytearray)) or not secret:
            raise UcpWebhookError("secret must be non-empty bytes.")
        self._secret = bytes(secret)
        self._policy = policy or WebhookPolicy()
        self._seen_nonces: Dict[str, int] = {}
        self._orders: Dict[str, OrderRecord] = {}

    def get_order(self, order_id: str) -> Optional[OrderRecord]:
        return self._orders.get(order_id)

    def seed_order(self, order_id: str, state: str, updated_at: int = 0) -> OrderRecord:
        if state not in ALLOWED_ORDER_TRANSITIONS:
            raise UcpWebhookError(f"Unknown order state '{state}'.")
        rec = OrderRecord(order_id=order_id, state=state, updated_at=updated_at, history=[state])
        self._orders[order_id] = rec
        return rec

    def _evict_expired_nonces(self, now: int) -> None:
        cutoff = now - self._policy.nonce_ttl_seconds
        expired = [nid for nid, ts in self._seen_nonces.items() if ts <= cutoff]
        for nid in expired:
            del self._seen_nonces[nid]

    def verify_and_apply(
        self,
        raw_body: bytes,
        signature_header: str,
        now: int,
    ) -> WebhookVerificationResult:
        """Verify signature, timestamp skew, replay nonce, and apply order state transition."""
        if not isinstance(raw_body, (bytes, bytearray)):
            raise UcpWebhookError("raw_body must be bytes.")

        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise UcpWebhookError(f"Webhook body is not valid UTF-8 JSON: {exc}") from exc

        if not isinstance(payload, dict):
            raise UcpWebhookError("Webhook JSON payload must be an object.")

        event_id = str(payload.get("event_id") or "").strip()
        order_id = str(payload.get("order_id") or "").strip()
        target_state = str(payload.get("target_state") or "").strip()
        if not event_id or not order_id or not target_state:
            raise UcpWebhookError("Webhook payload requires 'event_id', 'order_id', and 'target_state'.")

        ts, v1_sig = _parse_signature_header(signature_header)
        signed_payload = f"{ts}.".encode("utf-8") + bytes(raw_body)
        expected_sig = hmac.new(self._secret, signed_payload, hashlib.sha256).hexdigest()

        order = self._orders.get(order_id)
        prev_state = order.state if order else self._policy.initial_order_state

        if not hmac.compare_digest(expected_sig, v1_sig):
            return WebhookVerificationResult(
                False, order_id, event_id, prev_state, prev_state,
                "INVALID_SIGNATURE", "HMAC-SHA256 signature verification failed.",
            )

        if abs(now - ts) > self._policy.max_clock_skew_seconds:
            return WebhookVerificationResult(
                False, order_id, event_id, prev_state, prev_state,
                "TIMESTAMP_SKEW_EXCEEDED",
                f"Webhook timestamp {ts} exceeds +/-{self._policy.max_clock_skew_seconds}s skew at {now}.",
            )

        self._evict_expired_nonces(now)
        if event_id in self._seen_nonces:
            return WebhookVerificationResult(
                False, order_id, event_id, prev_state, prev_state,
                "REPLAY_NONCE_DETECTED", f"Duplicate webhook event_id '{event_id}' rejected.",
            )

        allowed_targets = ALLOWED_ORDER_TRANSITIONS.get(prev_state, set())
        if target_state not in allowed_targets:
            return WebhookVerificationResult(
                False, order_id, event_id, prev_state, prev_state,
                "INVALID_STATE_TRANSITION",
                f"Transition '{prev_state}' -> '{target_state}' is forbidden by UCP order FSM.",
            )

        self._seen_nonces[event_id] = now
        if order is None:
            order = OrderRecord(order_id=order_id, state=target_state, updated_at=now, history=[prev_state, target_state])
            self._orders[order_id] = order
        else:
            order.state = target_state
            order.updated_at = now
            order.history.append(target_state)

        return WebhookVerificationResult(
            accepted=True,
            order_id=order_id,
            event_id=event_id,
            previous_state=prev_state,
            new_state=target_state,
            code="WEBHOOK_APPLIED",
            reason=f"Order transitioned '{prev_state}' -> '{target_state}'.",
        )
