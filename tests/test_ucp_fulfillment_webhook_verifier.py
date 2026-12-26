"""Unit tests for ucp-fulfillment-webhook-verifier."""
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from ucp_fulfillment_webhook_verifier import (
    UcpWebhookError,
    UcpWebhookVerifier,
    WebhookPolicy,
    sign_ucp_webhook,
)
from ucp_fulfillment_webhook_verifier.cli import main as cli_main


class TestUcpFulfillmentWebhookVerifier(unittest.TestCase):
    def test_valid_order_lifecycle_transitions(self) -> None:
        secret = b"sec-1"
        v = UcpWebhookVerifier(secret)
        for idx, state in enumerate(("authorized", "fulfilled", "refunded"), start=1):
            body = json.dumps({"event_id": f"e-{idx}", "order_id": "o-1", "target_state": state}).encode()
            hdr = sign_ucp_webhook(body, secret, timestamp=1000 + idx)
            res = v.verify_and_apply(body, hdr, now=1000 + idx)
            self.assertTrue(res.accepted)
            self.assertEqual(res.new_state, state)
        self.assertEqual(v.get_order("o-1").history, ["created", "authorized", "fulfilled", "refunded"])

    def test_rejects_bad_hmac_signature(self) -> None:
        v = UcpWebhookVerifier(b"real-secret")
        body = json.dumps({"event_id": "e1", "order_id": "o1", "target_state": "authorized"}).encode()
        bad_hdr = sign_ucp_webhook(body, b"wrong-secret", timestamp=1000)
        res = v.verify_and_apply(body, bad_hdr, now=1000)
        self.assertFalse(res.accepted)
        self.assertEqual(res.code, "INVALID_SIGNATURE")

    def test_rejects_stale_timestamp_and_replay_nonce(self) -> None:
        secret = b"sec-1"
        v = UcpWebhookVerifier(secret, policy=WebhookPolicy(max_clock_skew_seconds=60))
        body = json.dumps({"event_id": "dup-1", "order_id": "o1", "target_state": "authorized"}).encode()

        stale_hdr = sign_ucp_webhook(body, secret, timestamp=100)
        stale_res = v.verify_and_apply(body, stale_hdr, now=500)
        self.assertFalse(stale_res.accepted)
        self.assertEqual(stale_res.code, "TIMESTAMP_SKEW_EXCEEDED")

        fresh_hdr = sign_ucp_webhook(body, secret, timestamp=500)
        first = v.verify_and_apply(body, fresh_hdr, now=510)
        self.assertTrue(first.accepted)

        replay = v.verify_and_apply(body, fresh_hdr, now=515)
        self.assertFalse(replay.accepted)
        self.assertEqual(replay.code, "REPLAY_NONCE_DETECTED")

    def test_rejects_illegal_fsm_transition(self) -> None:
        secret = b"sec-1"
        v = UcpWebhookVerifier(secret)
        body = json.dumps({"event_id": "e-jump", "order_id": "o-1", "target_state": "refunded"}).encode()
        hdr = sign_ucp_webhook(body, secret, timestamp=1000)
        res = v.verify_and_apply(body, hdr, now=1000)
        self.assertFalse(res.accepted)
        self.assertEqual(res.code, "INVALID_STATE_TRANSITION")

    def test_malformed_header_or_body_raises_error(self) -> None:
        v = UcpWebhookVerifier(b"sec-1")
        with self.assertRaises(UcpWebhookError):
            v.verify_and_apply(b"not-json", "t=1,v1=abc", now=1)
        with self.assertRaises(UcpWebhookError):
            v.verify_and_apply(b'{"event_id":"1","order_id":"o","target_state":"authorized"}', "bad_hdr", now=1)

    def test_cli_demo_and_input(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["--demo"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertEqual(len(data["results"]), 4)
        self.assertEqual(data["results"][2]["code"], "REPLAY_NONCE_DETECTED")

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "hooks.json"
            p.write_text(json.dumps({
                "secret": "cli-sec",
                "now": 2000,
                "events": [{"payload": {"event_id": "x1", "order_id": "ord-1", "target_state": "authorized"}}],
            }), encoding="utf-8")
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = cli_main(["--input", str(p)])
            self.assertEqual(rc2, 0)
            self.assertTrue(json.loads(buf2.getvalue())["results"][0]["accepted"])


if __name__ == "__main__":
    unittest.main()
