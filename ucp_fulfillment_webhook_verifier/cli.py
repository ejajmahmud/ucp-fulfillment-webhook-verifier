"""CLI entrypoint for ucp-fulfillment-webhook-verifier."""
import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from .core import UcpWebhookError, UcpWebhookVerifier, sign_ucp_webhook


def _run_demo() -> dict:
    secret = b"ucp-demo-secret"
    verifier = UcpWebhookVerifier(secret)
    events = [
        {"event_id": "evt-1", "order_id": "ord-42", "target_state": "authorized"},
        {"event_id": "evt-2", "order_id": "ord-42", "target_state": "fulfilled"},
        {"event_id": "evt-2", "order_id": "ord-42", "target_state": "refunded"},
        {"event_id": "evt-3", "order_id": "ord-42", "target_state": "created"},
    ]
    results = []
    for idx, ev in enumerate(events):
        body = json.dumps(ev).encode("utf-8")
        hdr = sign_ucp_webhook(body, secret, timestamp=1000 + idx)
        res = verifier.verify_and_apply(body, hdr, now=1000 + idx)
        results.append(res.to_dict())
    return {"demo": True, "results": results}


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ucp-fulfillment-webhook-verifier",
        description="Verify UCP merchant fulfillment webhooks and order FSM transitions.",
    )
    parser.add_argument("--demo", action="store_true", help="Run built-in UCP webhook verification flow")
    parser.add_argument("--input", type=str, help="Path to JSON file with {secret, now, events:[{payload, signature}]}")
    args = parser.parse_args(argv)

    if args.demo:
        print(json.dumps(_run_demo(), indent=2))
        return 0

    if not args.input:
        parser.error("Provide --input <webhooks.json> or --demo")

    try:
        raw = json.loads(Path(args.input).read_text(encoding="utf-8"))
        secret = str(raw["secret"]).encode("utf-8")
        now = int(raw["now"])
        verifier = UcpWebhookVerifier(secret)
        results = []
        for item in raw["events"]:
            body = json.dumps(item["payload"]).encode("utf-8")
            sig = item.get("signature") or sign_ucp_webhook(body, secret, timestamp=now)
            results.append(verifier.verify_and_apply(body, sig, now=now).to_dict())
    except (OSError, KeyError, ValueError, json.JSONDecodeError, UcpWebhookError) as exc:
        print(json.dumps({"error": str(exc)}, indent=2), file=sys.stderr)
        return 1

    print(json.dumps({"results": results}, indent=2))
    return 0 if all(r["accepted"] for r in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
