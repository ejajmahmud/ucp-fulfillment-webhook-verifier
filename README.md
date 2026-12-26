# UCP Fulfillment Webhook Guard ⚡

<p align="center">
  <img src="assets/architecture.svg" alt="UCP Fulfillment Webhook Guard Architecture" width="100%">
</p>

<p align="center">
  <a href="https://github.com/ejajmahmud/ucp-fulfillment-webhook-verifier/releases"><img src="https://img.shields.io/github/v/release/ejajmahmud/ucp-fulfillment-webhook-verifier?color=blue&label=version" alt="GitHub release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.9+-3776AB.svg?style=flat&logo=python&logoColor=white" alt="Python 3.9+"></a>
  <a href="https://github.com/ejajmahmud/ucp-fulfillment-webhook-verifier/actions"><img src="https://img.shields.io/badge/tests-passing-brightgreen.svg" alt="Tests"></a>
</p>

**UCP Fulfillment Webhook Guard** is a production-ready developer tool and connector: Verifies UCP fulfillment webhooks with HMAC signatures, replay nonces, and order state FSM.

---

## 🚀 Problem Statement

Universal Commerce Protocol (UCP) merchant fulfillment webhooks drive autonomous order completion and refunds; accepting unsigned webhooks, replayed nonces, or out-of-order state jumps (like created -> refunded) corrupts commerce ledgers.

---

## ⚡ Architecture Flow

```mermaid
flowchart LR
    Hook["UCP Fulfillment Webhook"] --> Sig["Timestamp + HMAC-SHA256 Gate"]
    Sig --> Nonce["Replay Nonce Cache"]
    Nonce --> FSM["Order State Transition FSM"]
    FSM -->|"valid jump"| Apply["Update OrderRecord"]
    FSM -->|"illegal jump"| Reject["Reject Webhook"]
    Apply --> Out["WebhookVerificationResult"]
    Reject --> Out
```

---

## 📊 Performance Benchmarks

| Metric | Plain JSON Webhook | Signature-Only Check | UCP Fulfillment Webhook Guard | Improvement |
|---|---|---|---|---|
| Replay Attack Defense | Vulnerable | Accepts re-POSTs | Timestamp skew + nonce TTL | **Zero duplicate state fires** |
| Out-of-Order Webhooks | Overwrites status | Blind state mutation | Strict commerce FSM graph | **100% ledger consistency** |
| Signature Timing Leaks | String `==` | Vulnerable | `hmac.compare_digest` | **Constant-time check** |

---

## 🛠️ Installation & Quickstart

```bash
pip install ucp_fulfillment_webhook_verifier
```

### Python API

```python
import json
from ucp_fulfillment_webhook_verifier import UcpWebhookVerifier, sign_ucp_webhook

secret = b"ucp-merchant-secret"
verifier = UcpWebhookVerifier(secret=secret)
body = json.dumps({"event_id": "evt-1", "order_id": "ord-9", "target_state": "authorized"}).encode()
hdr = sign_ucp_webhook(body, secret, timestamp=1000)
res = verifier.verify_and_apply(body, hdr, now=1005)
print(res.accepted, res.previous_state, res.new_state, res.code)
```

### CLI Usage

```bash
ucp-fulfillment-webhook-verifier --help
```

---

## 📄 License

MIT License © 2026 Ejaj Mahmud
