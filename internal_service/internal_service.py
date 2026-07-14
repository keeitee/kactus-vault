"""
The Kactus Vault - Internal Key-Management Service
=====================================================
Simulates a network-isolated internal service, reachable only via
the report-generation SSRF vector in the main app (or by knowing its
port directly, which is intentionally undocumented).

Requires the Stage 3 token (recovered from the Taproot XOR cipher)
in the X-Internal-Token header. Without it, refuses to serve the key
even to a "successful" SSRF request - this is what keeps Stage 3
mandatory rather than a nice-to-have.

Run separately from the main app:
    python3 internal_service.py
"""

from flask import Flask, request, jsonify
import json
import os

app = Flask(__name__)

VAULT_KEY_PATH = os.path.join(os.path.dirname(__file__), "vault_key.json")
EXPECTED_TOKEN = "pv-oasis-relay-7f3a9c2e"  # matches taproot plaintext INTERNAL-SERVICE-TOKEN=


@app.route("/.well-known/jwks.json")
def get_vault_key():
    token = request.headers.get("X-Internal-Token", "")

    if token != EXPECTED_TOKEN:
        # Deliberately vague - don't confirm/deny whether the endpoint
        # exists differently based on token correctness, to avoid
        # leaking info beyond what the challenge intends.
        return jsonify({"error": "unauthorized"}), 401

    with open(VAULT_KEY_PATH) as f:
        key_data = json.load(f)

    return jsonify(key_data)


@app.route("/")
def index():
    # No flavor text here on purpose - this "shouldn't" be reachable
    # by a browser in the first place. A bare, boring response is
    # more realistic for an internal-only service.
    return jsonify({"service": "internal-keyservice", "status": "ok"})


if __name__ == "__main__":
    # Intentionally on a non-obvious, undocumented port. This is the
    # "network isolation" being simulated - nothing in the public app
    # advertises port 5004 anywhere.
    app.run(debug=False, port=3500, use_reloader=False, threaded=True)
