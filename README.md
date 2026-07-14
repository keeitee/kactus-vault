# The Kactus Vault

A 4-stage web + cryptography CTF, themed around **The Kactus Shop**, a
desert-plant e-commerce store.

**Attack path:** IDOR → JWT forgery → SQL injection → repeating-key XOR
cryptanalysis → SSRF → Wiener's RSA attack.

## Deploying

Docker is the only supported way to run this.

```bash
docker compose up --build
```

Then players connect to **http://<host>:5001/**.

Everything runs in one container:
- The storefront is published on **5001** — the only thing players reach.
- The internal key service runs on `localhost:3500` **inside** the
  container and is never published to the host. It's reachable only via
  the SSRF vector in the shop's report tool — which is the whole point
  of the final stage.

Both services run under **gunicorn** (multi-worker, threaded), so the
app stays responsive and requests never queue behind one another.
Player accounts reset to empty each time the container starts.

## Stage overview

| Stage | Vuln class | What it yields |
|---|---|---|
| 1 | IDOR (`/invoice/<id>`) | Leaked JWT signing secret |
| 2 | JWT forgery (leaked HS256 secret) | Admin session |
| 3 | UNION-based SQLi → repeating-key XOR | Internal service token |
| 4 | SSRF → Wiener's attack | Final flag |

## Resetting between events

Accounts live in `data/users.db` and reset automatically on container
start. To wipe manually, restart the container.
