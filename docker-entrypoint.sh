#!/bin/bash
set -e

# Reset the accounts DB to empty on container start so each deployment
# begins with a clean slate (players sign up themselves).
python3 seed_users_db.py

# Start the internal key service (localhost:3500, container-internal only —
# 3500 is never published to the host, so players can only reach it via
# the SSRF vector, but from INSIDE the container localhost:3500 resolves,
# matching the non-Docker behaviour and the in-challenge hints).
gunicorn --bind 127.0.0.1:3500 --workers 2 --threads 2 \
    --chdir /app/internal_service internal_service:app &

# Start the main storefront (published to the host on 5001).
exec gunicorn --bind 0.0.0.0:5001 --workers 4 --threads 4 --timeout 30 app:app
