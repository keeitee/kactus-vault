FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN chmod +x docker-entrypoint.sh

# Only the storefront port is exposed. The internal key service listens
# on 127.0.0.1:3500 inside the container and is never published — it's
# reachable only from within the container, i.e. only via the SSRF.
EXPOSE 5001

CMD ["./docker-entrypoint.sh"]
