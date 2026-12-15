# Deployment secrets

Do not commit real secrets. Create local files before using Docker Compose:

- `metrics_token` — a long random bearer token matching `[web].metrics_token`
  or, preferably, `NADZORING_METRICS_TOKEN` in the dashboard environment.
- `nginx/certs/fullchain.pem` and `nginx/certs/privkey.pem` — TLS certificate
  and key for your reverse proxy.
