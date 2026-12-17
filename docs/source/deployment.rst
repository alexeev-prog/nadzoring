Deployment Guide
================

This guide covers production deployment of the Nadzoring web dashboard and its
integrations with Docker, Nginx, Prometheus, Grafana, Kubernetes and systemd.
All example manifests and configuration files live in the repository's
``deploy/`` directory.

The dashboard can execute local CLI commands with the privileges of its service
account. Run it as a dedicated unprivileged user, keep it behind TLS, configure
authentication and use a metrics bearer token when scraping Prometheus.

Production checklist
--------------------

1. Create an authentication store before starting a remote or containerized
   instance::

      nadzoring web auth setup --username admin

2. Start the dashboard bound to loopback or a private container network with
   ``--cookie-secure`` behind HTTPS.
3. Set a long random metrics token in ``NADZORING_METRICS_TOKEN`` (or
   ``NADZORING_METRICS_TOKEN_FILE`` for Docker/Kubernetes secrets).
4. Terminate TLS with Nginx, Caddy or an ingress controller.
5. Back up the state directory and the credential file; never commit secrets.
6. Limit network access to the dashboard port, Prometheus port and Grafana
   port. Prefer private networks and a firewall or Kubernetes NetworkPolicy.
7. Review ``web-events.jsonl`` and rotate logs at the system level.

Configuration reference
-----------------------

Configuration is read from ``nadzoring.toml`` or
``NADZORING_CONFIG``. Environment variables override the metrics token::

   [web]
   host = "127.0.0.1"
   port = 8765
   auth_file = "~/.config/nadzoring/web_auth.json"
   reports_dir = "~/.local/state/nadzoring/reports"
   log_file = "~/.local/state/nadzoring/web-events.jsonl"
   session_hours = 24.0
   cookie_secure = true
   metrics_enabled = true
   # Prefer NADZORING_METRICS_TOKEN/NADZORING_METRICS_TOKEN_FILE in production.
   # metrics_token = "change-me-to-a-long-random-token"

Metrics-related environment variables:

``NADZORING_METRICS_TOKEN``
   Literal bearer token required by ``GET /metrics``. Overrides
   ``[web].metrics_token`` when set.

``NADZORING_METRICS_TOKEN_FILE``
   Path to a file containing the bearer token. Used when
   ``NADZORING_METRICS_TOKEN`` is unset; leading/trailing whitespace is
   ignored. Ideal for Docker secrets, Kubernetes Secret volumes and systemd
   ``LoadCredential=``/protected files.

If neither token is configured, ``/metrics`` still requires a dashboard session
when authentication is enabled. In local no-auth mode it is publicly readable
on the loopback interface.

Health checks
-------------

``GET /api/health`` is public and returns JSON such as
``{"status":"ok","version":"1.0.0"}``. Use it for Docker ``HEALTHCHECK``,
Kubernetes ``readinessProbe``/``livenessProbe`` and Nginx upstream checks.
``GET /api/auth/status`` is public and reports auth configuration without
secrets.

Docker
------

A dedicated web image is provided at ``deploy/docker/Dockerfile``. It builds
the package in a builder stage, runs as UID ``10001``, includes network CLI
tools, exposes port ``8765`` and includes a ``HEALTHCHECK`` calling
``/api/health``. The default command binds ``0.0.0.0`` and requires an auth
store mounted in the config volume.

Build and create credentials::

   docker build -f deploy/docker/Dockerfile -t nadzoring-web:latest .
   docker run --rm -it \
     -v nadzoring-config:/var/lib/nadzoring/config \
     -v nadzoring-state:/var/lib/nadzoring/state \
     nadzoring-web:latest web auth setup --username admin

The auth setup container writes to ``/var/lib/nadzoring/config/nadzoring/web_auth.json``
because ``XDG_CONFIG_HOME=/var/lib/nadzoring/config``. Generate a metrics token
file for the container::

   mkdir -p deploy/secrets
   python -c 'import secrets; print(secrets.token_urlsafe(48))' > deploy/secrets/metrics_token
   chmod 600 deploy/secrets/metrics_token

Run the dashboard with an explicit metrics token file and state volume::

   docker run -d --name nadzoring-web \
     -p 127.0.0.1:8765:8765 \
     -v nadzoring-config:/var/lib/nadzoring/config \
     -v nadzoring-state:/var/lib/nadzoring/state \
     -v "$PWD/deploy/secrets/metrics_token:/run/secrets/metrics_token:ro" \
     -e NADZORING_METRICS_TOKEN_FILE=/run/secrets/metrics_token \
     --cap-drop=ALL --cap-add=NET_RAW \
     --security-opt no-new-privileges:true \
     nadzoring-web:latest

``NET_RAW`` is useful for ICMP ping and raw-socket diagnostics. Remove it if
your deployment only uses HTTP/TCP/DNS checks and your policy requires dropping
all capabilities. The CLI image at the repository root remains available for
interactive command-line use.

Docker Compose
--------------

``deploy/docker-compose.yml`` starts four services on an internal bridge
network:

- ``dashboard`` — Nadzoring web image on port ``8765`` (not published directly);
- ``nginx`` — TLS reverse proxy publishing ``80``/``443``;
- ``prometheus`` — scrapes ``dashboard:8765/metrics`` with the bearer token
  mounted through Docker secrets, published on ``127.0.0.1:9090``;
- ``grafana`` — provisioned with the Prometheus datasource and Nadzoring
  dashboard, published on ``127.0.0.1:3000``.

Prepare files before the first start::

   cd deploy
   mkdir -p secrets nginx/certs
   python -c 'import secrets; print(secrets.token_urlsafe(48))' > secrets/metrics_token
   chmod 600 secrets/metrics_token
   # Use real certificates in production; for a local test use mkcert or similar.
   cp /path/to/fullchain.pem nginx/certs/fullchain.pem
   cp /path/to/privkey.pem nginx/certs/privkey.pem

Create the dashboard credentials in the Compose config volume::

   docker compose -f docker-compose.yml run --rm \
     -v "$(docker volume ls -q | grep dashboard_config | head -1):/var/lib/nadzoring/config" \
     dashboard web auth setup --username admin

Or start the dashboard first with a bind-mounted config directory and run
``docker compose exec dashboard nadzoring web auth setup`` interactively.
Then start the stack::

   docker compose -f docker-compose.yml up -d --build

Open ``https://nadzoring.example.com`` through Nginx, ``http://127.0.0.1:9090``
for Prometheus and ``http://127.0.0.1:3000`` for Grafana. Set the Grafana admin
password, enable HTTPS/Secure cookies for non-local access and put Grafana
behind your proxy as well. The Compose file keeps Grafana bound to loopback;
configure ``GF_SECURITY_ADMIN_PASSWORD`` or an ``.env`` file instead of the
default password for shared environments.

Nginx
-----

A production reverse-proxy example is in ``deploy/nginx/nadzoring.conf``. It:

- redirects HTTP to HTTPS;
- terminates TLS 1.2/1.3 with certificate paths under ``/etc/nginx/certs``;
- sends HSTS, nosniff, anti-framing, Referrer-Policy and Permissions-Policy
  headers;
- proxies ``Host``, ``X-Real-IP``, ``X-Forwarded-For`` and
  ``X-Forwarded-Proto`` so the dashboard can enforce same-origin checks;
- sets ``client_max_body_size 1m`` matching the application limit;
- uses a 650-second proxy read timeout for long-running commands (the
  dashboard's maximum timeout is 600 seconds);
- proxies ``/metrics`` with access logging disabled.

Install it as ``/etc/nginx/conf.d/nadzoring.conf`` and run ``nginx -t`` before
reloading. Replace ``nadzoring.example.com`` and certificate paths with your
values. Keep the dashboard service on a private network or ``127.0.0.1:8765``;
do not expose port 8765 directly when Nginx is the public edge.

Prometheus
----------

The dashboard exposes ``GET /metrics`` in Prometheus text exposition format
(``text/plain; version=0.0.4``). Example scrape configuration
``deploy/prometheus/prometheus.yml``::

   global:
     scrape_interval: 15s

   scrape_configs:
     - job_name: nadzoring
       metrics_path: /metrics
       scheme: http
       authorization:
         type: Bearer
         credentials_file: /run/secrets/metrics_token
       static_configs:
         - targets: ["dashboard:8765"]

For host installations set ``NADZORING_METRICS_TOKEN_FILE=/etc/prometheus/nadzoring-token``
on the dashboard service and mount or copy the same token into Prometheus's
``credentials_file``. Reload Prometheus with ``POST /-/reload`` when lifecycle
management is enabled, or restart the service. Verify the endpoint with::

   curl -H "Authorization: Bearer $NADZORING_METRICS_TOKEN" \
     http://127.0.0.1:8765/metrics

Available metric families include:

- ``nadzoring_build_info{version}`` and ``nadzoring_uptime_seconds``;
- ``nadzoring_commands_available``, ``nadzoring_command_groups``,
  ``nadzoring_pipelines``, ``nadzoring_reports`` and
  ``nadzoring_activity_events_total``;
- ``nadzoring_runs_total`` and ``nadzoring_runs_recent_success_ratio``;
- ``nadzoring_history_observations_total`` and
  ``nadzoring_history_status_total{status}``;
- ``nadzoring_observation_samples{kind,target}``,
  ``nadzoring_observation_success_ratio{kind,target}``,
  ``nadzoring_observation_latency_avg_milliseconds{kind,target}`` and
  ``nadzoring_observation_latency_p95_milliseconds{kind,target}``;
- ``nadzoring_monitoring_widgets``,
  ``nadzoring_monitoring_widget_samples{widget_id,title,command,group}``,
  ``nadzoring_monitoring_widget_enabled{...}`` and
  ``nadzoring_monitoring_widget_running{...}``.

Every command result can also be exported offline as Prometheus metrics or a
Grafana-ready dashboard JSON from the result toolbar and ``POST /api/export``.

Grafana
-------

Provisioning files are provided under ``deploy/grafana``:

- ``provisioning/datasources/prometheus.yml`` creates a default Prometheus
  datasource pointing to ``http://prometheus:9090``;
- ``provisioning/dashboards/nadzoring.yml`` loads JSON dashboards from
  ``/var/lib/grafana/dashboards``;
- ``dashboards/nadzoring-overview.json`` contains the Nadzoring Overview
  dashboard with command/run counters, observation latency p95/average,
  success ratio, status mix, monitoring widget samples and widget state.

In Docker Compose these files are mounted read-only. For an existing Grafana
installation, copy the dashboard JSON into your provisioning directory or use
**Dashboards → Import**, then select your Prometheus datasource for the
``DS_PROMETHEUS`` variable. The dashboard is read-only when provisioned and
refreshes every 30 seconds.

Kubernetes
----------

Example manifests are in ``deploy/kubernetes``:

- ``nadzoring.yaml`` — Namespace, ConfigMap, PVC, Deployment, Service,
  Ingress and NetworkPolicy;
- ``servicemonitor.yaml`` — Prometheus Operator ServiceMonitor.

The Deployment runs one replica (state files are local JSON/JSONL on a
ReadWriteOnce PVC), non-root UID/GID ``10001``, read-only root filesystem,
dropped capabilities with ``NET_RAW`` retained for diagnostics, seccomp
``RuntimeDefault``, HTTP readiness/liveness/startup probes on ``/api/health``,
resource requests/limits and no service-account token mount.

Create required secrets before applying manifests::

   kubectl create namespace nadzoring
   kubectl -n nadzoring create secret generic nadzoring-web-auth \
     --from-file=web_auth.json=$HOME/.config/nadzoring/web_auth.json
   python -c 'import secrets; print(secrets.token_urlsafe(48))' \
     | kubectl -n nadzoring create secret generic nadzoring-metrics --from-file=token=/dev/stdin

Apply the manifests and check rollout::

   kubectl apply -f deploy/kubernetes/nadzoring.yaml
   kubectl -n nadzoring rollout status deployment/nadzoring
   kubectl -n nadzoring get pods,svc,ingress,pvc

Replace ``ghcr.io/alexeev-prog/nadzoring:latest`` with your built and scanned
image tag, set the real hostname and TLS secret in the Ingress, and adjust
storage class/PVC size. The Ingress enforces TLS redirects and matching body
and timeout limits. The NetworkPolicy allows ingress only from the
``ingress-nginx`` and ``monitoring`` namespaces on port ``8765``; adjust
namespace labels to match your cluster.

For Prometheus Operator, edit ``servicemonitor.yaml`` namespace/labels to match
your monitoring stack and apply it. The ServiceMonitor scrapes ``/metrics`` on
the Service ``http`` port using the ``nadzoring-metrics`` secret. The token
must match the dashboard's ``NADZORING_METRICS_TOKEN``.

Because widgets and command state are stored on a ReadWriteOnce volume, use a
single dashboard replica unless you externalize state storage and provide
shared persistence. Run commands that need raw sockets with care; if your
cluster security policy forbids ``NET_RAW``, remove that capability and expect
ICMP/ARP features to be unavailable.

systemd
-------

A hardened unit example is provided at
``deploy/systemd/nadzoring-web.service``. Install it after creating a
``nadzoring`` system user, a virtual environment at ``/opt/nadzoring/.venv``,
and state/config directories::

   sudo useradd --system --home /var/lib/nadzoring --shell /usr/sbin/nologin nadzoring
   sudo install -d -o nadzoring -g nadzoring -m 0750 /var/lib/nadzoring/state
   sudo install -d -o nadzoring -g nadzoring -m 0750 /var/lib/nadzoring/config
   sudo install -d -o nadzoring -g nadzoring -m 0750 /var/lib/nadzoring/reports
   sudo install -o nadzoring -g nadzoring -m 0600 /dev/null /var/lib/nadzoring/config/metrics_token
   sudo sh -c 'python -c "import secrets; print(secrets.token_urlsafe(48))" > /var/lib/nadzoring/config/metrics_token'
   sudo -u nadzoring XDG_CONFIG_HOME=/var/lib/nadzoring/config \
     /opt/nadzoring/.venv/bin/nadzoring web auth setup --username admin
   sudo cp deploy/systemd/nadzoring-web.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now nadzoring-web

The unit uses ``ProtectSystem=strict``, ``ProtectHome``, private tmp/devices,
restricted address families, no new privileges, a restrictive umask and
``ReadWritePaths`` only for state/reports. It binds loopback and expects a
reverse proxy such as Nginx or Caddy to terminate TLS. Adjust paths and
capabilities to your distribution. Check logs with
``journalctl -u nadzoring-web -f`` and health with
``curl http://127.0.0.1:8765/api/health``.

Backup, upgrade and troubleshooting
-----------------------------------

State to back up:

- ``$XDG_STATE_HOME/nadzoring/`` — ``preferences.json``,
  ``monitoring_widgets.json``, ``pipelines.json``, ``pipeline-runs.json``,
  ``pipeline-artifacts/``, ``history.jsonl``, ``web-events.jsonl``,
  ``reports/``;
- ``$XDG_CONFIG_HOME/nadzoring/`` — ``web_auth.json`` and
  ``nadzoring.toml``.

Stop the dashboard or snapshot the volume consistently before copying. Keep
the auth file mode ``0600`` and store backups encrypted. To upgrade, build or
pull the new image/package, run tests, keep the same volumes and restart; JSON
state files are backward-compatible and written atomically.

Troubleshooting tips:

- **Container exits complaining about remote binding/auth** — create and mount
  ``web_auth.json`` or use the documented auth setup step; remote binds require
  authentication and ``--allow-remote``.
- **``/metrics`` returns 401** — when a metrics token is configured, send
  ``Authorization: Bearer <token>``; make sure Prometheus reads the same secret
  file or Kubernetes Secret.
- **``/metrics`` returns 404** — set ``[web] metrics_enabled = true`` (default)
  or remove ``metrics_enabled = false``.
- **Nginx returns 413/502/504** — match ``client_max_body_size 1m`` and the
  650-second proxy timeout; check the dashboard is healthy with
  ``/api/health``.
- **Kubernetes pod restarts or cannot write state** — verify PVC access mode,
  ``fsGroup: 10001``, secret keys and read-only root filesystem paths; inspect
  ``kubectl -n nadzoring logs deploy/nadzoring``.
- **Grafana dashboard has no data** — confirm Prometheus target is ``UP``,
  the job has the bearer token, and queries use metric names from the list
  above.
